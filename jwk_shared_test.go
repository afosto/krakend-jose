package jose

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	jose "gopkg.in/square/go-jose.v2"
)

type jwkSetServer struct {
	*httptest.Server
	key       *rsa.PrivateKey
	downloads int32

	mu  sync.Mutex
	kid string
	// hold, when set, keeps a download waiting until it is closed.
	hold chan struct{}
}

func newJWKSetServer(t *testing.T) *jwkSetServer {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	s := &jwkSetServer{key: key, kid: "key-1"}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&s.downloads, 1)
		s.mu.Lock()
		hold, kid := s.hold, s.kid
		s.mu.Unlock()
		if hold != nil {
			select {
			case <-hold:
			case <-r.Context().Done():
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: &s.key.PublicKey, KeyID: kid, Algorithm: "RS256", Use: "sig"},
		}})
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *jwkSetServer) count() int32 { return atomic.LoadInt32(&s.downloads) }

func (s *jwkSetServer) setKid(kid string) {
	s.mu.Lock()
	s.kid = kid
	s.mu.Unlock()
}

// holdDownloads makes downloads hang until the returned func is called.
func (s *jwkSetServer) holdDownloads() func() {
	hold := make(chan struct{})
	s.mu.Lock()
	s.hold = hold
	s.mu.Unlock()
	return func() { close(hold) }
}

func newTestKeySet(s *jwkSetServer) *sharedKeySet {
	ks := newSharedKeySet(s.URL, s.Client(), "kid")
	ks.minRefetchInterval = 0
	ks.refresh()
	return ks
}

func TestSecretProvider_sharesKeySetBetweenEndpoints(t *testing.T) {
	s := newJWKSetServer(t)
	cfg := SecretProviderConfig{URI: s.URL, CacheEnabled: true, AllowInsecure: true}

	for i := 0; i < 50; i++ {
		sp, err := SecretProvider(cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sp.GetKey("key-1"); err != nil {
			t.Fatal(err)
		}
	}
	if n := s.count(); n != 1 {
		t.Fatalf("50 endpoints downloaded the key set %d times, want 1", n)
	}
}

func TestSharedKeySet_knownKeyDoesNotWaitForDownload(t *testing.T) {
	s := newJWKSetServer(t)
	ks := newTestKeySet(s)

	// An unknown kid starts a download that hangs.
	release := s.holdDownloads()
	defer release()
	go ks.Key(context.Background(), "unknown")
	for s.count() < 2 {
		time.Sleep(time.Millisecond)
	}

	start := time.Now()
	if _, err := ks.Key(context.Background(), "key-1"); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 100*time.Millisecond {
		t.Fatalf("a known key took %s, it must not wait for the download", d)
	}
}

func TestSharedKeySet_boundsDownloadOfUnknownKid(t *testing.T) {
	s := newJWKSetServer(t)
	ks := newTestKeySet(s)
	ks.fetchTimeout = 200 * time.Millisecond

	release := s.holdDownloads()
	defer release()

	start := time.Now()
	if _, err := ks.Key(context.Background(), "key-2"); err == nil {
		t.Fatal("expected an error for a kid the hanging download cannot deliver")
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("an unknown kid waited %s, want about the fetch timeout", d)
	}

	// The keys that were there stay usable.
	if _, err := ks.Key(context.Background(), "key-1"); err != nil {
		t.Fatalf("known key after a failed refresh: %v", err)
	}
}

func TestSharedKeySet_callerStopsWaitingWhenItsContextEnds(t *testing.T) {
	s := newJWKSetServer(t)
	ks := newTestKeySet(s)

	release := s.holdDownloads()
	defer release()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := ks.Key(ctx, "key-2"); err != context.DeadlineExceeded {
		t.Fatalf("err = %v, want %v", err, context.DeadlineExceeded)
	}
}

func TestSharedKeySet_sharesOneDownloadForUnknownKids(t *testing.T) {
	s := newJWKSetServer(t)
	ks := newTestKeySet(s)

	release := s.holdDownloads()
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ks.Key(context.Background(), "unknown")
		}()
	}
	time.Sleep(50 * time.Millisecond)
	release()
	wg.Wait()

	if n := s.count(); n != 2 {
		t.Fatalf("downloads = %d, want 2: the first one and one shared by 20 requests", n)
	}
}

func TestSharedKeySet_limitsDownloadsForUnknownKids(t *testing.T) {
	s := newJWKSetServer(t)
	ks := newTestKeySet(s)
	ks.minRefetchInterval = time.Minute

	for i := 0; i < 20; i++ {
		if _, err := ks.Key(context.Background(), "unknown"); err == nil {
			t.Fatal("expected an error for an unknown kid")
		}
	}
	if n := s.count(); n != 1 {
		t.Fatalf("downloads = %d, unknown kids must not download the key set on every request", n)
	}
}

func TestSharedKeySet_findsRotatedKey(t *testing.T) {
	s := newJWKSetServer(t)
	ks := newTestKeySet(s)

	s.setKid("key-2")
	if _, err := ks.Key(context.Background(), "key-2"); err != nil {
		t.Fatalf("a new kid must trigger a download: %v", err)
	}
}

func TestSharedKeySet_refreshesInTheBackground(t *testing.T) {
	s := newJWKSetServer(t)
	ks := newTestKeySet(s)
	go ks.refreshEvery(20 * time.Millisecond)

	s.setKid("key-2")
	deadline := time.Now().Add(time.Second)
	for {
		ks.mu.RLock()
		_, ok := ks.keys["key-2"]
		ks.mu.RUnlock()
		if ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the rotated key was not picked up by the background refresh")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestSharedKeySet_waitingAddsAnEventToTheSpan(t *testing.T) {
	s := newJWKSetServer(t)
	ks := newTestKeySet(s)
	recorder := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))

	ctx, span := tp.Tracer("test").Start(context.Background(), "jwt")
	ks.Key(ctx, "key-1")
	s.setKid("key-2")
	if _, err := ks.Key(ctx, "key-2"); err != nil {
		t.Fatal(err)
	}
	span.End()

	events := recorder.Ended()[0].Events()
	if len(events) != 1 || events[0].Name != "jwks download" {
		t.Fatalf("events = %v, want one jwks download: only the unknown kid waited", events)
	}
}
