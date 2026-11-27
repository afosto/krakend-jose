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
	downloads int32
	kid       atomic.Value
	// hold keeps the downloads waiting until it is closed
	hold atomic.Value
}

func newJWKSetServer(t *testing.T) (*jwkSetServer, *sharedKeySet) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	s := &jwkSetServer{}
	s.kid.Store("key-1")
	s.hold.Store(make(chan struct{}))
	close(s.hold.Load().(chan struct{}))
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&s.downloads, 1)
		select {
		case <-s.hold.Load().(chan struct{}):
		case <-r.Context().Done():
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: &key.PublicKey, KeyID: s.kid.Load().(string), Algorithm: "RS256", Use: "sig"},
		}})
	}))
	t.Cleanup(s.Close)

	ks := getSharedKeySet(SecretProviderConfig{URI: s.URL}, s.Client())
	ks.minRefetchInterval = 0
	return s, ks
}

func TestSecretProvider_sharedKeySet(t *testing.T) {
	s, _ := newJWKSetServer(t)
	cfg := SecretProviderConfig{URI: s.URL, CacheEnabled: true}

	for i := 0; i < 50; i++ {
		sp, err := SecretProvider(cfg, nil)
		if err != nil {
			t.Error(err)
			return
		}
		if _, err := sp.GetKey("key-1"); err != nil {
			t.Error(err)
			return
		}
	}
	if n := atomic.LoadInt32(&s.downloads); n != 1 {
		t.Errorf("50 endpoints downloaded the key set %d times", n)
	}
}

func TestSharedKeySet_knownKeyDoesNotWait(t *testing.T) {
	s, ks := newJWKSetServer(t)
	hold := make(chan struct{})
	defer close(hold)
	s.hold.Store(hold)

	go ks.Key(context.Background(), "unknown")
	for atomic.LoadInt32(&s.downloads) < 2 {
		time.Sleep(time.Millisecond)
	}

	start := time.Now()
	if _, err := ks.Key(context.Background(), "key-1"); err != nil {
		t.Error(err)
	}
	if d := time.Since(start); d > 100*time.Millisecond {
		t.Errorf("a known key waited %s for the download", d)
	}
}

func TestSharedKeySet_fetchTimeout(t *testing.T) {
	s, ks := newJWKSetServer(t)
	ks.fetchTimeout = 200 * time.Millisecond
	hold := make(chan struct{})
	defer close(hold)
	s.hold.Store(hold)

	start := time.Now()
	if _, err := ks.Key(context.Background(), "key-2"); err == nil {
		t.Error("error expected")
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("an unknown key waited %s", d)
	}
	if _, err := ks.Key(context.Background(), "key-1"); err != nil {
		t.Errorf("the keys must survive a failed refresh: %s", err)
	}
}

func TestSharedKeySet_requestContext(t *testing.T) {
	s, ks := newJWKSetServer(t)
	hold := make(chan struct{})
	defer close(hold)
	s.hold.Store(hold)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := ks.Key(ctx, "key-2"); err != context.DeadlineExceeded {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestSharedKeySet_sharedDownload(t *testing.T) {
	s, ks := newJWKSetServer(t)
	hold := make(chan struct{})
	s.hold.Store(hold)

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ks.Key(context.Background(), "unknown")
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(hold)
	wg.Wait()

	if n := atomic.LoadInt32(&s.downloads); n != 2 {
		t.Errorf("wrong number of downloads: %d", n)
	}
}

func TestSharedKeySet_minRefetchInterval(t *testing.T) {
	s, ks := newJWKSetServer(t)
	ks.minRefetchInterval = time.Minute

	for i := 0; i < 20; i++ {
		if _, err := ks.Key(context.Background(), "unknown"); err != ErrNoKeyFound {
			t.Errorf("unexpected error: %v", err)
		}
	}
	if n := atomic.LoadInt32(&s.downloads); n != 1 {
		t.Errorf("wrong number of downloads: %d", n)
	}
}

func TestSharedKeySet_rotatedKey(t *testing.T) {
	s, ks := newJWKSetServer(t)
	s.kid.Store("key-2")

	recorder := tracetest.NewSpanRecorder()
	ctx, span := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder)).Tracer("test").Start(context.Background(), "jwt")
	if _, err := ks.Key(ctx, "key-2"); err != nil {
		t.Error(err)
	}
	span.End()

	events := recorder.Ended()[0].Events()
	if len(events) != 1 || events[0].Name != "jwks download" {
		t.Errorf("unexpected events: %v", events)
	}
}
