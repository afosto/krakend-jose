package jose

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/auth0-community/go-auth0"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
	jose "gopkg.in/square/go-jose.v2"
)

const (
	defaultJWKCacheDuration = 15 * time.Minute
	jwkFetchTimeout         = 5 * time.Second
	// jwkMinRefetchInterval limits the downloads for key ids that are not in the set
	jwkMinRefetchInterval = time.Second
)

var (
	sharedKeySetsMu sync.Mutex
	sharedKeySets   = map[string]*sharedKeySet{}
)

// sharedKeySet holds the keys of a JWK set for all the endpoints using it. The keys are
// refreshed in the background, a failed refresh keeps the current ones, and only a request
// with an unknown key id waits for a download, shared with the other requests waiting for it.
type sharedKeySet struct {
	uri                string
	client             *http.Client
	keyIDGetter        KeyIDGetter
	fetchTimeout       time.Duration
	minRefetchInterval time.Duration

	mu          sync.RWMutex
	keys        map[string]jose.JSONWebKey
	lastErr     error
	attemptedAt time.Time
	// inflight is closed when the running download is done
	inflight chan struct{}
}

func getSharedKeySet(cfg SecretProviderConfig, client *http.Client) *sharedKeySet {
	id := fmt.Sprintf("%s|%s|%t|%s|%x|%v", cfg.URI, cfg.KeyIdentifyStrategy, cfg.AllowInsecure, cfg.LocalCA, cfg.Fingerprints, cfg.Cs)

	sharedKeySetsMu.Lock()
	defer sharedKeySetsMu.Unlock()
	if s, ok := sharedKeySets[id]; ok {
		return s
	}

	s := &sharedKeySet{
		uri:                cfg.URI,
		client:             client,
		keyIDGetter:        KeyIDGetterFactory(cfg.KeyIdentifyStrategy),
		fetchTimeout:       jwkFetchTimeout,
		minRefetchInterval: jwkMinRefetchInterval,
		keys:               map[string]jose.JSONWebKey{},
	}
	s.refresh()
	go func() {
		for range time.Tick(defaultJWKCacheDuration) {
			<-s.download()
		}
	}()
	sharedKeySets[id] = s
	return s
}

// Key returns the key with the given id. It only waits for a download when the id is not in
// the set, and no longer than ctx allows.
func (s *sharedKeySet) Key(ctx context.Context, keyID string) (jose.JSONWebKey, error) {
	s.mu.RLock()
	key, ok := s.keys[keyID]
	recent := time.Since(s.attemptedAt) < s.minRefetchInterval
	s.mu.RUnlock()

	if ok {
		return key, nil
	}
	if recent {
		return jose.JSONWebKey{}, ErrNoKeyFound
	}

	start := time.Now()
	select {
	case <-s.download():
	case <-ctx.Done():
		return jose.JSONWebKey{}, ctx.Err()
	}

	s.mu.RLock()
	key, ok = s.keys[keyID]
	err := s.lastErr
	s.mu.RUnlock()

	trace.SpanFromContext(ctx).AddEvent("jwks download", trace.WithAttributes(
		attribute.Int64("duration_ms", time.Since(start).Milliseconds()),
		attribute.Bool("error", err != nil),
	))

	if ok {
		return key, nil
	}
	if err != nil {
		return jose.JSONWebKey{}, err
	}
	return jose.JSONWebKey{}, ErrNoKeyFound
}

// download starts a refresh unless one is running and returns a channel closed when it is done
func (s *sharedKeySet) download() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inflight != nil {
		return s.inflight
	}
	done := make(chan struct{})
	s.inflight = done
	s.attemptedAt = time.Now()
	go func() {
		s.refresh()
		close(done)
	}()
	return done
}

// refresh downloads the key set and replaces the cached keys if it succeeds. The download is
// shared, so it does not use the context of a request.
func (s *sharedKeySet) refresh() {
	var (
		jwks auth0.JWKS
		err  error
	)
	defer func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.inflight = nil
		s.attemptedAt = time.Now()
		s.lastErr = err
		if err != nil {
			return
		}
		s.keys = make(map[string]jose.JSONWebKey, len(jwks.Keys))
		for i := range jwks.Keys {
			s.keys[s.keyIDGetter.Get(&jwks.Keys[i])] = jwks.Keys[i]
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), s.fetchTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.uri, nil)
	if err != nil {
		return
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()

	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		err = auth0.ErrInvalidContentType
		return
	}
	if err = json.NewDecoder(resp.Body).Decode(&jwks); err == nil && len(jwks.Keys) == 0 {
		err = ErrNoKeyFound
	}
}
