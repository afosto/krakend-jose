package jose

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/auth0-community/go-auth0"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
	jose "gopkg.in/square/go-jose.v2"
)

const (
	jwkRefreshInterval = 15 * time.Minute
	jwkFetchTimeout    = 5 * time.Second
	// jwkMinRefetchInterval limits the downloads for key ids that are not in the set
	jwkMinRefetchInterval = time.Second
)

var (
	sharedKeySetsMu sync.Mutex
	sharedKeySets   = map[string]*sharedKeySet{}
)

// sharedKeySet holds the keys of a JWK set for all the endpoints using it. The keys are
// refreshed in the background, a failed refresh keeps the current ones, and only a request
// with an unknown key id waits for a download.
type sharedKeySet struct {
	uri          string
	client       *http.Client
	keyIDGetter  KeyIDGetter
	fetchTimeout time.Duration

	// keys holds a map[string]jose.JSONWebKey, replaced as a whole by refresh
	keys atomic.Value

	// mu serializes the downloads, so the requests waiting for a key share one
	mu          sync.Mutex
	attemptedAt time.Time
}

func getSharedKeySet(cfg SecretProviderConfig, client *http.Client) *sharedKeySet {
	id := fmt.Sprintf("%s|%s|%t|%s|%x|%v", cfg.URI, cfg.KeyIdentifyStrategy, cfg.AllowInsecure, cfg.LocalCA, cfg.Fingerprints, cfg.Cs)

	sharedKeySetsMu.Lock()
	defer sharedKeySetsMu.Unlock()
	if s, ok := sharedKeySets[id]; ok {
		return s
	}

	s := &sharedKeySet{
		uri:          cfg.URI,
		client:       client,
		keyIDGetter:  KeyIDGetterFactory(cfg.KeyIdentifyStrategy),
		fetchTimeout: jwkFetchTimeout,
	}
	s.keys.Store(map[string]jose.JSONWebKey{})
	s.refresh()
	go func() {
		for range time.Tick(jwkRefreshInterval) {
			s.mu.Lock()
			s.refresh()
			s.mu.Unlock()
		}
	}()
	sharedKeySets[id] = s
	return s
}

// Key returns the key with the given id. It only waits for a download when the id is not in
// the set.
func (s *sharedKeySet) Key(ctx context.Context, keyID string) (jose.JSONWebKey, error) {
	if key, ok := s.keys.Load().(map[string]jose.JSONWebKey)[keyID]; ok {
		return key, nil
	}

	start := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()

	// the key could have been downloaded while waiting for the lock
	if time.Since(s.attemptedAt) >= jwkMinRefetchInterval {
		err := s.refresh()
		trace.SpanFromContext(ctx).AddEvent("jwks download", trace.WithAttributes(
			attribute.Int64("duration_ms", time.Since(start).Milliseconds()),
			attribute.Bool("error", err != nil),
		))
		if err != nil {
			return jose.JSONWebKey{}, err
		}
	}

	if key, ok := s.keys.Load().(map[string]jose.JSONWebKey)[keyID]; ok {
		return key, nil
	}
	return jose.JSONWebKey{}, ErrNoKeyFound
}

// refresh downloads the key set and replaces the keys if it succeeds. It does not use the
// context of a request, since other requests may be waiting for the same download.
func (s *sharedKeySet) refresh() error {
	defer func() { s.attemptedAt = time.Now() }()

	ctx, cancel := context.WithTimeout(context.Background(), s.fetchTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.uri, nil)
	if err != nil {
		return err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		return auth0.ErrInvalidContentType
	}
	var jwks auth0.JWKS
	if err := json.NewDecoder(resp.Body).Decode(&jwks); err != nil {
		return err
	}
	if len(jwks.Keys) == 0 {
		return ErrNoKeyFound
	}

	keys := make(map[string]jose.JSONWebKey, len(jwks.Keys))
	for i := range jwks.Keys {
		keys[s.keyIDGetter.Get(&jwks.Keys[i])] = jwks.Keys[i]
	}
	s.keys.Store(keys)
	return nil
}
