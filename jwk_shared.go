package jose

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
	jose "gopkg.in/square/go-jose.v2"
)

const (
	// defaultJWKCacheDuration is how often a shared key set is downloaded again when
	// the config sets no cache_duration.
	defaultJWKCacheDuration = 15 * time.Minute
	// jwkFetchTimeout bounds one download of a key set: connecting, the TLS
	// handshake and reading the body.
	jwkFetchTimeout = 5 * time.Second
	// jwkMinRefetchInterval is the least time between two downloads for a key id
	// that is not in the set, so such tokens do not download the set on every
	// request.
	jwkMinRefetchInterval = time.Second
)

var (
	sharedKeySetsMu sync.Mutex
	sharedKeySets   = map[string]*sharedKeySet{}
)

// sharedKeySet holds the keys of one JWK set URL for every endpoint that
// validates against it.
//
// The keys are downloaded once when the first endpoint is built and then again
// in the background every cache duration. A download that fails keeps the keys
// that are there. A request only waits for a download when its key id is not in
// the set, and then shares that download with every other request that needs
// it, for at most fetchTimeout.
type sharedKeySet struct {
	uri                string
	client             *http.Client
	keyIDGetter        KeyIDGetter
	fetchTimeout       time.Duration
	minRefetchInterval time.Duration

	mu          sync.RWMutex
	keys        map[string]jose.JSONWebKey
	attemptedAt time.Time
	// inflight is closed when the running download is done, nil when none runs.
	inflight chan struct{}
	lastErr  error
}

// getSharedKeySet returns the key set of this config, and creates and downloads
// it the first time. Configs that only differ in how the JWK set is fetched or
// read get a set of their own.
func getSharedKeySet(cfg SecretProviderConfig, client *http.Client) *sharedKeySet {
	refresh := time.Duration(cfg.CacheDuration) * time.Second
	if refresh <= 0 {
		refresh = defaultJWKCacheDuration
	}
	id := fmt.Sprintf("%s|%s|%t|%s|%x|%v|%s", cfg.URI, cfg.KeyIdentifyStrategy, cfg.AllowInsecure, cfg.LocalCA, cfg.Fingerprints, cfg.Cs, refresh)

	sharedKeySetsMu.Lock()
	defer sharedKeySetsMu.Unlock()
	if s, ok := sharedKeySets[id]; ok {
		return s
	}
	s := newSharedKeySet(cfg.URI, client, cfg.KeyIdentifyStrategy)
	s.refresh()
	go s.refreshEvery(refresh)
	sharedKeySets[id] = s
	return s
}

func newSharedKeySet(uri string, client *http.Client, keyIdentifyStrategy string) *sharedKeySet {
	return &sharedKeySet{
		uri:                uri,
		client:             client,
		keyIDGetter:        KeyIDGetterFactory(keyIdentifyStrategy),
		fetchTimeout:       jwkFetchTimeout,
		minRefetchInterval: jwkMinRefetchInterval,
		keys:               map[string]jose.JSONWebKey{},
	}
}

func (s *sharedKeySet) refreshEvery(d time.Duration) {
	t := time.NewTicker(d)
	defer t.Stop()
	for range t.C {
		<-s.download()
	}
}

// Key returns the key with this id. It only waits for a download when the id is
// not in the set, and then no longer than ctx allows. When it waited, the span
// in ctx gets a "jwks download" event.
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

	if !ok {
		if err != nil {
			return jose.JSONWebKey{}, err
		}
		return jose.JSONWebKey{}, ErrNoKeyFound
	}
	return key, nil
}

// download starts a download of the key set unless one is running, and returns a
// channel that is closed when it is done.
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

// refresh downloads the key set and replaces the keys with it. It does not use
// the context of a request: the download is shared, and one caller that gives up
// must not cancel it for the others.
func (s *sharedKeySet) refresh() {
	keys, err := s.fetch()

	s.mu.Lock()
	defer s.mu.Unlock()
	s.inflight = nil
	s.attemptedAt = time.Now()
	s.lastErr = err
	if err != nil {
		return
	}
	s.keys = keys
}

func (s *sharedKeySet) fetch() (map[string]jose.JSONWebKey, error) {
	ctx, cancel := context.WithTimeout(context.Background(), s.fetchTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.uri, new(bytes.Buffer))
	if err != nil {
		return nil, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("JWK set %s: status %d", s.uri, resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		return nil, fmt.Errorf("JWK set %s: content type %q", s.uri, ct)
	}

	var set jose.JSONWebKeySet
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
		return nil, fmt.Errorf("JWK set %s: %w", s.uri, err)
	}
	if len(set.Keys) == 0 {
		return nil, errors.New("JWK set " + s.uri + ": no keys")
	}

	keys := make(map[string]jose.JSONWebKey, len(set.Keys))
	for i := range set.Keys {
		keys[s.keyIDGetter.Get(&set.Keys[i])] = set.Keys[i]
	}
	return keys, nil
}
