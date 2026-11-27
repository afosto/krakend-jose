package gin

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	krakendjose "github.com/krakendio/krakend-jose/v2"
	"github.com/luraproject/lura/v2/config"
	"github.com/luraproject/lura/v2/logging"
	"github.com/luraproject/lura/v2/proxy"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	jose "gopkg.in/square/go-jose.v2"
	"gopkg.in/square/go-jose.v2/jwt"
)

func TestTokenSignatureValidator_sharedKeySet(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: &key.PublicKey, KeyID: "key-1", Algorithm: "RS256", Use: "sig"},
		}})
	}))
	defer server.Close()

	sign := func(kid string) string {
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", kid))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := jwt.Signed(signer).Claims(map[string]interface{}{
			"iss":    "https://example.com",
			"exp":    time.Now().Add(time.Hour).Unix(),
			"scopes": "orders:write",
		}).CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	recorder := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	prev := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	defer otel.SetTracerProvider(prev)

	cfg := &config.EndpointConfig{
		Endpoint: "/orders/:id",
		Method:   http.MethodPatch,
		ExtraConfig: config.ExtraConfig{
			krakendjose.ValidatorNamespace: map[string]interface{}{
				"alg":                  "RS256",
				"jwk_url":              server.URL,
				"disable_jwk_security": true,
				"cache":                true,
				"issuer":               "https://example.com",
				"scopes":               []interface{}{"orders:write"},
				"scopes_key":           "scopes",
			},
		},
	}
	backendCalls := 0
	hf := TokenSignatureValidator(func(*config.EndpointConfig, proxy.Proxy) gin.HandlerFunc {
		return func(c *gin.Context) {
			backendCalls++
			c.Status(http.StatusNoContent)
		}
	}, logging.NoOp, nil)

	gin.SetMode(gin.TestMode)
	engine := gin.New()
	tracer := tp.Tracer("router")
	engine.PATCH(cfg.Endpoint, func(c *gin.Context) {
		_, span := tracer.Start(c.Request.Context(), "router")
		defer span.End()
		c.Set(parentSpanKey, span)
		c.Next()
	}, hf(cfg, proxy.NoopProxy))

	for _, tc := range []struct {
		name     string
		token    string
		canceled bool
		want     int
		backend  bool
	}{
		{"valid token", sign("key-1"), false, http.StatusNoContent, true},
		{"unknown kid", sign("other"), false, http.StatusUnauthorized, false},
		{"no token", "", false, http.StatusUnauthorized, false},
		{"client gone", sign("key-1"), true, StatusClientClosedRequest, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := len(recorder.Ended())
			backendCalls = 0
			req := httptest.NewRequest(http.MethodPatch, "/orders/1", nil)
			if tc.canceled {
				ctx, cancel := context.WithCancel(req.Context())
				cancel()
				req = req.WithContext(ctx)
			}
			if tc.token != "" {
				req.Header.Set("Authorization", "Bearer "+tc.token)
			}
			w := httptest.NewRecorder()
			engine.ServeHTTP(w, req)

			if w.Code != tc.want {
				t.Errorf("status = %d, want %d", w.Code, tc.want)
				return
			}
			if (backendCalls == 1) != tc.backend {
				t.Errorf("backend calls = %d, want backend called: %t", backendCalls, tc.backend)
				return
			}

			spans := recorder.Ended()[before:]
			if len(spans) != 2 {
				t.Errorf("got %d spans, want the jwt and the router span", len(spans))
				return
			}
			jwtSpan, router := spans[0], spans[1]
			if jwtSpan.Name() != "jwt - /orders/:id" {
				t.Errorf("span name = %q", jwtSpan.Name())
				return
			}
			if jwtSpan.Parent().SpanID() != router.SpanContext().SpanID() {
				t.Error("the jwt span is not a child of the router span")
			}
		})
	}
}
