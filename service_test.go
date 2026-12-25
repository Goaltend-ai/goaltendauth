package goaltendauth

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

type serviceCase struct {
	Name, Token, Method, Target string
	KeyCount                    int
	Accept                      bool
}

type serviceSuite struct {
	Now   int64
	Keys  []jose.JSONWebKey
	Cases []serviceCase
}

const serviceIssuer = "https://portal.example"

// Like the user fixtures, this file contains public keys and signed test data only.
func generateServiceCases(t *testing.T) serviceSuite {
	const typ = "goaltend-service+jwt"
	key, next := headerKey(t), headerKey(t)
	s := serviceSuite{Now: 1800000000, Keys: []jose.JSONWebKey{headerJWK(key), headerJWK(next)}}
	sign := func(kind string, changes map[string]any, rotated bool) string {
		k := key
		if rotated {
			k = next
		}
		kid := headerJWK(k).KeyID
		payload := map[string]any{"iss": serviceIssuer, "aud": "studio/production", "sub": "collector", "kid": kid, "iat": s.Now, "exp": s.Now + 60, "principal_type": "machine", "method": "POST", "path": "/metrics"}
		for field, v := range changes {
			if v == nil {
				delete(payload, field)
			} else {
				payload[field] = v
			}
		}
		opts := new(jose.SignerOptions).WithType(jose.ContentType(kind)).WithHeader("kid", kid)
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: k}, opts)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		obj, err := signer.Sign(raw)
		if err != nil {
			t.Fatal(err)
		}
		token, err := obj.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	valid := sign(typ, nil, false)
	add := func(name, token, method, target string, count int, accept bool) {
		s.Cases = append(s.Cases, serviceCase{name, token, method, target, count, accept})
	}
	add("valid", valid, "POST", "/metrics", 1, true)
	add("query", valid, "POST", "/metrics?x=1", 1, true)
	add("GET", sign(typ, map[string]any{"method": "GET"}, false), "GET", "/metrics", 1, true)
	add("other route", valid, "POST", "/analysis", 1, false)
	add("other method", valid, "GET", "/metrics", 1, false)
	add("encoded path", valid, "POST", "/%6Detrics", 1, false)
	add("HEAD", valid, "HEAD", "/metrics", 1, false)
	add("wrong type", sign("JWT", nil, false), "POST", "/metrics", 1, false)
	add("mixed claims", sign("JWT", map[string]any{"email": "member@example.org"}, false), "POST", "/metrics", 1, false)
	for _, v := range []struct {
		name   string
		claims map[string]any
	}{
		{"user principal", map[string]any{"principal_type": "user"}},
		{"missing principal", map[string]any{"principal_type": nil}},
		{"email", map[string]any{"email": "member@example.org"}},
		{"missing subject", map[string]any{"sub": nil}},
		{"missing path", map[string]any{"path": nil}},
		{"wrong key", map[string]any{"kid": "other"}},
		{"wrong issuer", map[string]any{"iss": "https://other.example"}},
		{"wrong app", map[string]any{"aud": "another/production"}},
		{"wrong environment", map[string]any{"aud": "studio/staging"}},
		{"expired", map[string]any{"iat": s.Now - 60, "exp": s.Now}},
		{"future", map[string]any{"iat": s.Now + 1, "exp": s.Now + 61}},
		{"wrong lifetime", map[string]any{"exp": s.Now + 61}},
	} {
		add(v.name, sign(typ, v.claims, false), "POST", "/metrics", 1, false)
	}
	rotated := sign(typ, nil, true)
	add("unknown key", rotated, "POST", "/metrics", 1, false)
	add("rotated key", rotated, "POST", "/metrics", 2, true)
	return s
}

func TestServiceVectors(t *testing.T) {
	const path = "testdata/service.json"
	if os.Getenv("GENERATE_SERVICE_FIXTURES") == "1" {
		raw, err := json.MarshalIndent(generateServiceCases(t), "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, raw, 0644); err != nil {
			t.Fatal(err)
		}
	}
	var s serviceSuite
	raw, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(raw, &s) != nil || len(s.Cases) < 23 {
		t.Fatal("invalid service fixtures")
	}
	for _, tc := range s.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			v, err := NewVerifier(serviceIssuer, "studio", "production", nil)
			if err != nil {
				t.Fatal(err)
			}
			v.now = func() time.Time { return time.Unix(s.Now, 0) }
			v.keys = make(map[string]ed25519.PublicKey)
			for _, k := range s.Keys[:tc.KeyCount] {
				v.keys[k.KeyID] = k.Key.(ed25519.PublicKey)
			}
			v.expires = v.now().Add(time.Hour)
			v.retryAfter = v.expires
			req := httptest.NewRequest(tc.Method, tc.Target, nil)
			req.Header.Set("X-Goaltend-Service-Identity", tc.Token)
			got, err := v.VerifyService(req)
			if (err == nil) != tc.Accept || tc.Accept && got != (Service{serviceIssuer, "collector"}) {
				t.Fatal("unexpected machine result")
			}
			req.Header.Set("X-Goaltend-Identity", tc.Token)
			if _, err = v.VerifyService(req); err == nil {
				t.Fatal("accepted mixed headers")
			}
			req.Header.Del("X-Goaltend-Service-Identity")
			if _, err = v.Verify(req); err == nil {
				t.Fatal("accepted machine as user")
			}
		})
	}
}
