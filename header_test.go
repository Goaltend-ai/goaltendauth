package goaltendauth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

func headerJWK(key ed25519.PrivateKey) jose.JSONWebKey {
	pub := key.Public().(ed25519.PublicKey)
	return jose.JSONWebKey{Key: pub, KeyID: base64.RawURLEncoding.EncodeToString(pub), Use: "sig", Algorithm: "EdDSA"}
}

func testAssertion(key ed25519.PrivateKey, issuer, audience, subject, email string, now time.Time) (string, error) {
	kid := headerJWK(key).KeyID
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: key}, new(jose.SignerOptions).WithType("JWT").WithHeader("kid", kid))
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(map[string]any{"iss": issuer, "aud": audience, "sub": subject, "email": email, "kid": kid, "iat": now.Unix(), "exp": now.Unix() + 60})
	if err != nil {
		return "", err
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		return "", err
	}
	return jws.CompactSerialize()
}

func headerKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func headerRequest(t *testing.T, key ed25519.PrivateKey, issuer string, now time.Time) *http.Request {
	t.Helper()
	assertion, err := testAssertion(key, issuer, "app/production", "member", "member@example.com", now)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "https://app.example.com/", nil)
	r.Header.Set("X-Goaltend-Identity", assertion)
	return r
}

func TestHeaderVerifier(t *testing.T) {
	k := headerKey(t)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/goaltend-identity.json" {
			t.Errorf("wrong path %s", r.URL.Path)
		}
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{headerJWK(k)}})
	}))
	defer server.Close()
	v, err := NewVerifier(server.URL+"/", "app", "production", server.Client())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	v.now = func() time.Time { return now }
	r := headerRequest(t, k, server.URL, now)
	id, err := v.Verify(r)
	if err != nil || id != (Identity{Issuer: server.URL, Subject: "member", Email: "member@example.com"}) {
		t.Fatalf("test assertion: %v", err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: k}, new(jose.SignerOptions).WithType("JWT").WithHeader("kid", headerJWK(k).KeyID))
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]any{"iss": "wrong", "aud": "app/staging", "sub": "", "email": " ", "kid": "other", "iat": now.Unix() + 1, "exp": now.Unix() + 61} {
		t.Run(name, func(t *testing.T) {
			claims := map[string]any{"iss": server.URL, "aud": "app/production", "sub": "member", "email": "member@example.com", "kid": headerJWK(k).KeyID, "iat": now.Unix(), "exp": now.Unix() + 60}
			claims[name] = change
			payload, err := json.Marshal(claims)
			if err != nil {
				t.Fatal(err)
			}
			jws, err := signer.Sign(payload)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := jws.CompactSerialize()
			if err != nil {
				t.Fatal(err)
			}
			req := r.Clone(r.Context())
			req.Header.Set("X-Goaltend-Identity", raw)
			if _, err = v.Verify(req); err == nil {
				t.Fatal("accepted invalid claim")
			}
		})
	}
	if _, err = v.Verify(headerRequest(t, k, server.URL, now.Add(-time.Minute))); err == nil {
		t.Fatal("accepted expired assertion")
	}
	if _, err = v.Verify(headerRequest(t, k, server.URL, now.Add(time.Second))); err == nil {
		t.Fatal("accepted future assertion")
	}
	r.Header.Add("X-Goaltend-Identity", r.Header.Get("X-Goaltend-Identity"))
	if _, err = v.Verify(r); err == nil {
		t.Fatal("accepted duplicate headers")
	}
	r.Header.Del("X-Goaltend-Identity")
	r.Header.Set("X-Goaltend-User-Email", "member@example.com")
	if _, err = v.Verify(r); err == nil {
		t.Fatal("accepted email alone")
	}
}

func TestHeaderCache(t *testing.T) {
	first, next, unknown := headerKey(t), headerKey(t), headerKey(t)
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch calls.Add(1) {
		case 1:
			json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{headerJWK(first)}})
		case 2:
			json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{headerJWK(next)}})
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer server.Close()
	v, err := NewVerifier(server.URL, "app", "production", server.Client())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	v.now = func() time.Time { return now }
	for _, k := range []ed25519.PrivateKey{first, next} {
		r := headerRequest(t, k, server.URL, now)
		var wg sync.WaitGroup
		for range 10 {
			wg.Go(func() {
				if _, err := v.Verify(r); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
	}
	for range 10 {
		if _, err := v.Verify(headerRequest(t, unknown, server.URL, now)); err == nil {
			t.Fatal("accepted unknown key")
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("expected two refreshes, got %d", calls.Load())
	}
	now = now.Add(time.Hour)
	if _, err := v.Verify(headerRequest(t, next, server.URL, now)); err == nil || calls.Load() != 3 {
		t.Fatal("expired cache did not require refresh")
	}
}

func TestHeaderKeySetFailures(t *testing.T) {
	for _, issuer := range []string{"http://portal.example.com", "https://portal.example.com/path", "https://portal.example.com?x=1"} {
		if _, err := NewVerifier(issuer, "app", "production", nil); err == nil {
			t.Fatal("invalid origin")
		}
	}
	k := headerKey(t)
	for _, mode := range []string{"redirect", "duplicate", "oversize"} {
		t.Run(mode, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				keys := []jose.JSONWebKey{headerJWK(k)}
				switch mode {
				case "redirect":
					if r.URL.Path != "/other" {
						http.Redirect(w, r, "/other", http.StatusFound)
						return
					}
				case "duplicate":
					keys = append(keys, keys[0])
				case "oversize":
					w.Write([]byte(strings.Repeat(" ", 64<<10)))
				}
				json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: keys})
			}))
			defer srv.Close()
			v, err := NewVerifier(srv.URL, "app", "production", srv.Client())
			if err != nil {
				t.Fatal(err)
			}
			if _, err = v.Verify(headerRequest(t, k, srv.URL, time.Now())); err == nil {
				t.Fatal("unexpected acceptance")
			}
		})
	}
}

func TestHeaderCacheDuringPortalOutage(t *testing.T) {
	first, next := headerKey(t), headerKey(t)
	started, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch calls.Add(1) {
		case 1:
			json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{headerJWK(first)}})
			return
		case 2:
			close(started)
			<-release
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	defer unblock()
	v, err := NewVerifier(server.URL, "app", "production", server.Client())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	v.now = func() time.Time { return now }
	known := headerRequest(t, first, server.URL, now)
	unknown := headerRequest(t, next, server.URL, now)
	if _, err := v.Verify(known); err != nil {
		t.Fatal(err)
	}
	verify := func(req *http.Request) <-chan error {
		result := make(chan error, 1)
		go func() {
			_, err := v.Verify(req)
			result <- err
		}()
		return result
	}
	ctx, cancel := context.WithCancel(unknown.Context())
	defer cancel()
	pending := verify(unknown.WithContext(ctx))
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("missing key did not initiate refresh")
	}
	waiting := verify(unknown)
	cancel()
	select {
	case err := <-pending:
		if err == nil {
			t.Fatal("canceled caller accepted")
		}
	case <-time.After(time.Second):
		t.Fatal("canceled caller waited for portal")
	}
	select {
	case err := <-verify(known):
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("fresh cache hit waited for portal")
	}
	unblock()
	if err := <-waiting; err == nil {
		t.Fatal("unknown key accepted during outage")
	}
	if _, err := v.Verify(known); err != nil {
		t.Fatal("outage displaced fresh key")
	}
	if _, err := v.Verify(unknown); err == nil || calls.Load() != 2 {
		t.Fatal("failed refresh was not rate limited")
	}
	now = now.Add(time.Hour)
	if _, err := v.Verify(headerRequest(t, first, server.URL, now)); err == nil || calls.Load() != 3 {
		t.Fatal("expired key remained usable during outage")
	}
}

func TestProtect(t *testing.T) {
	k := headerKey(t)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{headerJWK(k)}})
	}))
	defer server.Close()
	v, err := NewVerifier(server.URL, "app", "production", server.Client())
	if err != nil {
		t.Fatal(err)
	}
	handler := v.Protect(func(w http.ResponseWriter, r *http.Request, id Identity) {
		if id.Subject != "member" {
			t.Error("unexpected user")
		}
		w.WriteHeader(200)
	})
	for _, tc := range []struct {
		subject, path, method string
		want                  int
	}{
		{"member", "/", "GET", 200}, {"", "/", "GET", 401}, {probeSubject, checkPath, "GET", 204},
		{probeSubject, "/", "GET", 401}, {"member", checkPath, "GET", 401}, {probeSubject, checkPath, "POST", 401},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		if tc.subject != "" {
			token, err := testAssertion(k, server.URL, "app/production", tc.subject, "member@example.com", time.Now())
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("X-Goaltend-Identity", token)
			if _, err = v.Verify(req); tc.subject == probeSubject && err == nil {
				t.Error("probe returned as person")
			}
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Error(tc, rec.Code)
		}
	}
}
