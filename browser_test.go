package goaltendauth

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"golang.org/x/oauth2"
)

const testBrowserSecret = "test-secret-for-browser-client-0123456789"
const testCallback = "https://app.example.org/callback"

func TestBrowser(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: rsaKey}, new(jose.SignerOptions).WithHeader("kid", "test"))
	if err != nil {
		t.Fatal(err)
	}
	var codes sync.Map
	var replays atomic.Int32
	mux := http.NewServeMux()
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	base := server.URL
	mux.HandleFunc("/.well-known/goaltend-identity.json", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{headerJWK(priv)}})
	})
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"issuer": base, "authorization_endpoint": base + "/oidc/authorize", "token_endpoint": base + "/oidc/token", "jwks_uri": base + "/oidc/jwks", "userinfo_endpoint": base + "/oidc/userinfo"})
	})
	mux.HandleFunc("/oidc/jwks", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &rsaKey.PublicKey, KeyID: "test", Use: "sig", Algorithm: "RS256"}}})
	})
	mux.HandleFunc("/oidc/token", func(w http.ResponseWriter, r *http.Request) {
		client, secret, ok := r.BasicAuth()
		if !ok || client != "client" || secret != testBrowserSecret || r.Method != "POST" || r.ParseForm() != nil || len(r.PostForm) != 4 || r.PostForm.Get("grant_type") != "authorization_code" || r.PostForm.Get("redirect_uri") != testCallback {
			t.Error("token exchange contract")
			w.WriteHeader(400)
			return
		}
		code := r.PostForm.Get("code")
		saved, ok := codes.LoadAndDelete(code)
		if !ok {
			replays.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(400)
			w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		q := saved.(url.Values)
		if oauth2.S256ChallengeFromVerifier(r.PostForm.Get("code_verifier")) != q.Get("code_challenge") {
			t.Error("PKCE")
			w.WriteHeader(400)
			return
		}
		claims := map[string]any{"iss": base, "aud": "client", "nonce": q.Get("nonce"), "sub": "user", "app_id": "app", "environment": "production", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix()}
		if code != "valid" {
			claims[code] = "different"
		}
		raw, _ := json.Marshal(claims)
		signed, err := signer.Sign(raw)
		if err != nil {
			t.Error(err)
			return
		}
		token, err := signed.CompactSerialize()
		if err != nil {
			t.Error(err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"id_token": token, "access_token": "opaque", "token_type": "Bearer"})
	})
	v, err := NewVerifier(base, "app", "production", server.Client())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOALTEND_IDENTITY_ISSUER", base)
	t.Setenv("GOALTEND_APP_ID", "app")
	t.Setenv("GOALTEND_ENVIRONMENT", "production")
	t.Setenv("OIDC_ISSUER", base)
	t.Setenv("OIDC_CLIENT_ID", "client")
	t.Setenv("OIDC_CLIENT_SECRET", testBrowserSecret)
	oldTransport := http.DefaultTransport
	http.DefaultTransport = server.Client().Transport
	defer func() { http.DefaultTransport = oldTransport }()
	b, err := NewBrowserFromEnv(t.Context(), testCallback)
	if err != nil {
		t.Fatal(err)
	}
	request := func(target, user string) *http.Request {
		r := httptest.NewRequest("GET", target, nil)
		if user != "" {
			assertion, err := testAssertion(priv, base, "app/production", user, "user@example.org", time.Now())
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set("X-Goaltend-Identity", assertion)
		}
		return r
	}
	const start = "https://app.example.org/start"
	if b.Start(httptest.NewRecorder(), request(start, "")) == nil {
		t.Fatal("missing proxy identity")
	}
	begin := func(code, user string) *http.Request {
		t.Helper()
		w := httptest.NewRecorder()
		if err := b.Start(w, request(start, "user")); err != nil {
			t.Fatal(err)
		}
		loc, err := w.Result().Location()
		if err != nil || w.Code != 303 || loc.Scheme+"://"+loc.Host+loc.Path != base+"/oidc/authorize" {
			t.Fatal("redirect")
		}
		q := loc.Query()
		if len(q) != 8 || q.Get("client_id") != "client" || q.Get("redirect_uri") != testCallback || q.Get("code_challenge_method") != "S256" || q.Get("response_type") != "code" || q.Get("nonce") == "" || q.Get("state") == "" || q.Get("nonce") == q.Get("state") {
			t.Fatal("authorization parameters")
		}
		cookies := w.Result().Cookies()
		if len(cookies) != 1 {
			t.Fatal("cookie")
		}
		cookie := cookies[0]
		if !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || cookie.Domain != "" || cookie.Path != "/" || cookie.MaxAge != 300 || cookie.Value == q.Get("state") {
			t.Fatal("cookie attributes")
		}
		codes.Store(code, q)
		r := request(testCallback+"?code="+code+"&state="+q.Get("state"), user)
		r.AddCookie(cookie)
		return r
	}
	reject := func(r *http.Request) {
		t.Helper()
		if id, err := b.Finish(httptest.NewRecorder(), r); err == nil || id.Subject != "" {
			t.Fatal("unexpected callback success")
		}
	}
	for _, claim := range []string{"iss", "sub", "aud", "app_id", "environment", "nonce"} {
		reject(begin(claim, "user"))
	}
	reject(begin("missing", ""))
	reject(begin("switch", "other"))
	for _, change := range []func(*http.Request){
		func(r *http.Request) { r.Host = "wrong.example.org" },
		func(r *http.Request) { r.URL.Path = "/elsewhere" },
		func(r *http.Request) { r.URL.Scheme = "http" },
		func(r *http.Request) { r.URL.RawQuery += "&state=second" },
		func(r *http.Request) { r.URL.RawQuery = "state=wrong&code=bad" },
		func(r *http.Request) { r.Header.Del("Cookie") },
		func(r *http.Request) {
			cookie, _ := r.Cookie(browserCookie)
			f, err := b.open(cookie.Value)
			if err != nil {
				t.Fatal(err)
			}
			f.Expires = time.Now().Add(-time.Second).Unix()
			cookie.Value, err = b.seal(f)
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Del("Cookie")
			r.AddCookie(cookie)
		},
		func(r *http.Request) {
			cookie, _ := r.Cookie(browserCookie)
			changed := "A"
			if strings.HasPrefix(cookie.Value, "A") {
				changed = "B"
			}
			cookie.Value = changed + cookie.Value[1:]
			r.Header.Del("Cookie")
			r.AddCookie(cookie)
		},
	} {
		r := begin("bad", "user")
		change(r)
		reject(r)
	}
	r := begin("valid", "user")
	w := httptest.NewRecorder()
	if _, err := NewBrowser(t.Context(), v, "client", "short", testCallback, server.Client()); err == nil {
		t.Fatal("accepted short secret")
	}
	rotated, err := NewBrowser(t.Context(), v, "client", testBrowserSecret+"-rotated", testCallback, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = rotated.Finish(httptest.NewRecorder(), r); err == nil {
		t.Fatal("rotated secret accepted old cookie")
	}
	// A new instance has no in-process state from Start.
	replica, err := NewBrowser(t.Context(), v, "client", testBrowserSecret, testCallback, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	id, err := replica.Finish(w, r)
	if err != nil || id.Subject != "user" || id.Issuer != base || id.Email != "user@example.org" || len(w.Result().Cookies()) != 1 || w.Result().Cookies()[0].MaxAge != -1 {
		t.Fatal("finish", err)
	}
	reject(r)
	if replays.Load() != 1 {
		t.Fatal("issuer did not reject replay")
	}
}

func TestBrowserCookieScope(t *testing.T) {
	config := [5]string{"client", "https://portal.example", testCallback, "app", "production"}
	instance := func(values [5]string) *Browser {
		aead, err := flowCipher(testBrowserSecret, values[0], values[1], values[2], values[3], values[4])
		if err != nil {
			t.Fatal(err)
		}
		return &Browser{flows: aead}
	}
	b := instance(config)
	flow := browserFlow{Subject: "user", State: "state", Nonce: "nonce", Verifier: "verifier", Expires: time.Now().Add(time.Minute).Unix()}
	cookie, err := b.seal(flow)
	if err != nil {
		t.Fatal(err)
	}
	second, err := b.seal(flow)
	if err != nil || second == cookie {
		t.Fatal("missing randomized encryption")
	}
	if got, err := instance(config).open(cookie); err != nil || got != flow {
		t.Fatal("same registration failed")
	}
	for i := range config {
		changed := config
		changed[i] += "-changed"
		if _, err := instance(changed).open(cookie); err == nil {
			t.Fatalf("registration field %d not bound", i)
		}
	}
}

func TestBrowserPinnedDiscovery(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := "https://" + r.Host
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"issuer": base, "authorization_endpoint": base + "/oidc/authorize", "token_endpoint": base + "/wrong", "jwks_uri": base + "/oidc/jwks", "userinfo_endpoint": base + "/oidc/userinfo"})
	}))
	defer server.Close()
	v, err := NewVerifier(server.URL, "app", "production", server.Client())
	if err != nil {
		t.Fatal(err)
	}
	for _, callback := range []string{testCallback, strings.Replace(testCallback, "https:", "http:", 1), testCallback + "?next=/"} {
		if _, err := NewBrowser(t.Context(), v, "client", testBrowserSecret, callback, server.Client()); err == nil {
			t.Fatal("accepted mismatched endpoint or callback")
		}
	}
}
