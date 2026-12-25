package goaltendauth

import (
	"encoding/base64"
	"encoding/json"
	"github.com/go-jose/go-jose/v4"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

type vector struct {
	Name, Token string
	Accept      bool
	KeyCount    int
	Expected    *Identity
}
type suite struct {
	Now   int64
	Keys  []jose.JSONWebKey
	Cases []vector
}

// Generate only public fixtures. Signing keys live only during this test.
func TestSharedVectors(t *testing.T) {
	const path = "testdata/identity.json"
	const issuer = "https://portal.example"
	var s suite
	if os.Getenv("GENERATE_IDENTITY_FIXTURES") == "1" {
		s.Now = 1800000000
		k, next := headerKey(t), headerKey(t)
		s.Keys = []jose.JSONWebKey{headerJWK(k), headerJWK(next)}
		add := func(name, token string, accept bool, n int) {
			var expected *Identity
			if accept {
				expected = &Identity{issuer, "member", "member@example.org"}
			}
			s.Cases = append(s.Cases, vector{name, token, accept, n, expected})
		}
		sign := func(base, aud string, offset int64) string {
			token, err := testAssertion(k, base, aud, "member", "member@example.org", time.Unix(s.Now+offset, 0))
			if err != nil {
				t.Fatal(err)
			}
			return token
		}
		const audience = "studio/production"
		valid := sign(issuer, audience, 0)
		add("valid", valid, true, 1)
		for _, probe := range []struct {
			name, aud string
			offset    int64
		}{
			{"deployment probe", audience, 0}, {"wrong audience probe", "studio/staging", 0}, {"expired probe", audience, -300},
		} {
			token, err := testAssertion(k, issuer, probe.aud, probeSubject, "identity-check@example.invalid", time.Unix(s.Now+probe.offset, 0))
			if err != nil {
				t.Fatal(err)
			}
			add(probe.name, token, false, 1)
		}
		add("wrong app", sign(issuer, "other/production", 0), false, 1)
		add("wrong environment", sign(issuer, "studio/staging", 0), false, 1)
		add("wrong issuer", sign("https://other.example", audience, 0), false, 1)
		add("expired", sign(issuer, audience, -60), false, 1)
		add("future", sign(issuer, audience, 1), false, 1)
		parts := strings.Split(valid, ".")
		raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
		variant := func(name, typ string, embedded bool, changes map[string]any) {
			var c map[string]any
			if err := json.Unmarshal(raw, &c); err != nil {
				t.Fatal(err)
			}
			for field, value := range changes {
				if value == nil {
					delete(c, field)
				} else {
					c[field] = value
				}
			}
			opts := new(jose.SignerOptions).WithHeader("kid", s.Keys[0].KeyID)
			if typ != "" {
				opts.WithType(jose.ContentType(typ))
			}
			if embedded {
				opts.WithHeader("jwk", s.Keys[0])
			}
			signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: k}, opts)
			if err != nil {
				t.Fatal(err)
			}
			payload, err := json.Marshal(c)
			if err != nil {
				t.Fatal(err)
			}
			j, err := signer.Sign(payload)
			if err != nil {
				t.Fatal(err)
			}
			compact, err := j.CompactSerialize()
			if err != nil {
				t.Fatal(err)
			}
			add(name, compact, false, 1)
			if name == "embedded key" {
				add("noncompact", j.FullSerialize(), false, 1)
			}
		}
		variant("short lifetime", "JWT", false, map[string]any{"exp": s.Now + 59})
		variant("different key claim", "JWT", false, map[string]any{"kid": "different"})
		variant("missing type", "", false, nil)
		variant("wrong type", "other", false, nil)
		variant("array audience", "JWT", false, map[string]any{"aud": []string{audience}})
		variant("fractional times", "JWT", false, map[string]any{"iat": float64(s.Now) - 0.5, "exp": float64(s.Now) + 59.5})
		variant("string times", "JWT", false, map[string]any{"iat": "1800000000", "exp": "1800000060"})
		variant("blank subject", "JWT", false, map[string]any{"sub": " "})
		variant("blank email", "JWT", false, map[string]any{"email": " "})
		variant("missing email", "JWT", false, map[string]any{"email": nil})
		variant("embedded key", "JWT", true, nil)
		add("noncompact valid claims", valid+".extra", false, 1)
		sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
		sig[0] ^= 1
		add("signature mismatch", parts[0]+"."+parts[1]+"."+base64.RawURLEncoding.EncodeToString(sig), false, 1)
		add("wrong algorithm", base64.RawURLEncoding.EncodeToString([]byte(`{"typ":"JWT","alg":"RS256","kid":"`+s.Keys[0].KeyID+`"}`))+"."+parts[1]+"."+parts[2], false, 1)
		rotated, err := testAssertion(next, issuer, audience, "member", "member@example.org", time.Unix(s.Now, 0))
		if err != nil {
			t.Fatal(err)
		}
		add("unknown key", rotated, false, 1)
		add("published key", rotated, true, 2)
		data, err := json.MarshalIndent(s, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(data, &s); err != nil || len(s.Cases) < 23 {
		t.Fatal("invalid fixture")
	}
	for _, tc := range s.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: s.Keys[:tc.KeyCount]})
			}))
			defer server.Close()
			client := server.Client()
			client.Transport = vectorTransport{client.Transport, strings.TrimPrefix(server.URL, "https://")}
			v, err := NewVerifier(issuer, "studio", "production", client)
			if err != nil {
				t.Fatal(err)
			}
			v.now = func() time.Time { return time.Unix(s.Now, 0) }
			req := httptest.NewRequest("GET", "/", nil)
			req.Header.Set("X-Goaltend-Identity", tc.Token)
			got, err := v.Verify(req)
			check := httptest.NewRequest("GET", checkPath, nil)
			check.Header = req.Header.Clone()
			w := httptest.NewRecorder()
			v.Protect(func(http.ResponseWriter, *http.Request, Identity) { t.Fatal("probe reached app") }).ServeHTTP(w, check)
			want := 401
			if tc.Name == "deployment probe" {
				want = 204
			}
			if w.Code != want {
				t.Fatal(w.Code)
			}
			serviceReq := httptest.NewRequest("POST", "/metrics", nil)
			serviceReq.Header.Set("X-Goaltend-Service-Identity", tc.Token)
			if _, e := v.VerifyService(serviceReq); e == nil {
				t.Fatal("accepted user as machine")
			}
			if tc.Accept && (tc.Expected == nil || got != *tc.Expected) {
				t.Fatal("unexpected identity")
			}
			if (err == nil) != tc.Accept {
				t.Fatal("unexpected result")
			}
		})
	}
}

type vectorTransport struct {
	http.RoundTripper
	host string
}

func (v vectorTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	c := r.Clone(r.Context())
	c.URL.Host = v.host
	return v.RoundTripper.RoundTrip(c)
}
