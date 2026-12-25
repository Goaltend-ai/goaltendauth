// Package goaltendauth verifies identity assertions issued by Goaltend ingress.
package goaltendauth

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/json"
)

// Identity identifies a user by Issuer and Subject. Email is display metadata.
type Identity struct {
	Issuer, Subject, Email string
}

// Verifier is scoped to one app environment. Reuse it across requests.
type Verifier struct {
	issuer, appID, environment string
	client                     *http.Client
	now                        func() time.Time

	mu                  sync.Mutex
	refreshing          chan struct{}
	keys                map[string]ed25519.PublicKey
	expires, retryAfter time.Time
}

var errAssertion = errors.New("Goaltend identity verification failed")

// NewVerifier pins the HTTPS portal origin and immutable app audience.
// The optional client supplies the transport. Key fetches never follow redirects.
func NewVerifier(issuer, appID, environment string, client *http.Client) (*Verifier, error) {
	u, err := url.Parse(issuer)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || strings.ContainsAny(issuer, "?#") {
		return nil, errors.New("expected a Goaltend HTTPS portal origin")
	}
	for _, part := range []string{appID, environment} {
		if part == "" || strings.ContainsAny(part, "/ \t\r\n") {
			return nil, errors.New("invalid Goaltend app or environment")
		}
	}
	if client == nil {
		client = http.DefaultClient
	}
	c := &http.Client{Transport: client.Transport, Timeout: client.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &Verifier{issuer: strings.TrimSuffix(issuer, "/"), appID: appID, environment: environment, client: c, now: time.Now}, nil
}

// Verify authenticates exactly one X-Goaltend-Identity assertion.
// Callers must deny access on error, even if a plain email header is present.
func (v *Verifier) Verify(r *http.Request) (Identity, error) {
	id, err := v.verifyUser(r)
	if id.Subject == probeSubject {
		return Identity{}, errAssertion
	}
	return id, err
}

func (v *Verifier) verifyUser(r *http.Request) (Identity, error) {
	c, err := v.verify(r, "X-Goaltend-Identity", "X-Goaltend-Service-Identity", "JWT")
	var email string
	if err != nil || c.Principal != nil || json.Unmarshal(c.Email, &email) != nil || strings.TrimSpace(email) == "" {
		return Identity{}, errAssertion
	}
	return Identity{Issuer: c.Iss, Subject: c.Sub, Email: email}, nil
}

// Service identifies a machine. It has no human email or session.
type Service struct{ Issuer, Subject string }

var servicePath = regexp.MustCompile(`^(/[A-Za-z0-9_~-][A-Za-z0-9._~-]*)+$`)

// VerifyService verifies the original request before any routing rewrites.
func (v *Verifier) VerifyService(r *http.Request) (Service, error) {
	if r == nil || r.URL == nil || (r.Method != "GET" && r.Method != "POST") {
		return Service{}, errAssertion
	}
	path, _, _ := strings.Cut(r.RequestURI, "?")
	if path != r.URL.Path || len(path) > 200 || !servicePath.MatchString(path) {
		return Service{}, errAssertion
	}
	c, err := v.verify(r, "X-Goaltend-Service-Identity", "X-Goaltend-Identity", "goaltend-service+jwt")
	var principal string
	if err != nil || c.Email != nil || json.Unmarshal(c.Principal, &principal) != nil || principal != "machine" || c.Method != r.Method || c.Path != path {
		return Service{}, errAssertion
	}
	return Service{Issuer: c.Iss, Subject: c.Sub}, nil
}

type claims struct {
	Iss       string          `json:"iss"`
	Aud       string          `json:"aud"`
	Sub       string          `json:"sub"`
	Email     json.RawMessage `json:"email"`
	Principal json.RawMessage `json:"principal_type"`
	Method    string          `json:"method"`
	Path      string          `json:"path"`
	Kid       string          `json:"kid"`
	Iat       *int64          `json:"iat"`
	Exp       *int64          `json:"exp"`
}

func (v *Verifier) verify(r *http.Request, header, other, typ string) (claims, error) {
	if v == nil || v.client == nil || r == nil {
		return claims{}, errAssertion
	}
	if len(r.Header.Values(other)) != 0 {
		return claims{}, errAssertion
	}
	values := r.Header.Values(header)
	if len(values) != 1 || len(values[0]) > 8192 {
		return claims{}, errAssertion
	}
	token, err := jose.ParseSignedCompact(values[0], []jose.SignatureAlgorithm{jose.EdDSA})
	if err != nil || len(token.Signatures) != 1 {
		return claims{}, errAssertion
	}
	h := token.Signatures[0].Protected
	if strings.TrimSpace(h.KeyID) == "" || h.ExtraHeaders[jose.HeaderType] != typ || h.JSONWebKey != nil {
		return claims{}, errAssertion
	}
	key := v.key(r.Context(), h.KeyID)
	if key == nil {
		return claims{}, errAssertion
	}
	raw, err := token.Verify(key)
	if err != nil {
		return claims{}, errAssertion
	}
	var c claims
	if json.Unmarshal(raw, &c) != nil || c.Kid != h.KeyID ||
		c.Iss != v.issuer || c.Aud != v.appID+"/"+v.environment ||
		strings.TrimSpace(c.Sub) == "" ||
		c.Iat == nil || c.Exp == nil {
		return claims{}, errAssertion
	}
	now := v.now().Unix()
	if *c.Iat > now || *c.Exp <= now || *c.Exp-*c.Iat != 60 {
		return claims{}, errAssertion
	}
	return c, nil
}

// Cache misses share a single bounded refresh. Fresh keys remain available
// during a refresh, even if the portal is unreachable.
func (v *Verifier) key(ctx context.Context, kid string) ed25519.PublicKey {
	v.mu.Lock()
	now := v.now()
	fresh := now.Before(v.expires)
	if key := v.keys[kid]; fresh && key != nil {
		v.mu.Unlock()
		return key
	}
	done := v.refreshing
	if done == nil {
		if now.Before(v.retryAfter) || ctx.Err() != nil {
			v.mu.Unlock()
			return nil
		}
		done = make(chan struct{})
		v.refreshing = done
		// One caller leaving must not cancel the other callers' fetch.
		go v.refresh(kid, fresh)
	}
	v.mu.Unlock()

	select {
	case <-ctx.Done():
		return nil
	case <-done:
		v.mu.Lock()
		defer v.mu.Unlock()
		if v.now().Before(v.expires) {
			return v.keys[kid]
		}
		return nil
	}
}

func (v *Verifier) refresh(kid string, fresh bool) {
	keys := v.fetch(context.Background())
	v.mu.Lock()
	defer v.mu.Unlock()
	now := v.now()
	v.retryAfter = now.Add(5 * time.Second)
	if keys != nil {
		v.keys = keys
		v.expires = now.Add(time.Hour)
		// Permit immediate rotation after a successful cold load.
		if !fresh && keys[kid] != nil {
			v.retryAfter = time.Time{}
		}
	}
	close(v.refreshing)
	v.refreshing = nil
}

func (v *Verifier) fetch(ctx context.Context) map[string]ed25519.PublicKey {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.issuer+"/.well-known/goaltend-identity.json", nil)
	if err != nil {
		return nil
	}
	res, err := v.client.Do(req)
	if err != nil {
		return nil
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil
	}
	const limit = 64 << 10
	body, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || len(body) > limit {
		return nil
	}
	var set jose.JSONWebKeySet
	if json.Unmarshal(body, &set) != nil || len(set.Keys) == 0 || len(set.Keys) > 128 {
		return nil
	}
	keys := make(map[string]ed25519.PublicKey, len(set.Keys))
	for _, jwk := range set.Keys {
		key, ok := jwk.Key.(ed25519.PublicKey)
		if !ok || len(key) != ed25519.PublicKeySize || jwk.Use != "sig" || jwk.Algorithm != "EdDSA" || strings.TrimSpace(jwk.KeyID) == "" || keys[jwk.KeyID] != nil {
			return nil
		}
		keys[jwk.KeyID] = key
	}
	return keys
}
