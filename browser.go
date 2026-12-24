package goaltendauth

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	browserCookie   = "__Host-goaltend-oidc"
	browserLifetime = 5 * time.Minute
	maxFlowCookie   = 3800
)

var errBrowser = errors.New("goaltendauth: browser sign-in failed")

type browserFlow struct {
	Subject, State, Nonce, Verifier string
	Expires                         int64
}

// Browser handles confidential web client sign-in behind the Goaltend proxy.
// Replicas with identical configuration can finish each other's flows within
// five minutes. Client secret rotation invalidates pending sign-ins.
type Browser struct {
	proxy    *Verifier
	client   *http.Client
	oauth    oauth2.Config
	callback *url.URL
	tokens   *oidc.IDTokenVerifier
	flows    cipher.AEAD
}

// NewBrowser discovers the configured portal and pins the endpoints to its
// HTTPS origin. Pass nil for client to use the default transport. The callback
// must exactly match the HTTPS URL registered for this environment.
// Use the issuer-generated high-entropy client secret (minimum 32 bytes).
func NewBrowser(ctx context.Context, v *Verifier, clientID, secret, callback string, client *http.Client) (*Browser, error) {
	invalid := errors.New("goaltendauth: invalid browser client configuration")
	if v == nil || v.appID == "" || v.environment == "" || strings.TrimSpace(clientID) == "" || len(strings.TrimSpace(secret)) < 32 {
		return nil, invalid
	}
	issuer, err := url.Parse(v.issuer)
	if err != nil || issuer.Hostname() == "" || v.issuer != "https://"+issuer.Host {
		return nil, invalid
	}
	u, err := url.Parse(callback)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path == "" ||
		(u.Path != path.Clean(u.Path) && u.Path != path.Clean(u.Path)+"/") ||
		strings.ContainsAny(callback, "?#\\%") || u.String() != callback || len(callback) > 1024 {
		return nil, invalid
	}

	flows, err := flowCipher(secret, clientID, v.issuer, callback, v.appID, v.environment)
	if err != nil {
		return nil, invalid
	}

	// No cookie jar or redirects, including for discovery and signing keys.
	c := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if client != nil {
		c.Transport = client.Transport
		if client.Timeout > 0 && client.Timeout < c.Timeout {
			c.Timeout = client.Timeout
		}
	}
	provider, err := oidc.NewProvider(oidc.ClientContext(ctx, c), v.issuer)
	discovery := errors.New("goaltendauth: portal discovery failed")
	if err != nil {
		return nil, discovery
	}
	var metadata struct {
		Issuer   string `json:"issuer"`
		Keys     string `json:"jwks_uri"`
		UserInfo string `json:"userinfo_endpoint"`
	}
	ep := provider.Endpoint()
	if provider.Claims(&metadata) != nil || metadata.Issuer != v.issuer ||
		metadata.Keys != v.issuer+"/oidc/jwks" || metadata.UserInfo != v.issuer+"/oidc/userinfo" ||
		ep.AuthURL != v.issuer+"/oidc/authorize" || ep.TokenURL != v.issuer+"/oidc/token" {
		return nil, discovery
	}
	ep.AuthStyle = oauth2.AuthStyleInHeader
	cfg := oauth2.Config{ClientID: clientID, ClientSecret: secret, Endpoint: ep, RedirectURL: callback, Scopes: []string{oidc.ScopeOpenID, "email"}}
	tokens := provider.Verifier(&oidc.Config{ClientID: clientID, SupportedSigningAlgs: []string{oidc.RS256}})
	return &Browser{proxy: v, client: c, oauth: cfg, callback: u, tokens: tokens, flows: flows}, nil
}

func (b *Browser) identity(r *http.Request) (Identity, error) {
	// Behind ingress the request target is origin-form and TLS has
	// already terminated. Validate the origin too for absolute request URLs.
	if r.Method != http.MethodGet || r.Host != b.callback.Host ||
		(r.URL.IsAbs() && (r.URL.Scheme != "https" || r.URL.Host != b.callback.Host || r.URL.User != nil)) {
		return Identity{}, errBrowser
	}
	id, err := b.proxy.Verify(r)
	if err != nil || id.Subject == "" || id.Issuer != b.proxy.issuer {
		return Identity{}, errBrowser
	}
	return id, nil
}

// The versioned, length-unambiguous context separates cookie encryption
// from client authentication and binds each key to one registration.
func flowCipher(secret, clientID, issuer, callback, appID, environment string) (cipher.AEAD, error) {
	info, err := json.Marshal([]string{"goaltendauth/browser/v1", clientID, issuer, callback, appID, environment})
	if err != nil {
		return nil, err
	}
	key, err := hkdf.Key(sha256.New, []byte(secret), nil, string(info), 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func (b *Browser) seal(f browserFlow) (string, error) {
	raw, err := json.Marshal(f)
	if err != nil {
		return "", errBrowser
	}
	sealed := b.flows.Seal(nil, nil, raw, []byte(browserCookie))
	if base64.RawURLEncoding.EncodedLen(len(sealed)) > maxFlowCookie {
		return "", errBrowser
	}
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

func (b *Browser) open(value string) (browserFlow, error) {
	if len(value) > maxFlowCookie {
		return browserFlow{}, errBrowser
	}
	sealed, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil {
		return browserFlow{}, errBrowser
	}
	raw, err := b.flows.Open(nil, nil, sealed, []byte(browserCookie))
	if err != nil {
		return browserFlow{}, errBrowser
	}
	var f browserFlow
	if json.Unmarshal(raw, &f) != nil || f.Expires <= time.Now().Unix() || f.State == "" || f.Nonce == "" || f.Verifier == "" {
		return browserFlow{}, errBrowser
	}
	return f, nil
}

func setBrowserCookie(w http.ResponseWriter, key string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: browserCookie, Value: key, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: maxAge})
}

// Start verifies the current proxy identity and redirects to the portal.
// A short-lived encrypted cookie carries the flow across replicas.
func (b *Browser) Start(w http.ResponseWriter, r *http.Request) error {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	id, err := b.identity(r)
	if err != nil {
		return err
	}
	now := time.Now()
	f := browserFlow{
		Subject:  id.Subject,
		State:    oauth2.GenerateVerifier(),
		Nonce:    oauth2.GenerateVerifier(),
		Verifier: oauth2.GenerateVerifier(),
		Expires:  now.Add(browserLifetime).Unix(),
	}
	key, err := b.seal(f)
	if err != nil {
		return errBrowser
	}
	setBrowserCookie(w, key, int(browserLifetime.Seconds()))
	w.Header().Set("Location", b.oauth.AuthCodeURL(f.State, oauth2.S256ChallengeOption(f.Verifier), oidc.Nonce(f.Nonce)))
	w.WriteHeader(http.StatusSeeOther)
	return nil
}

// Finish clears the flow cookie. The issuer enforces one-time code use. It returns
// the verified proxy identity only after the ID token confirms the same user,
// app and environment. Continue to call Verify on protected requests.
func (b *Browser) Finish(w http.ResponseWriter, r *http.Request) (Identity, error) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	id, err := b.identity(r)
	if err != nil || r.URL.EscapedPath() != b.callback.Path || len(r.URL.RawQuery) > 2048 {
		return Identity{}, errBrowser
	}
	cookies := r.CookiesNamed(browserCookie)
	if len(cookies) != 1 {
		return Identity{}, errBrowser
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(q) != 2 || len(q["state"]) != 1 || len(q["code"]) != 1 || q.Get("code") == "" {
		return Identity{}, errBrowser
	}
	f, err := b.open(cookies[0].Value)
	setBrowserCookie(w, "", -1)
	if err != nil || f.Subject != id.Subject || f.State != q.Get("state") {
		return Identity{}, errBrowser
	}
	ctx := oidc.ClientContext(r.Context(), b.client)
	token, err := b.oauth.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(f.Verifier))
	if err != nil || token.RefreshToken != "" {
		return Identity{}, errBrowser
	}
	raw, _ := token.Extra("id_token").(string)
	signed, err := b.tokens.Verify(ctx, raw)
	if err != nil || signed.Issuer != id.Issuer || signed.Subject != id.Subject || signed.Nonce != f.Nonce || len(signed.Audience) != 1 {
		return Identity{}, errBrowser
	}
	var claims struct {
		AppID       string `json:"app_id"`
		Environment string `json:"environment"`
	}
	if signed.Claims(&claims) != nil || claims.AppID != b.proxy.appID || claims.Environment != b.proxy.environment {
		return Identity{}, errBrowser
	}
	return id, nil
}
