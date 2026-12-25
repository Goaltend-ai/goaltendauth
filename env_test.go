package goaltendauth

import (
	"strings"
	"testing"
)

func TestEnvironmentSettings(t *testing.T) {
	const issuer = "https://portal.example.org"
	settings := map[string]string{"GOALTEND_IDENTITY_ISSUER": issuer + "/", "GOALTEND_APP_ID": "app", "GOALTEND_ENVIRONMENT": "stage", "OIDC_ISSUER": issuer, "OIDC_CLIENT_ID": "client", "OIDC_CLIENT_SECRET": testBrowserSecret}
	for k, v := range settings {
		t.Setenv(k, " "+v+" ")
	}
	v, err := NewVerifierFromEnv()
	if err != nil || v.issuer != issuer || v.environment != "stage" || v.appID != "app" {
		t.Fatal("incorrect environment", err)
	}
	for k := range settings {
		t.Run(k, func(t *testing.T) {
			t.Setenv(k, " ")
			if _, err := NewBrowserFromEnv(t.Context(), testCallback); err == nil || !strings.Contains(err.Error(), k) || strings.Contains(err.Error(), testBrowserSecret) {
				t.Fatal("expected missing setting name only")
			}
		})
	}
	t.Setenv("OIDC_ISSUER", "https://other.example.org")
	if _, err := NewBrowserFromEnv(t.Context(), testCallback); err == nil || !strings.Contains(err.Error(), "differs") {
		t.Fatal("mismatched issuer")
	}
	t.Setenv("OIDC_ISSUER", issuer)
	if _, err := NewBrowserFromEnv(t.Context(), ""); err == nil {
		t.Fatal("missing callback")
	}
}
