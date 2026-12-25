package goaltendauth

import (
	"context"
	"fmt"
	"os"
	"strings"
)

// NewVerifierFromEnv reads the audience and issuer supplied by the platform.
func NewVerifierFromEnv() (*Verifier, error) {
	settings, err := requiredEnv("GOALTEND_IDENTITY_ISSUER", "GOALTEND_APP_ID", "GOALTEND_ENVIRONMENT")
	if err != nil {
		return nil, err
	}
	return NewVerifier(settings[0], settings[1], settings[2], nil)
}

// NewBrowserFromEnv uses the same platform audience and the registration for
// this deployment. The caller must supply the exact registered callback.
func NewBrowserFromEnv(ctx context.Context, callback string) (*Browser, error) {
	v, err := NewVerifierFromEnv()
	if err != nil {
		return nil, err
	}
	settings, err := requiredEnv("OIDC_ISSUER", "OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET")
	if err != nil {
		return nil, err
	}
	if settings[0] != v.issuer {
		return nil, fmt.Errorf("OIDC_ISSUER differs from the platform identity issuer")
	}
	return NewBrowser(ctx, v, settings[1], settings[2], callback, nil)
}

func requiredEnv(names ...string) ([]string, error) {
	values := make([]string, len(names))
	for i, name := range names {
		values[i] = strings.TrimSpace(os.Getenv(name))
		if values[i] == "" {
			return nil, fmt.Errorf("missing %s: check registration and redeploy the app", name)
		}
	}
	return values, nil
}
