# Goaltend web authentication for Go

Install the Go client with `go get github.com/Goaltend-ai/goaltendauth@v0.2.0`.
Run the tests from this directory with `GOWORK=off go test -race ./...`
and `GOWORK=off go vet ./...`.

## Signed requests

Keep the application behind Goaltend sign-in and enable signed identity
for its environment. Redeploy older releases to receive the platform settings
`GOALTEND_IDENTITY_ISSUER`, `GOALTEND_APP_ID` and `GOALTEND_ENVIRONMENT`.
Missing settings stop startup. Keep the explicit constructors for custom transports.
Create one verifier at startup and reuse it across requests.

```go
verifier, err := goaltendauth.NewVerifierFromEnv()
if err != nil {
    return err
}
mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
    id, err := verifier.Verify(r)
    if err != nil {
        http.Error(w, "Sign-in required", http.StatusUnauthorized)
        return
    }
    serveAccount(w, r, id.Issuer, id.Subject)
})
```

Use the issuer and subject together to look up the account. Email is
display information. Check application permissions before returning data.
Deny access on verification errors. Keep validating subsequent requests,
including requests carrying an app cookie.

## Confidential browser clients

For a web app that also needs an OpenID Connect code exchange, register
an exact HTTPS callback for the same environment. Keep the client secret
on the server. Create one shared browser client with
`goaltendauth.NewBrowserFromEnv(ctx, callback)`.
It requires the registered OIDC_ISSUER, OIDC_CLIENT_ID and OIDC_CLIENT_SECRET.
The registration issuer must match the platform issuer.
Call `Start(w, r)` on a protected GET to redirect the user and
`Finish(w, r)` on the registered GET callback. Handle errors from both
methods by denying access. The proxy and ID token subjects must match.

The browser receives a five-minute encrypted, secure, HTTP-only flow
cookie. Use the portal-generated client secret (at least 32 bytes).
Replicas with identical configuration can complete each other's flows.
Rotating the secret invalidates pending flows. The issuer enforces single
use of authorization codes. The helper creates no persistent login
session. Keep cookies, callback query strings and credentials out of logs.

During portal outages, the verifier can continue verifying fresh assertions
with cached keys for up to one hour from retrieval. Missing keys and
expired caches deny access if the portal cannot supply replacements.

## Node and Python ingress verification

Neither client is published to a package registry. Pin a tagged checkout
of this repository as a git submodule and commit its exact revision.
Use its node/ or python/ path from the consuming build. From this checkout
install the local package with `npm install ./node`
or `python -m pip install ./python`. Both use GOALTEND_IDENTITY_ISSUER,
GOALTEND_APP_ID and GOALTEND_ENVIRONMENT. Create one verifier at startup.
Deny the request if verification fails. Apply app permissions to the
verified issuer and subject together.

Node 22+ requires the plain IncomingMessage.headers object, not Fetch Headers.

```js
import { verifier } from '@goaltend/identity';
const verify = verifier(process.env);

async function handle(req, res) {
  const identity = await verify(req.headers);
  if (!identity) return res.writeHead(401).end();
  // Check access for identity.issuer and identity.subject here.
}
```

Python 3.10+ requires HTTPMessage headers with get_all, as used by BaseHTTPRequestHandler.

```python
import os
from goaltend_identity import Verifier

verifier = Verifier(os.environ)

def handle_request(handler):
    identity = verifier.verify(handler.headers)
    if identity is None:
        return handler.send_error(401)
    issuer, subject, email = identity
    # Check access here.
```

All three test suites read testdata/identity.json. The Go test generates
synthetic assertions with ephemeral signing keys. To replace the public
fixtures run `GENERATE_IDENTITY_FIXTURES=1 go test -run TestSharedVectors`.
Run all three suites after regeneration.
