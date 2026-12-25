"""Verify Goaltend ingress assertions. Reuse one Verifier per app environment."""
import json
import re
import threading
import time
from http.client import HTTPSConnection
from urllib.parse import urlsplit

import jwt


def _present(value):
    return isinstance(value, str) and bool(value.strip())


def _fetch(origin):
    connection = HTTPSConnection(urlsplit(origin).netloc, timeout=5)
    try:
        connection.request("GET", "/.well-known/goaltend-identity.json")
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError("Identity keys unavailable")
        return response.read(65537)
    finally:
        connection.close()


_PROBE = "urn:goaltend:identity-check"


class Verifier:
    def __init__(self, env):
        issuer = env.get("GOALTEND_IDENTITY_ISSUER", "")
        parts = urlsplit(issuer)
        audience = [env.get("GOALTEND_APP_ID"), env.get("GOALTEND_ENVIRONMENT")]
        if (not parts.hostname or parts.username is not None or
                issuer != "https://" + parts.netloc or
                any(c.isspace() for c in issuer) or
                any(not _present(p) or "/" in p or len(p.split()) != 1 or
                    p.strip() != p for p in audience)):
            raise ValueError("Invalid Goaltend identity settings")
        self.issuer = issuer
        self.audience = "/".join(audience)
        self._lock = threading.Condition()
        self._refreshing = False
        self._keys = {}
        self._expires = self._retry = 0

    def _key(self, kid):
        with self._lock:
            now = time.monotonic()
            if now < self._expires and kid in self._keys:
                return self._keys[kid]
            if now < self._retry:
                return None
            if self._refreshing:
                self._lock.wait_for(lambda: not self._refreshing, timeout=5)
                return self._keys.get(kid) if time.monotonic() < self._expires else None
            self._refreshing = True
        try:
            result = self._load_keys()
            with self._lock:
                if result:
                    self._keys = result
                    self._expires = time.monotonic() + 3600
                    return result.get(kid)
        finally:
            with self._lock:
                self._retry = time.monotonic() + 5
                self._refreshing = False
                self._lock.notify_all()

    def _load_keys(self):
        body = _fetch(self.issuer)
        if len(body) > 65536:
            return None
        keys = json.loads(body)["keys"]
        if not isinstance(keys, list) or not 1 <= len(keys) <= 128:
            return None
        result = {}
        for k in keys:
            if (not isinstance(k, dict) or not _present(k.get("kid")) or
                    k["kid"] in result or "d" in k or k["kty"] != "OKP" or
                    k["crv"] != "Ed25519" or k["use"] != "sig" or k["alg"] != "EdDSA"):
                return None
            result[k["kid"]] = jwt.PyJWK.from_dict(k).key
        return result

    def verify(self, headers):
        """Accept HTTPMessage headers. Return (issuer, subject, email) or None."""
        user = self._verify(headers, False)
        return user if user and user[1] != _PROBE else None

    def verify_probe(self, headers):
        """For GET /_goaltend/identity-check only. Never returns a user."""
        user = self._verify(headers, False)
        return bool(user and user[1] == _PROBE)

    def protect(self, handler):
        """Wrap a BaseHTTPRequestHandler method taking (request, identity)."""
        def protected(request):
            user = self._verify(request.headers, False)
            reserved = request.path.partition("?")[0] == "/_goaltend/identity-check"
            if user and not reserved and user[1] != _PROBE:
                return handler(request, user)
            ok = reserved and request.command == "GET" and user and user[1] == _PROBE
            request.send_response(204 if ok else 401)
            request.send_header("Content-Length", "0")
            request.end_headers()
        return protected

    def verify_service(self, headers, method, raw_target):
        """Return (issuer, machine subject) or None, using the original HTTP target."""
        if method not in ("GET", "POST") or not isinstance(raw_target, str):
            return None
        path = raw_target.partition("?")[0]
        if len(path) > 200 or not re.fullmatch(r"(/[A-Za-z0-9_~-][A-Za-z0-9._~-]*)+", path):
            return None
        return self._verify(headers, True, method, path)

    def _verify(self, headers, service, method=None, path=None):
        human, machine = "X-Goaltend-Identity", "X-Goaltend-Service-Identity"
        if headers.get_all(human if service else machine, []):
            return None
        values = headers.get_all(machine if service else human, [])
        if len(values) != 1 or len(values[0]) > 8192 or "," in values[0]:
            return None
        token = values[0]
        try:
            h = jwt.get_unverified_header(token)
            kid = h.get("kid")
            if (not _present(kid) or h.get("typ") != ("goaltend-service+jwt" if service else "JWT") or h.get("alg") != "EdDSA"
                    or any(field in h for field in ("jku", "jwk", "x5u", "crit"))):
                return None
            key = self._key(kid)
            if key is None:
                return None
            p = jwt.decode(token, key, algorithms=["EdDSA"], issuer=self.issuer,
                           audience=self.audience, options={
                               "strict_aud": True,
                               "require": ["iat", "exp", "kid", "sub"],
                           })
            if (p["kid"] != kid or not _present(p["sub"])
                    or type(p["iat"]) is not int or type(p["exp"]) is not int
                    or p["exp"] - p["iat"] != 60):
                return None
            if service:
                if (p.get("principal_type") != "machine" or "email" in p or
                        p.get("method") != method or p.get("path") != path):
                    return None
                return self.issuer, p["sub"]
            if "principal_type" in p or not _present(p.get("email")):
                return None
            return self.issuer, p["sub"], p["email"]
        except Exception:
            # Invalid assertions and unavailable keys both deny access.
            return None
