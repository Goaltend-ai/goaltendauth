"""Verify Goaltend ingress assertions. Reuse one Verifier per app environment."""
import json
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
        values = headers.get_all("X-Goaltend-Identity", [])
        if len(values) != 1 or len(values[0]) > 8192 or "," in values[0]:
            return None
        token = values[0]
        try:
            h = jwt.get_unverified_header(token)
            kid = h.get("kid")
            if (not _present(kid) or h.get("typ") != "JWT" or h.get("alg") != "EdDSA"
                    or any(field in h for field in ("jku", "jwk", "x5u", "crit"))):
                return None
            key = self._key(kid)
            if key is None:
                return None
            p = jwt.decode(token, key, algorithms=["EdDSA"], issuer=self.issuer,
                           audience=self.audience, options={
                               "strict_aud": True,
                               "require": ["iat", "exp", "kid", "sub", "email"],
                           })
            if (p["kid"] != kid or not _present(p["sub"]) or not _present(p["email"])
                    or type(p["iat"]) is not int or type(p["exp"]) is not int
                    or p["exp"] - p["iat"] != 60):
                return None
            return self.issuer, p["sub"], p["email"]
        except Exception:
            # Invalid assertions and unavailable keys both deny access.
            return None
