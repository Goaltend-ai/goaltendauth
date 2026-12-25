import json
import threading
from concurrent.futures import ThreadPoolExecutor
import unittest
from datetime import datetime, timezone
from http.client import HTTPMessage
from pathlib import Path
from unittest.mock import Mock, patch

from goaltend_identity import Verifier

SUITE = json.loads((Path(__file__).resolve().parents[1] / "testdata/identity.json").read_bytes())
ENV = dict(GOALTEND_IDENTITY_ISSUER="https://portal.example",
           GOALTEND_APP_ID="studio", GOALTEND_ENVIRONMENT="production")


def headers(case):
    result = HTTPMessage()
    result["X-Goaltend-Identity"] = case["Token"]
    return result


def jwks(count):
    return json.dumps({"keys": SUITE["Keys"][:count]}).encode()


class TestIdentity(unittest.TestCase):
    def setUp(self):
        clock = patch("jwt.api_jwt.datetime")
        clock.start().now.return_value = datetime.fromtimestamp(SUITE["Now"], timezone.utc)
        self.addCleanup(clock.stop)

    @patch("goaltend_identity._fetch")
    def test_vectors(self, fetch):
        for case in SUITE["Cases"]:
            with self.subTest(case=case["Name"]):
                fetch.return_value = jwks(case["KeyCount"])
                machine = HTTPMessage()
                machine["X-Goaltend-Service-Identity"] = case["Token"]
                self.assertIsNone(Verifier(ENV).verify_service(machine, "POST", "/metrics"))
                request = Mock(path="/_goaltend/identity-check", command="GET", headers=headers(case))
                self.assertEqual(Verifier(ENV).verify_probe(headers(case)),
                                 case["Name"] == "deployment probe")
                handler = Mock()
                Verifier(ENV).protect(handler)(request)
                handler.assert_not_called()
                request.send_response.assert_called_once_with(
                    204 if case["Name"] == "deployment probe" else 401)
                expected = case["Expected"]
                self.assertEqual(Verifier(ENV).verify(headers(case)),
                                 (expected["Issuer"], expected["Subject"], expected["Email"])
                                 if case["Accept"] else None)

    @patch("goaltend_identity._fetch")
    def test_service_vectors(self, fetch):
        suite = json.loads((Path(__file__).resolve().parents[1] / "testdata/service.json").read_bytes())
        self.assertEqual(suite["Now"], SUITE["Now"])
        for case in suite["Cases"]:
            with self.subTest(case=case["Name"]):
                fetch.return_value = json.dumps({"keys": suite["Keys"][:case["KeyCount"]]}).encode()
                verifier = Verifier(ENV)
                machine = HTTPMessage()
                machine["X-Goaltend-Service-Identity"] = case["Token"]
                args = (machine, case["Method"], case["Target"])
                self.assertEqual(verifier.verify_service(*args),
                                 (ENV["GOALTEND_IDENTITY_ISSUER"], "collector") if case["Accept"] else None)
                self.assertIsNone(verifier.verify(headers(case)))
                machine["X-Goaltend-Identity"] = case["Token"]
                self.assertIsNone(verifier.verify_service(*args))

    @patch("goaltend_identity.time.monotonic")
    @patch("goaltend_identity._fetch")
    def test_rotation(self, fetch, clock):
        v = Verifier(ENV)
        fetch.side_effect = [jwks(0), jwks(1), jwks(2), TimeoutError()]
        clock.return_value = 100
        first, last = headers(SUITE["Cases"][0]), headers(SUITE["Cases"][-1])
        self.assertIsNone(v.verify(first))
        self.assertIsNone(v.verify(first))
        fetch.assert_called_once_with(ENV["GOALTEND_IDENTITY_ISSUER"])
        clock.return_value += 6
        self.assertTrue(v.verify(first))
        self.assertIsNone(v.verify(last))
        clock.return_value += 6
        self.assertTrue(v.verify(last))
        clock.return_value += 3601
        self.assertIsNone(v.verify(last))
        self.assertEqual(fetch.call_count, 4)

    @patch("goaltend_identity._fetch")
    def test_bounds(self, fetch):
        first = headers(SUITE["Cases"][0])
        for body in (jwks(1) + b" " * 65536, json.dumps({"keys": SUITE["Keys"] * 2}).encode()):
            fetch.return_value = body
            self.assertIsNone(Verifier(ENV).verify(first))
        fetch.return_value = jwks(1)
        first["X-Goaltend-Identity"] = SUITE["Cases"][0]["Token"]
        self.assertIsNone(Verifier(ENV).verify(first))
        self.assertIsNone(Verifier(ENV).verify(HTTPMessage()))

    @patch("goaltend_identity._fetch")
    def test_cached_request_during_refresh(self, fetch):
        started, release = threading.Event(), threading.Event()

        def slow_fetch(origin):
            started.set()
            release.wait(5)
            return jwks(2)

        v = Verifier(ENV)
        fetch.return_value = jwks(1)
        first, last = headers(SUITE["Cases"][0]), headers(SUITE["Cases"][-1])
        self.assertTrue(v.verify(first))
        v._retry = 0
        fetch.side_effect = slow_fetch
        with ThreadPoolExecutor(max_workers=3) as pool:
            try:
                refresh = pool.submit(v.verify, last)
                self.assertTrue(started.wait(2))
                waiter = pool.submit(v.verify, last)
                self.assertTrue(pool.submit(v.verify, first).result(timeout=2))
            finally:
                release.set()
            self.assertTrue(refresh.result())
            self.assertTrue(waiter.result())
        self.assertEqual(fetch.call_count, 2)


class TestProtected(unittest.TestCase):
    def test_dispatch(self):
        verifier = Verifier(ENV)
        path = "/_goaltend/identity-check"
        probe = ("issuer", "urn:goaltend:identity-check", "check@example.invalid")
        user = ("issuer", "member", "member@example.invalid")
        for identity, target, status, method in [
            (probe, path, 204, "GET"), (probe, path, 401, "POST"),
            (user, path, 401, "GET"), (probe, "/", 401, "GET"),
            (None, "/", 401, "GET"), (user, "/", 200, "GET")
        ]:
            handler = Mock()
            request = Mock(path=target, command=method)
            with patch.object(verifier, "_verify", return_value=identity):
                verifier.protect(handler)(request)
                if identity == probe:
                    self.assertIsNone(verifier.verify(request.headers))
            if status == 200:
                handler.assert_called_once_with(request, user)
            else:
                handler.assert_not_called()
                request.send_response.assert_called_once_with(status)
                request.end_headers.assert_called_once()
