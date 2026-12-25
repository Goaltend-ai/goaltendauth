import json
import unittest
from datetime import datetime, timezone
from http.client import HTTPMessage
from pathlib import Path
from unittest.mock import patch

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
                self.assertEqual(bool(Verifier(ENV).verify(headers(case))), case["Accept"])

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
