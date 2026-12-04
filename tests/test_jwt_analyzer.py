import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import jwt_analyzer as J

SECRET = "s3cr3t-test-key"


def tok(header, payload, secret=SECRET):
    return J.make_token(header, payload, secret=secret)


class Roundtrip(unittest.TestCase):
    def test_decode_matches_input(self):
        h = {"alg": "HS256", "typ": "JWT"}
        p = {"sub": "alice", "admin": False}
        header, payload, sig = J.decode(tok(h, p))
        self.assertEqual(header, h)
        self.assertEqual(payload, p)
        self.assertTrue(sig)

    def test_bad_shape_raises(self):
        with self.assertRaises(ValueError):
            J.decode("only.two")

    def test_non_json_body_does_not_crash(self):
        h = J.b64url_enc('{"alg":"none"}')
        t = h + "." + J.b64url_enc("not json") + "."
        _, payload, _ = J.decode(t)
        self.assertIn("<raw>", payload)


class BruteForce(unittest.TestCase):
    def test_finds_secret_in_wordlist(self):
        t = tok({"alg": "HS256"}, {"user": "x"})
        self.assertEqual(J.brute_secret(t, ["nope", "wrong", SECRET, "late"]), SECRET)

    def test_returns_none_when_absent(self):
        t = tok({"alg": "HS256"}, {"user": "x"})
        self.assertIsNone(J.brute_secret(t, ["a", "b", "c"]))

    def test_hs512_also_works(self):
        t = tok({"alg": "HS512"}, {"user": "x"})
        self.assertEqual(J.brute_secret(t, [SECRET]), SECRET)


class Forgery(unittest.TestCase):
    def test_none_token_has_empty_signature(self):
        t = J.make_token({"alg": "none"}, {"admin": True})
        self.assertTrue(t.endswith("."))
        header, payload, sig = J.decode(t)
        self.assertEqual(header["alg"], "none")
        self.assertEqual(sig, "")

    def test_resign_verifies_under_new_secret(self):
        t = J.make_token({"alg": "HS256"}, {"admin": True}, secret="attacker")
        self.assertTrue(J.verify(t, secret="attacker"))
        self.assertFalse(J.verify(t, secret="something-else"))


class Checks(unittest.TestCase):
    def _issues(self, header, payload):
        _, _, found = J.analyze(J.make_token(header, payload, secret=SECRET))
        return {name for _, name, _ in found}

    def test_alg_none_flagged(self):
        t = J.make_token({"alg": "none"}, {"a": 1})
        _, _, found = J.analyze(t)
        self.assertIn("alg=none", {n for _, n, _ in found})

    def test_kid_traversal(self):
        self.assertIn("kid path traversal",
                      self._issues({"alg": "HS256", "kid": "../../dev/null"}, {"a": 1}))

    def test_kid_injection(self):
        self.assertIn("kid injection",
                      self._issues({"alg": "HS256", "kid": "key' or '1'='1"}, {"a": 1}))

    def test_jku_flagged(self):
        self.assertIn("jku header present",
                      self._issues({"alg": "HS256", "jku": "https://evil.example/k"}, {"a": 1}))

    def test_embedded_jwk_flagged(self):
        self.assertIn("embedded jwk",
                      self._issues({"alg": "HS256", "jwk": {"kty": "RSA"}}, {"a": 1}))

    def test_missing_exp(self):
        self.assertIn("no exp claim", self._issues({"alg": "HS256"}, {"sub": "x"}))

    def test_present_exp_not_flagged(self):
        issues = self._issues({"alg": "HS256"}, {"sub": "x", "exp": int(time.time()) + 3600})
        self.assertNotIn("no exp claim", issues)

    def test_weak_secret_reported_by_analyze(self):
        t = J.make_token({"alg": "HS256"}, {"sub": "x"}, secret="password")
        _, _, found = J.analyze(t, words=["admin", "password", "root"])
        self.assertIn("weak HMAC secret", {n for _, n, _ in found})


class Confusion(unittest.TestCase):
    def test_forgery_is_hmac_over_pubkey(self):
        # fabricate an RS256-looking token (dummy signature) + a fake PEM
        fake_pem = "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"
        h = J.b64url_enc('{"alg":"RS256"}')
        p = J.b64url_enc('{"sub":"x"}')
        rs_token = h + "." + p + "." + J.b64url_enc(b"dummy-signature")
        forged, key_matches = J.rs_to_hs_confusion(rs_token, fake_pem)
        fh, _, _ = J.decode(forged)
        self.assertEqual(fh["alg"], "HS256")
        # the forgery must verify with the public key used as an HMAC secret
        self.assertTrue(J.verify(forged, secret=fake_pem))
        self.assertIn(key_matches, (None, False))  # dummy sig never "matches"


if __name__ == "__main__":
    unittest.main(verbosity=2)
