import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.pop("ANTHROPIC_API_KEY", None)  # tests use the offline knowledge base

import app as backend  # noqa: E402
import pqc  # noqa: E402


class QuantumShieldTests(unittest.TestCase):
    def setUp(self):
        self.c = backend.app.test_client()

    def test_health(self):
        d = self.c.get("/api/health").get_json()
        self.assertEqual(d["status"], "ok")
        self.assertIn("ML-KEM", d["kem"])

    def test_frontend_served(self):
        self.assertIn(b"QuantumShield AI", self.c.get("/").data)

    def test_scan_scores(self):
        d = self.c.post("/api/scan", json={"algorithms": ["rsa", "ecc", "aes128"]}).get_json()
        self.assertEqual(d["score"], 32)
        self.assertEqual(d["grade"], "Critical")
        self.assertEqual(self.c.post("/api/scan", json={"algorithms": ["aes256", "sha256", "kyber"]}).get_json()["score"], 100)

    def test_scan_ignores_unknown_and_empty(self):
        self.assertEqual(self.c.post("/api/scan", json={"algorithms": ["nope", 5]}).get_json()["score"], None)
        self.assertEqual(self.c.post("/api/scan", data="not json").get_json()["findings"], [])

    def test_chat_detects_algorithms(self):
        d = self.c.post("/api/chat", json={"message": "My site uses RSA and AES-128"}).get_json()
        self.assertEqual(d["source"], "knowledge-base")
        self.assertIn("rsa", d["detected"])
        self.assertIn("aes128", d["detected"])

    def test_chat_knowledge_and_fallback(self):
        self.assertIn("FIPS 203", self.c.post("/api/chat", json={"message": "What is Kyber?"}).get_json()["reply"])
        self.assertIn("do not have an answer", self.c.post("/api/chat", json={"message": "pizza recipe"}).get_json()["reply"])

    def test_chat_requires_message(self):
        self.assertEqual(self.c.post("/api/chat", json={"message": "  "}).status_code, 400)

    def test_secure_message_roundtrip_and_tamper(self):
        d = self.c.post("/api/secure-message", json={"message": "Meet me at 5 PM"}).get_json()
        self.assertTrue(d["decrypted"]["ok"])
        self.assertIn("Meet me at 5 PM", d["decrypted"]["text"])
        self.assertFalse(d["tampered"]["ok"])
        self.assertEqual(len(d["steps"]), 6)

    def test_kem_shared_secrets_match(self):
        pub, priv = pqc.KEM.keygen()
        ct, ss = pqc.KEM.encaps(pub)
        self.assertEqual(ss, pqc.KEM.decaps(priv, ct))

    def test_report(self):
        r = self.c.post("/api/report", json={"algorithms": ["rsa", "sha1"]}).get_json()["report"]
        self.assertIn("MIGRATION CHECKLIST", r)
        self.assertIn("RSA", r)


if __name__ == "__main__":
    unittest.main()
