"""Hybrid post-quantum key exchange: X25519 + ML-KEM-768 -> HKDF-SHA-256 -> AES-256-GCM.

The KEM is loaded from the best available library:
  1. cryptography (ML-KEM-768, built in)   2. kyber-py   3. liboqs (oqs)
  4. a clearly flagged NON-SECURE simulation, used only so the demo still runs.
"""
import hashlib
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class CryptographyKEM:
    name, real = "ML-KEM-768 (cryptography)", True

    def __init__(self):
        from cryptography.hazmat.primitives.asymmetric import mlkem
        self.m = mlkem

    def keygen(self):
        sk = self.m.MLKEM768PrivateKey.generate()
        return sk.public_key().public_bytes_raw(), sk

    def encaps(self, pub):
        ss, ct = self.m.MLKEM768PublicKey.from_public_bytes(pub).encapsulate()
        return ct, ss

    def decaps(self, sk, ct):
        return sk.decapsulate(ct)


class KyberPyKEM:
    name, real = "ML-KEM-768 (kyber-py)", True

    def __init__(self):
        from kyber_py.ml_kem import ML_KEM_768
        self.k = ML_KEM_768

    def keygen(self):
        ek, dk = self.k.keygen()
        return ek, dk

    def encaps(self, pub):
        ss, ct = self.k.encaps(pub)
        return ct, ss

    def decaps(self, sk, ct):
        return self.k.decaps(sk, ct)


class OqsKEM:
    real = True

    def __init__(self):
        import oqs
        self.oqs = oqs
        enabled = oqs.get_enabled_kem_mechanisms()
        self.alg = next(a for a in ("ML-KEM-768", "Kyber768") if a in enabled)
        self.name = f"{self.alg} (liboqs)"

    def keygen(self):
        c = self.oqs.KeyEncapsulation(self.alg)
        return c.generate_keypair(), c

    def encaps(self, pub):
        with self.oqs.KeyEncapsulation(self.alg) as s:
            ct, ss = s.encap_secret(pub)
        return ct, ss

    def decaps(self, c, ct):
        return c.decap_secret(ct)


class SimulatedKEM:
    """NOT SECURE. Only mimics the sizes and flow of ML-KEM-768 so the UI still works."""
    name, real = "ML-KEM-768 (simulated, not secure)", False

    def keygen(self):
        ek = os.urandom(1184)
        return ek, ek

    def encaps(self, pub):
        ss = os.urandom(32)
        mask = hashlib.sha256(pub).digest()
        return bytes(a ^ b for a, b in zip(ss, mask)) + os.urandom(1056), ss

    def decaps(self, sk, ct):
        mask = hashlib.sha256(sk).digest()
        return bytes(a ^ b for a, b in zip(ct[:32], mask))


def load_kem():
    for cls in (CryptographyKEM, KyberPyKEM, OqsKEM):
        try:
            return cls()
        except Exception:
            continue
    return SimulatedKEM()


KEM = load_kem()
AAD = b"QuantumShield-demo"


def _derive_key(ss_classical, ss_pq, transcript):
    """Mix both secrets: the key is safe if EITHER the classical or the PQ part holds."""
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b"QuantumShield-hybrid-v1|" + transcript).derive(ss_classical + ss_pq)


def _hx(b, n=24):
    return b[:n].hex() + "…" if len(b) > n else b.hex()


def hybrid_demo(message):
    """Alice sends `message` to Bob using the hybrid scheme. Returns UI-ready steps."""
    # Bob publishes two public keys: one classical, one post-quantum.
    bob_pq_pub, bob_pq_priv = KEM.keygen()
    bob_x = X25519PrivateKey.generate()
    bob_x_pub = bob_x.public_key().public_bytes_raw()

    # Alice builds the shared key from both.
    alice_x = X25519PrivateKey.generate()
    alice_x_pub = alice_x.public_key().public_bytes_raw()
    kem_ct, ss_pq_a = KEM.encaps(bob_pq_pub)
    ss_x_a = alice_x.exchange(X25519PublicKey.from_public_bytes(bob_x_pub))
    transcript = alice_x_pub + bob_x_pub + kem_ct
    key_a = _derive_key(ss_x_a, ss_pq_a, transcript)
    nonce = os.urandom(12)
    ct = AESGCM(key_a).encrypt(nonce, message.encode(), AAD)

    # Bob recovers the same key.
    ss_pq_b = KEM.decaps(bob_pq_priv, kem_ct)
    ss_x_b = bob_x.exchange(X25519PublicKey.from_public_bytes(alice_x_pub))
    key_b = _derive_key(ss_x_b, ss_pq_b, transcript)

    def try_decrypt(data):
        try:
            return {"ok": True, "text": "Bob decrypted: " + AESGCM(key_b).decrypt(nonce, data, AAD).decode()}
        except InvalidTag:
            return {"ok": False, "text": "Authentication failed. The message was changed in transit, so Bob rejects it."}

    tampered = bytes([ct[0] ^ 1]) + ct[1:]
    steps = [
        ["1. Bob publishes two public keys", f"X25519 ({len(bob_x_pub)} bytes) and {KEM.name} ({len(bob_pq_pub)} bytes): {_hx(bob_pq_pub)}"],
        ["2. Alice runs the post-quantum key exchange", f"ML-KEM ciphertext {len(kem_ct)} bytes sent to Bob. Alice and Bob derive the same 32-byte secret: {ss_pq_a == ss_pq_b}"],
        ["3. Alice runs the classical key exchange", f"X25519 secrets match: {ss_x_a == ss_x_b}"],
        ["4. HKDF-SHA-256 mixes both secrets into one AES-256-GCM key", f"Key fingerprint (not the key): {hashlib.sha256(key_a).hexdigest()[:16]}. Keys match: {key_a == key_b}"],
        ["5. Ciphertext on the wire", ct.hex()],
        ["Random nonce (12 bytes)", nonce.hex()],
    ]
    return {"kem": KEM.name, "real": KEM.real, "steps": steps,
            "decrypted": try_decrypt(ct), "tampered": try_decrypt(tampered)}
