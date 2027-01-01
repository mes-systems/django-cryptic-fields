"""Optional interop witness. Install DCF and joserfc==1.8.0 (Python 3.11+)
then execute `python -I tests/interop_rsa_jwe.py`. Not required by DCF at runtime.
"""

import unittest
from importlib import import_module

from cryptography.hazmat.primitives.asymmetric import rsa

from django_cryptic_fields.rsa import RSAOAEP256AESGCMBackend, RSAOAEP256AESGCMEncryptor


class CompactInteroperability(unittest.TestCase):
    def test_public_write_private_read_in_both_directions(self):
        jwk, jwe = import_module("joserfc.jwk"), import_module("joserfc.jwe")
        key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        public_key = key.public_key()
        dcf_writer, dcf_reader = RSAOAEP256AESGCMEncryptor(public_key), RSAOAEP256AESGCMBackend(key)
        peer_writer, peer_reader = jwk.RSAKey.import_key(public_key), jwk.RSAKey.import_key(key)
        profile = {"alg": "RSA-OAEP-256", "enc": "A256GCM", "typ": "DCF-RSA-JWE-v1"}
        registry = jwe.JWERegistry(algorithms=("RSA-OAEP-256", "A256GCM"))
        registry.max_ciphertext_length = 2 * 1024 * 1024
        for size in (0, 1, 318, 319, 65536, 1048576):
            with self.subTest(size=size):
                value = (b"\x00\xff" * (size // 2 + 1))[:size]
                peer_read = jwe.decrypt_compact(
                    dcf_writer.encrypt(value), peer_reader, registry=registry
                )
                self.assertEqual(peer_read.plaintext, value)
                peer_write = jwe.encrypt_compact(profile, value, peer_writer, registry=registry)
                self.assertEqual(dcf_reader.decrypt(peer_write.encode("ascii")), value)


if __name__ == "__main__":
    unittest.main()
