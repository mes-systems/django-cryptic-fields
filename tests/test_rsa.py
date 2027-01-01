"""Short OAEP and the single-recipient compact JWE contract at the public bytes boundary."""

import asyncio
import base64
import os
import threading
import unittest
from typing import Any, cast
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.test import override_settings
from django.utils.functional import empty

from django_cryptic_fields import (
    BackendRegistry,
    BackendUnavailableError,
    ConfigurationError,
    InsecureFallbacks,
    InvalidCiphertextError,
)
from django_cryptic_fields.rsa import (
    RSAOAEP256AESGCMBackend,
    RSAOAEP256AESGCMEncryptor,
    RSAOAEPBackend,
    RSAOAEPEncryptor,
)


def _enc(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=")


def _dec(value):
    return base64.urlsafe_b64decode(value + b"=" * (-len(value) % 4))


HEADER = _enc(b'{"alg":"RSA-OAEP-256","enc":"A256GCM","typ":"DCF-RSA-JWE-v1"}')
JWA_OAEP = padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None)
SHORT_OAEP = padding.OAEP(
    padding.MGF1(hashes.SHA256()), hashes.SHA256(), b"django-cryptic-fields:raw:v1:rsa-oaep-sha256"
)


# PUBLIC TEST VECTOR ONLY. This generated RSA key is intentionally published,
# not a secret or a production key. Generated with joserfc 1.8.0 and PyCA
# 51.0.0: RSAKey.import_key(key.public_key()), then jwe.encrypt_compact with
# the fixed profile above and both algorithms explicitly allowed.
# Never load this fixture key outside tests. Keep the token frozen so upgrades
# cannot accidentally change the input under test.
_PUBLIC_TEST_KEY = b"""-----BEGIN PRIVATE KEY-----
MIIG/QIBADANBgkqhkiG9w0BAQEFAASCBucwggbjAgEAAoIBgQC+YgLrZZWOJI2W
Zx1JfWFqxUIa+xeHRwLXxYvffyO5MmJVxeTzNlEe/kpD0RByfjE5mWnUbGQ/Wv28
uvAjeMFOVJgpcrnHO9RScY7tDNq3oX/HFnJq0ddCiCZ7wXjXDBlDWPzU2jzDJlAc
iuM7gJOMl6DWx8y4ZGb+LaypQY/jQoYk8gi9n/9xAmUnxibRV2TWrH9y2R5RdpNQ
0c9NMqNEQDT6AC8QXjEe/gHl5amJrGzpoqhqW3otCULZDKsB2yJxGWnQtLU2SkLX
CerTmL/9Z/3mTTsYsgR23kjQP6ymiOPHrs4i4tD41vdakjlcof2GU+D5ydJMmfx4
9S+XTRJBokyBGZOcSBFBxICVK7SpLp+NdIUa5LRqlBZkcqKyMSlFWjid5esKpl4z
f9FXRzXKrjEtA15HYLhtL0twFyWksWZfjNMKh4n889zU7A4TLooIfxOA8OBmsGNl
ZwIZdgjXmoGQzI+77BXv/MgeFr1811eB0gKsHDnpM3FU61R9PucCAwEAAQKCAYBF
mx4IJI7mdlTR7YdWrCGm4NIHfVAf5IWUkCRQpXJRLqunQoAvr+c+1qgeXVyPD7Y9
oeqAgNSyGTl1/D76KRc75U/wr4Je5m/9aIlh//Yjd0d5aaqRhYEXUSII0za0ITdH
WUyvIc9fZi2aEel8gsjveSyT+l7N9990BQ0AoPjTlSnobhlmAw5oqgCD5z2gAjzb
BBxgyCL+k8TOorcROXdZ58O2t8R9ToLVGvdkr3Ap5sG3NgIvSJzFxIINS0Vmm1A8
3fKCZDaipIlBfWYB7ehRqwx0kkDD9ACwEqTzvM3VOk7B2pQMHQgHKtSzbZ6TM+aF
Rp4/YUYR9658uMb3ZQp2gkd4nJIaKqQLe7Wrb2/3LFcI32jXS1EtquVxTjRGYhsa
72vBBa7OgP3KAq0eFqND2eC77ejmmtmxu87TmaxK4+Xj80Y289VUIjk7pdVuNQBk
3kWUHzd7s9wmTmCKYmVuLygT4F2YDMPMdNeB0WlP4yIIvnV1XlsltsD6izK6R4EC
gcEA94tqIUwwBKxxdYqk/O3m3GW8gBW5GG1mwXNV9ePgzKjlwruD96PTthh6qePg
cb++ACHqj1UrbzswN+Ee/Q+8HkjwFrSsZTY+p7fwxIdwIDSciyxvOwMW9Ts6WvQP
Kv51ObNz3ENx6a0ETGQ6A9XkBfghwmjTllprPuhbJbjHrzkxv+1yjYhH4u/kpHsA
iwsCR4sVawH41SHQvmhSRrgyIVDpteTnZX1WAWMeypHg1WrnC+rNXiSJyyiySTVl
pNQnAoHBAMTiwwdBXPAcYckweQhsflcxu+VOdBlTFggIp8Lz1aievrxx6D4PThKU
/eDv9/Y8XvGszUsEh2BWeFvhvFiurJZdieYPs3xhMSot4jVsR3S6I/IMPJCHgvkM
XxMU7+Vc7pqu/6RbEtk+XeuBLyYES7oJSxFBx9og9HcNJIquXsPMJv4JGrKhYqVB
KedEF/g7IrSglpXVexV1UUDsuoU9g8w8pC8iD+d25zx4IqWjJlarQGT5cZXv54ub
lQ3o4dk3QQKBwQCNM7ojKjlNwSuq953rJK0GVQX0Le/6DhWKDYcgDo9hTopYzOuW
651NBqOZmwGhANWZb79DaTqwZRu5FDG/+iS9Ra+l1ANubEXLF7I/+F2uETSmcn80
Myv6UIGV9hdc1+74LfPN1a75sxZ7mMQ7Advix8pCAdeHsSXxqUqstr04pzBIoWIx
d2ZB/cL3S65gobP4KU7bTjGpKXPP2OPtsQ3vUR8vAVY43wibG/YpaJLOSf9nHdVt
ePwcpack+U90eQsCgcBMH4zeckQ3xhF801QIkMIsflsypqm23OwIwSfz9YjngDEo
9TWhQROjlZ2vabjKqL7g3DonxiF9exFgHSBQfYDXRmU54Vo5Pe7fawwqMapTFGEv
hdGo4+wc1M6xtwel+895WS4YYuofusBffPw4y7JnxI4UpwVZbiJ3IUq+n/qd44Iz
+FstM77LPC2ycB6AaITbp7dxSTAktM5sttrLB2S9A7lLS/UwPkXbmGt09WauXdow
8E0ddrtkvAvea+teq8ECgcB/8xniSL3GHL6ee2Xyt7oMb03PJ7uUBDoGA85P2YRA
QCRtRFKz3lZE1TJbn/BqmYPg2z684DSJdnMsaidn5vJA7vp8ymTvX+1JDzZfNXJl
RIaPFAZ9dCvPpvK3JHwXE/R1YuUoMwnnija5VCyrhah0VBhRd7CoY1InIfSzyTKK
M1ALcrOFAlHUzOlRcyMwnZiTv+5utQJR187HExyAbQxQet6KAo3dOYFBUuPzc+t5
k6jDJsy0XslVbiHHpgfDdgs=
-----END PRIVATE KEY-----
"""
_EXTERNAL_JWE = (
    b"eyJhbGciOiJSU0EtT0FFUC0yNTYiLCJlbmMiOiJBMjU2R0NNIiwidHlwIjoiRENGLVJTQS1KV0UtdjEifQ.OcJBb"
    b"mxspMso3G0cxdaaOCclvzFvpUNIig7L1Oguj8yL2NEdlEFIcDa1iZUT-X9EKr-SXnCxquaXN6AhVsG11cPD9fBGd"
    b"rQbkOO0FppY7WWrWjqQk4PChH6xICFNgTo1jLJFzGiGhlXNpP1iv5ON6FT9-u37gumFW1KDkAenzlo14-8ccj3Zo"
    b"rLy7QJsvm-K54YyrcRd-rCKCKVxIrE1ymupyPqizuyBPHMbGlrCYRdHcMMI8El7vnEfddhAlK4swITnY2vXw-8Pj"
    b"uPCHcvDv6bWqVRjKzHZahfDX2pCikCQ9ITDbFQTx_t-v9OW0STtNHYoLFo_t7WUUVn6uiMZucqfH-BK7KFBvZj6w"
    b"PbHjuqPG-YnXmzaDUo3ZqwMu5CJPadrM0tswi831g9gPMuRSKn0P6Pp-KK-hmJXNRn7ARYRSgdbjVEsv1-d2IEtR"
    b"at3Xv0qXdAYCuj27W7Gu58O4w4Pbr0-nAnzpFAhH-8TBQpCt6uBQkQyTwVXcTWu9rTz.kDe6TCVgRyslyQLp.KCs"
    b"dlNzgxPUNIXGqXNiKajCk-zYnd_wvwLza.K2M-6CZgPu955M-yPLFOmw"
)
_EXTERNAL_PLAINTEXT = b"\x00DCF external JWE fixture\xff\n"


class HostileBytes(bytes):
    def __len__(self):
        raise AssertionError("consulted Python override")

    def split(self, sep=None, maxsplit=-1):
        raise AssertionError("consulted Python override")

    def __bytes__(self):
        raise AssertionError("consulted Python override")


class RSATests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        cls.other = rsa.generate_private_key(public_exponent=65537, key_size=3072)

    def test_reads_frozen_external_jwe(self):
        key = serialization.load_pem_private_key(_PUBLIC_TEST_KEY, password=None)
        self.assertIsInstance(key, rsa.RSAPrivateKey)
        self.assertEqual(
            RSAOAEP256AESGCMBackend(cast(rsa.RSAPrivateKey, key)).decrypt(_EXTERNAL_JWE),
            _EXTERNAL_PLAINTEXT,
        )

    def test_short_capacity_domain_roles_and_key_bounds(self):
        writer, reader = RSAOAEPEncryptor(self.key.public_key()), RSAOAEPBackend(self.key)
        self.assertFalse(hasattr(writer, "decrypt"))
        self.assertFalse(hasattr(writer, "adecrypt"))
        for value in (b"", b"p" * 318):
            c = writer.encrypt(HostileBytes(value))
            self.assertEqual(len(c), 384)
            self.assertEqual(self.key.decrypt(c, SHORT_OAEP), value)
            self.assertEqual(
                reader.decrypt(HostileBytes(self.key.public_key().encrypt(value, SHORT_OAEP))),
                value,
            )
        with self.assertRaises(ValueError):
            writer.encrypt(HostileBytes(b"p" * 319))
        with self.assertRaises(InvalidCiphertextError):
            reader.decrypt(self.key.public_key().encrypt(b"message", JWA_OAEP))
        with self.assertRaises(InvalidCiphertextError):
            RSAOAEPBackend(self.other).decrypt(c)
        for invalid in (b"", b"a" * 385):
            with self.assertRaises(InvalidCiphertextError):
                reader.decrypt(invalid)
        smaller = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        for w, r in (
            (RSAOAEPEncryptor, RSAOAEPBackend),
            (RSAOAEP256AESGCMEncryptor, RSAOAEP256AESGCMBackend),
        ):
            with self.assertRaises(ConfigurationError):
                w(smaller.public_key())
            with self.assertRaises(ConfigurationError):
                w(cast(Any, self.key))
            with self.assertRaises(ConfigurationError):
                r(cast(Any, self.key.public_key()))
            self.assertFalse(hasattr(w(self.key.public_key()), "decrypt"))
            self.assertFalse(hasattr(w(self.key.public_key()), "adecrypt"))
            with self.assertRaises(TypeError):
                w(self.key.public_key()).encrypt(cast(Any, bytearray(b"not bytes")))

    def test_compact_profile_round_trip_and_exact_size_with_peer(self):
        pub = self.key.public_key()
        writer, reader = RSAOAEP256AESGCMEncryptor(pub), RSAOAEP256AESGCMBackend(self.key)
        for value in (b"", b"\x00", b"\xff\xee", b"abc", b"x" * (1024 * 1024)):
            token = writer.encrypt(HostileBytes(value))
            header, wrapped, iv, body, tag = token.split(b".")
            self.assertEqual(header, HEADER)
            cek = self.key.decrypt(_dec(wrapped), JWA_OAEP)
            self.assertEqual((len(cek), len(_dec(iv)), len(_dec(tag))), (32, 12, 16))
            self.assertEqual(AESGCM(cek).decrypt(_dec(iv), _dec(body) + _dec(tag), header), value)
            self.assertEqual(reader.decrypt(HostileBytes(token)), value)
            self.assertEqual(len(token), writer._envelope_ciphertext_bound(len(value)))
            # Independently generate the peer's compact serialization.
            key = AESGCM.generate_key(256)
            n = os.urandom(12)
            sealed = AESGCM(key).encrypt(n, value, HEADER)
            external = b".".join(
                (
                    HEADER,
                    _enc(pub.encrypt(key, JWA_OAEP)),
                    _enc(n),
                    _enc(sealed[:-16]),
                    _enc(sealed[-16:]),
                )
            )
            self.assertEqual(reader.decrypt(external), value)

    def test_each_record_gets_fresh_content_key_and_iv(self):
        reader = RSAOAEP256AESGCMBackend(self.key)
        first = reader.encrypt(b"same").split(b".")
        second = reader.encrypt(b"same").split(b".")
        self.assertNotEqual(
            self.key.decrypt(_dec(first[1]), JWA_OAEP), self.key.decrypt(_dec(second[1]), JWA_OAEP)
        )
        self.assertNotEqual(first[2], second[2])

    def test_rejects_wrong_key_record_changes_and_an_unexpected_cek_size(self):
        reader = RSAOAEP256AESGCMBackend(self.key)
        token = reader.encrypt(b"test")
        parts = token.split(b".")
        bad = []
        for i in range(1, 5):
            changed = list(parts)
            field = bytearray(_dec(changed[i]))
            field[0] ^= 1
            changed[i] = _enc(field)
            bad.append(b".".join(changed))
        key = AESGCM.generate_key(128)
        iv = os.urandom(12)
        s = AESGCM(key).encrypt(iv, b"test", HEADER)
        bad.append(
            b".".join(
                (
                    HEADER,
                    _enc(self.key.public_key().encrypt(key, JWA_OAEP)),
                    _enc(iv),
                    _enc(s[:-16]),
                    _enc(s[-16:]),
                )
            )
        )
        bad.append(RSAOAEP256AESGCMBackend(self.other).encrypt(b"test"))
        for candidate in bad:
            with self.assertRaises(InvalidCiphertextError) as error:
                reader.decrypt(candidate)
            self.assertIsNone(error.exception.__context__)

    def test_preflight_is_strict_bounded_and_does_not_decode(self):
        reader = RSAOAEP256AESGCMBackend(self.key)
        valid = reader.encrypt(b"a")
        h, k, v, b, t = valid.split(b".")
        # Change only unused bits; these still decode to the same bytes in permissive implementations.
        alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        changed = b[:-1] + bytes([alphabet[alphabet.index(b[-1]) + 1]])
        self.assertEqual(_dec(b), _dec(changed))
        bad = [
            b"",
            b"{}",
            valid + b".",
            b".".join((h + b"=", k, v, b, t)),
            b".".join((h, k[:-1], v, b, t)),
            b".".join((h, k, v + b"A", b, t)),
            b".".join((h, k, v, changed, t)),
            b".".join((h, k, v, b, t[:-1])),
            b".".join((h, k, v, b"?", t)),
            b".".join((h, k, v, b"a", t)),
        ]
        with patch(
            "django_cryptic_fields.rsa._decode",
            side_effect=AssertionError("decoded during preflight"),
        ):
            reader._preflight_envelope_ciphertext(valid)
            for candidate in bad:
                with self.assertRaises(InvalidCiphertextError):
                    reader._preflight_envelope_ciphertext(candidate)
        with self.assertRaises(ValueError):
            reader._envelope_ciphertext_bound(17 * 1024 * 1024 + 1)

    def test_registry_preserves_batch_order_and_explicit_alias(self):
        backend = RSAOAEP256AESGCMBackend(self.key)
        reg = BackendRegistry({"jwe": backend}, default="jwe")
        values = [b"", b"b", b"b"]
        self.assertEqual(asyncio.run(reg.adecrypt_many(reg.encrypt_many(values))), values)

    def test_strict_forbids_previous_objects_and_recreation_with_all_fallbacks(self):
        from django.conf import settings

        reset = patch.object(settings, "_wrapped", empty)
        reset.start()
        self.addCleanup(reset.stop)
        settings.configure()
        for w, r in (
            (RSAOAEPEncryptor, RSAOAEPBackend),
            (RSAOAEP256AESGCMEncryptor, RSAOAEP256AESGCMBackend),
        ):
            pub = self.key.public_key()
            writer = w(pub)
            reader = r(self.key)
            value = writer.encrypt(b"proof")
            with override_settings(
                DCF_FORCE_NIST_PQC_GUIDANCE=True,
                DCF_ACCEPTED_INSECURE_FALLBACKS=tuple(InsecureFallbacks),
            ):
                self.assertRaises(ConfigurationError, w, pub)
                self.assertRaises(ConfigurationError, r, self.key)
                self.assertRaises(ConfigurationError, writer.encrypt, b"")
                self.assertRaises(ConfigurationError, reader.decrypt, value)
                self.assertRaises(ConfigurationError, asyncio.run, writer.aencrypt(b""))
                self.assertRaises(ConfigurationError, asyncio.run, reader.adecrypt(value))

    def test_async_work_does_not_run_on_event_loop_and_entropy_failure_is_sanitized(self):
        reader = RSAOAEP256AESGCMBackend(self.key)
        caller = threading.get_ident()
        threads = []

        def rand(n):
            threads.append(threading.get_ident())
            return os.urandom(n)

        with patch("django_cryptic_fields.rsa.urandom", side_effect=rand):
            self.assertEqual(
                asyncio.run(reader.adecrypt(asyncio.run(reader.aencrypt(b"test")))), b"test"
            )
        self.assertTrue(threads)
        self.assertNotIn(caller, threads)
        with patch(
            "django_cryptic_fields.rsa.urandom", side_effect=OSError("private-provider-message")
        ):
            with self.assertRaises(BackendUnavailableError) as error:
                reader.encrypt(b"data")
            self.assertNotIn("private-provider-message", str(error.exception))
            self.assertIsNone(error.exception.__context__)
