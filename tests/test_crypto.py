import unittest

from secure_vault.crypto import (
    NONCE_BYTES,
    TAG_BYTES,
    SealedBlob,
    derive_keys,
    seal,
    unseal,
)
from secure_vault.errors import AuthenticationError

SALT = b"0123456789abcdef"
FAST = 1_000  # iterações baixas só para os testes rodarem rápido


class DeriveKeysTests(unittest.TestCase):
    def test_same_inputs_same_keys(self):
        self.assertEqual(
            derive_keys("senha-mestra", SALT, FAST),
            derive_keys("senha-mestra", SALT, FAST),
        )

    def test_different_password_salt_or_iterations_change_keys(self):
        base = derive_keys("senha-mestra", SALT, FAST)
        self.assertNotEqual(base, derive_keys("outra-senha", SALT, FAST))
        self.assertNotEqual(base, derive_keys("senha-mestra", b"fedcba9876543210", FAST))
        self.assertNotEqual(base, derive_keys("senha-mestra", SALT, FAST + 1))

    def test_encryption_and_authentication_keys_differ(self):
        keys = derive_keys("senha-mestra", SALT, FAST)
        self.assertNotEqual(keys.encryption, keys.authentication)
        self.assertEqual(len(keys.encryption), 32)

    def test_unicode_password(self):
        keys = derive_keys("senhão-com-acentos-çãõ", SALT, FAST)
        blob = seal(keys, "segredo".encode())
        self.assertEqual(unseal(keys, blob), "segredo".encode())

    def test_invalid_arguments(self):
        with self.assertRaises(ValueError):
            derive_keys("", SALT, FAST)
        with self.assertRaises(ValueError):
            derive_keys("x", b"curto", FAST)
        with self.assertRaises(ValueError):
            derive_keys("x", SALT, 0)


class SealUnsealTests(unittest.TestCase):
    def setUp(self):
        self.keys = derive_keys("senha-mestra", SALT, FAST)

    def test_round_trip_various_sizes(self):
        for size in (0, 1, 31, 32, 33, 1_000, 100_000):
            plaintext = bytes(i % 256 for i in range(size))
            blob = seal(self.keys, plaintext, header=b"cabecalho")
            self.assertEqual(unseal(self.keys, blob, header=b"cabecalho"), plaintext)

    def test_ciphertext_hides_plaintext_and_nonce_is_random(self):
        first = seal(self.keys, b"segredo-ficticio")
        second = seal(self.keys, b"segredo-ficticio")
        self.assertNotIn(b"segredo", first.ciphertext)
        self.assertEqual(len(first.nonce), NONCE_BYTES)
        self.assertEqual(len(first.tag), TAG_BYTES)
        self.assertNotEqual(first.nonce, second.nonce)
        self.assertNotEqual(first.ciphertext, second.ciphertext)

    def test_wrong_password_fails(self):
        blob = seal(self.keys, b"dados")
        wrong = derive_keys("senha-errada", SALT, FAST)
        with self.assertRaises(AuthenticationError):
            unseal(wrong, blob)

    def test_tampered_ciphertext_tag_nonce_or_header_fails(self):
        blob = seal(self.keys, b"dados-ficticios", header=b"v1")
        flip = lambda raw: bytes([raw[0] ^ 1]) + raw[1:]
        cases = [
            SealedBlob(blob.nonce, flip(blob.ciphertext), blob.tag),
            SealedBlob(blob.nonce, blob.ciphertext, flip(blob.tag)),
            SealedBlob(flip(blob.nonce), blob.ciphertext, blob.tag),
            SealedBlob(blob.nonce, blob.ciphertext, blob.tag[:16]),
        ]
        for tampered in cases:
            with self.assertRaises(AuthenticationError):
                unseal(self.keys, tampered, header=b"v1")
        with self.assertRaises(AuthenticationError):
            unseal(self.keys, blob, header=b"v2-adulterado")

    def test_explicit_nonce_must_have_right_size(self):
        with self.assertRaises(ValueError):
            seal(self.keys, b"x", nonce=b"curto")


if __name__ == "__main__":
    unittest.main()
