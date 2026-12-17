import string
import unittest

from secure_vault.generator import (
    SYMBOLS,
    generate_passphrase,
    generate_password,
    passphrase_entropy_bits,
    password_entropy_bits,
)
from secure_vault.strength import audit_password


class GeneratePasswordTests(unittest.TestCase):
    def test_length_and_all_classes_present(self):
        for _ in range(50):
            password = generate_password(20)
            self.assertEqual(len(password), 20)
            self.assertTrue(any(c in string.ascii_lowercase for c in password))
            self.assertTrue(any(c in string.ascii_uppercase for c in password))
            self.assertTrue(any(c in string.digits for c in password))
            self.assertTrue(any(c in SYMBOLS for c in password))

    def test_disabled_classes_are_absent(self):
        password = generate_password(30, uppercase=False, symbols=False)
        self.assertTrue(all(c in string.ascii_lowercase + string.digits for c in password))

    def test_exclude_ambiguous(self):
        for _ in range(20):
            password = generate_password(40, exclude_ambiguous=True)
            self.assertFalse(set(password) & set("Il1O0"))

    def test_passwords_are_not_repeated(self):
        generated = {generate_password(20) for _ in range(100)}
        self.assertEqual(len(generated), 100)

    def test_invalid_arguments(self):
        with self.assertRaises(ValueError):
            generate_password(3)  # menos que o nº de classes ativas
        with self.assertRaises(ValueError):
            generate_password(20, lowercase=False, uppercase=False,
                              digits=False, symbols=False)
        with self.assertRaises(ValueError):
            generate_password(5000)

    def test_entropy_grows_with_length_and_alphabet(self):
        self.assertEqual(password_entropy_bits(""), 0.0)
        self.assertLess(password_entropy_bits("aaaa"), password_entropy_bits("aA1!aA1!"))
        self.assertGreater(password_entropy_bits(generate_password(24)), 100)


class PassphraseTests(unittest.TestCase):
    def test_word_count_and_separator(self):
        phrase = generate_passphrase(6)
        self.assertEqual(len(phrase.split("-")), 6)
        self.assertEqual(len(generate_passphrase(4, separator=".").split(".")), 4)

    def test_capitalize_and_digit(self):
        phrase = generate_passphrase(4, capitalize=True, append_digit=True)
        self.assertTrue(phrase[-1].isdigit())
        self.assertTrue(all(w[0].isupper() for w in phrase[:-1].split("-")))

    def test_invalid_word_counts_and_entropy(self):
        with self.assertRaises(ValueError):
            generate_passphrase(2)
        with self.assertRaises(ValueError):
            generate_passphrase(99)
        self.assertGreater(passphrase_entropy_bits(6), passphrase_entropy_bits(4))
        self.assertGreater(passphrase_entropy_bits(8), 50)


class AuditPasswordTests(unittest.TestCase):
    def test_empty_and_common_passwords_score_zero(self):
        self.assertEqual(audit_password("").score, 0)
        self.assertEqual(audit_password("123456").score, 0)
        self.assertEqual(audit_password("senha123").score, 0)
        self.assertEqual(audit_password("Password1").score, 0)

    def test_weak_patterns_are_penalised(self):
        report = audit_password("abcd1234")
        self.assertLessEqual(report.score, 1)
        self.assertTrue(any("sequências" in tip for tip in report.feedback))
        repeated = audit_password("aaaaaaaaaaaa")
        self.assertLessEqual(repeated.score, 1)
        with_year = audit_password("Futebol2024!")
        self.assertTrue(any("anos" in tip for tip in with_year.feedback))

    def test_strong_generated_password_scores_high(self):
        for _ in range(20):
            self.assertGreaterEqual(audit_password(generate_password(20)).score, 3)

    def test_long_passphrase_scores_well(self):
        self.assertGreaterEqual(
            audit_password("farol-brisa-cristal-jardim-cometa-ancora").score, 3
        )

    def test_report_shape(self):
        report = audit_password("Curta1!")
        self.assertIn(report.label, ("muito fraca", "fraca", "razoável", "forte", "muito forte"))
        self.assertGreater(report.entropy_bits, 0)
        self.assertTrue(report.feedback)


if __name__ == "__main__":
    unittest.main()
