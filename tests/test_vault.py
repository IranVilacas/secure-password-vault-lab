import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from secure_vault.errors import (
    AuthenticationError,
    DuplicateEntryError,
    EntryNotFoundError,
    InvalidVaultError,
    VaultAlreadyExistsError,
    VaultNotFoundError,
)
from secure_vault.vault import Entry, Vault

MASTER = "frase-mestra-ficticia-para-testes"
FAST = 1_000


class VaultTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "cofre.json"
        self.vault = Vault.create(self.path, MASTER, iterations=FAST)

    def tearDown(self):
        self.tmp.cleanup()

    def reopen(self, password=MASTER):
        return Vault.open(self.path, password)


class CreateOpenTests(VaultTestCase):
    def test_create_and_reopen_empty(self):
        self.assertEqual(len(self.reopen()), 0)

    def test_create_refuses_to_overwrite(self):
        with self.assertRaises(VaultAlreadyExistsError):
            Vault.create(self.path, MASTER, iterations=FAST)
        Vault.create(self.path, MASTER, iterations=FAST, overwrite=True)

    def test_open_missing_file(self):
        with self.assertRaises(VaultNotFoundError):
            Vault.open(Path(self.tmp.name) / "nada.json", MASTER)

    def test_wrong_master_password(self):
        with self.assertRaises(AuthenticationError):
            self.reopen("senha-errada")

    def test_file_contains_no_plaintext_secrets_or_titles(self):
        self.vault.add_entry(
            Entry(title="Banco Fictício", username="usuario.exemplo",
                  password="SenhaSuperSecretaFicticia!42")
        )
        raw = self.path.read_text(encoding="utf-8")
        self.assertNotIn("SenhaSuperSecretaFicticia", raw)
        self.assertNotIn("Banco Fictício", raw)
        self.assertNotIn("usuario.exemplo", raw)
        document = json.loads(raw)
        self.assertEqual(document["version"], 1)
        self.assertEqual(document["kdf"]["iterations"], FAST)

    @unittest.skipUnless(os.name == "posix", "permissões POSIX")
    def test_file_permissions_are_owner_only(self):
        mode = stat.S_IMODE(self.path.stat().st_mode)
        self.assertEqual(mode, 0o600)

    def test_no_temporary_files_left_behind(self):
        self.vault.add_entry(Entry(title="Exemplo", password="x" * 16))
        leftovers = [p.name for p in Path(self.tmp.name).iterdir()
                     if p.name != self.path.name]
        self.assertEqual(leftovers, [])


class TamperTests(VaultTestCase):
    def setUp(self):
        super().setUp()
        self.vault.add_entry(Entry(title="Exemplo", password="SenhaFicticia!123"))

    def _tamper(self, mutate):
        document = json.loads(self.path.read_text(encoding="utf-8"))
        mutate(document)
        self.path.write_text(json.dumps(document), encoding="utf-8")

    def test_tampered_ciphertext_is_rejected(self):
        def mutate(doc):
            raw = bytearray(__import__("base64").b64decode(doc["ciphertext"]))
            raw[0] ^= 1
            doc["ciphertext"] = __import__("base64").b64encode(bytes(raw)).decode()
        self._tamper(mutate)
        with self.assertRaises(AuthenticationError):
            self.reopen()

    def test_weakened_kdf_iterations_are_rejected(self):
        # O cabeçalho é autenticado: baixar as iterações invalida a tag.
        self._tamper(lambda doc: doc["kdf"].update(iterations=1))
        with self.assertRaises(AuthenticationError):
            self.reopen()

    def test_unsupported_version_and_garbage_files(self):
        self._tamper(lambda doc: doc.update(version=99))
        with self.assertRaises(InvalidVaultError):
            self.reopen()
        self.path.write_text("isto não é json", encoding="utf-8")
        with self.assertRaises(InvalidVaultError):
            self.reopen()
        self.path.write_text('{"format": "outra-coisa"}', encoding="utf-8")
        with self.assertRaises(InvalidVaultError):
            self.reopen()


class EntryCrudTests(VaultTestCase):
    def test_add_get_list_search_remove_round_trip(self):
        self.vault.add_entry(Entry(
            title="E-mail Fictício", username="ana.exemplo",
            password="SenhaFicticia!1", url="https://exemplo.invalid",
            notes="conta de demonstração", tags=["Pessoal", " e-mail "],
        ))
        self.vault.add_entry(Entry(title="Banco Fictício", password="OutraSenha!2",
                                   tags=["financas"]))
        reopened = self.reopen()
        self.assertEqual(len(reopened), 2)
        entry = reopened.get_entry("e-mail fictício")  # sem diferenciar caixa
        self.assertEqual(entry.password, "SenhaFicticia!1")
        self.assertEqual(entry.tags, ["e-mail", "pessoal"])
        self.assertEqual(
            [e.title for e in reopened.list_entries()],
            ["Banco Fictício", "E-mail Fictício"],
        )
        self.assertEqual([e.title for e in reopened.search("financas")],
                         ["Banco Fictício"])
        self.assertEqual([e.title for e in reopened.search("ana")],
                         ["E-mail Fictício"])
        self.assertEqual(reopened.search("inexistente"), [])
        removed = reopened.remove_entry("Banco Fictício")
        self.assertEqual(removed.title, "Banco Fictício")
        self.assertEqual(len(self.reopen()), 1)

    def test_duplicate_title_rejected_case_insensitively(self):
        self.vault.add_entry(Entry(title="Exemplo"))
        with self.assertRaises(DuplicateEntryError):
            self.vault.add_entry(Entry(title="EXEMPLO"))

    def test_empty_title_rejected(self):
        with self.assertRaises(ValueError):
            self.vault.add_entry(Entry(title="   "))

    def test_missing_entry(self):
        with self.assertRaises(EntryNotFoundError):
            self.vault.get_entry("nada")
        with self.assertRaises(EntryNotFoundError):
            self.vault.remove_entry("nada")

    def test_update_entry(self):
        self.vault.add_entry(Entry(title="Exemplo", password="Velha!123456"))
        self.vault.add_entry(Entry(title="Outro"))
        updated = self.vault.update_entry(
            "Exemplo", password="NovaSenhaFicticia!9", tags=["Trabalho"]
        )
        self.assertEqual(updated.tags, ["trabalho"])
        self.assertEqual(self.reopen().get_entry("Exemplo").password,
                         "NovaSenhaFicticia!9")
        with self.assertRaises(DuplicateEntryError):
            self.vault.update_entry("Exemplo", title="outro")
        with self.assertRaises(ValueError):
            self.vault.update_entry("Exemplo", id="tentativa")

    def test_public_dict_hides_password(self):
        entry = self.vault.add_entry(Entry(title="Exemplo", password="segredo"))
        self.assertNotIn("password", entry.public_dict())


class AuditAndMasterPasswordTests(VaultTestCase):
    def test_audit_flags_weak_and_reused_passwords(self):
        self.vault.add_entry(Entry(title="Fraca", password="123456"))
        self.vault.add_entry(Entry(title="Repetida A", password="MesmaSenha!2024x"))
        self.vault.add_entry(Entry(title="Repetida B", password="MesmaSenha!2024x"))
        self.vault.add_entry(Entry(title="Forte", password="Xq7!vR2#mZ9$pL4&nW8"))
        reports = {e.title: r for e, r in self.vault.audit()}
        self.assertEqual(reports["Fraca"].score, 0)
        self.assertLessEqual(reports["Repetida A"].score, 1)
        self.assertTrue(any("reutilizada" in tip
                            for tip in reports["Repetida B"].feedback))
        self.assertGreaterEqual(reports["Forte"].score, 3)

    def test_change_master_password(self):
        self.vault.add_entry(Entry(title="Exemplo", password="SenhaFicticia!1"))
        salt_before = json.loads(self.path.read_text())["kdf"]["salt"]
        self.vault.change_master_password("nova-frase-mestra-ficticia")
        salt_after = json.loads(self.path.read_text())["kdf"]["salt"]
        self.assertNotEqual(salt_before, salt_after)
        with self.assertRaises(AuthenticationError):
            self.reopen(MASTER)
        reopened = self.reopen("nova-frase-mestra-ficticia")
        self.assertEqual(reopened.get_entry("Exemplo").password, "SenhaFicticia!1")
        with self.assertRaises(ValueError):
            reopened.change_master_password("")


if __name__ == "__main__":
    unittest.main()
