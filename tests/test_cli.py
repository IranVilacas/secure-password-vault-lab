import io
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from secure_vault.cli import main

ENV = {
    "VAULT_TEST_MASTER": "frase-mestra-ficticia-cli",
    "VAULT_TEST_ENTRY": "SenhaDaEntradaFicticia!7",
    "VAULT_TEST_CANDIDATE": "123456",
}


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.vault_path = str(Path(self.tmp.name) / "demo.json")
        patcher = mock.patch.dict(os.environ, ENV)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.tmp.cleanup)

    def run_cli(self, *argv):
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = main(list(argv))
        return code, stdout.getvalue(), stderr.getvalue()

    def vault_cli(self, *argv):
        return self.run_cli(
            "--vault", self.vault_path,
            "--password-env", "VAULT_TEST_MASTER", *argv,
        )

    def test_full_flow_init_add_list_search_show_remove(self):
        code, out, _ = self.vault_cli("init", "--iterations", "1000")
        self.assertEqual(code, 0)
        self.assertIn("Cofre criado", out)

        code, _, err = self.vault_cli("init", "--iterations", "1000")
        self.assertEqual(code, 1)  # já existe
        self.assertIn("Erro", err)

        code, out, _ = self.vault_cli(
            "add", "Site Exemplo", "--username", "usuario.exemplo",
            "--url", "https://exemplo.invalid", "--tags", "demo,teste",
            "--password-env-entry", "VAULT_TEST_ENTRY",
        )
        self.assertEqual(code, 0)
        self.assertIn("adicionada", out)

        code, out, _ = self.vault_cli("add", "Gerada Exemplo", "--generate")
        self.assertEqual(code, 0)

        code, out, _ = self.vault_cli("list")
        self.assertEqual(code, 0)
        self.assertIn("Site Exemplo", out)
        self.assertNotIn(ENV["VAULT_TEST_ENTRY"], out)  # list não vaza senha

        code, out, _ = self.vault_cli("search", "demo")
        self.assertIn("Site Exemplo", out)
        self.assertNotIn("Gerada Exemplo", out)

        code, out, _ = self.vault_cli("show", "Site Exemplo")
        self.assertIn(ENV["VAULT_TEST_ENTRY"], out)

        code, out, _ = self.vault_cli("audit", "--vault-audit")
        self.assertEqual(code, 0)
        self.assertIn("Site Exemplo:", out)

        code, out, _ = self.vault_cli("remove", "Site Exemplo")
        self.assertEqual(code, 0)
        code, _, err = self.vault_cli("show", "Site Exemplo")
        self.assertEqual(code, 1)
        self.assertIn("não encontrada", err)

    def test_wrong_master_password_via_env(self):
        self.assertEqual(self.vault_cli("init", "--iterations", "1000")[0], 0)
        with mock.patch.dict(os.environ, {"VAULT_TEST_MASTER": "errada"}):
            code, _, err = self.vault_cli("list")
        self.assertEqual(code, 1)
        self.assertIn("senha incorreta ou arquivo adulterado", err)

    def test_missing_env_var_is_an_error(self):
        code, _, err = self.run_cli(
            "--vault", self.vault_path,
            "--password-env", "VARIAVEL_QUE_NAO_EXISTE_XYZ", "list",
        )
        self.assertEqual(code, 1)
        self.assertIn("vazia ou ausente", err)

    def test_generate_password_and_passphrase(self):
        code, out, err = self.run_cli("generate", "--length", "24")
        self.assertEqual(code, 0)
        self.assertEqual(len(out.strip()), 24)
        self.assertIn("bits", err)
        code, out, _ = self.run_cli("generate", "--passphrase", "--words", "5")
        self.assertEqual(code, 0)
        self.assertEqual(len(out.strip().split("-")), 5)

    def test_audit_single_password(self):
        code, out, _ = self.run_cli(
            "audit", "--password-env-entry", "VAULT_TEST_CANDIDATE"
        )
        self.assertEqual(code, 0)
        self.assertIn("0/4", out)


if __name__ == "__main__":
    unittest.main()
