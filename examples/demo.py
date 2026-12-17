"""Demo com dados 100% fictícios, em diretório temporário.

Uso:  python examples/demo.py
"""

import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from secure_vault import Entry, Vault, audit_password, generate_password  # noqa: E402
from secure_vault.errors import AuthenticationError  # noqa: E402

MASTER = "frase-mestra-ficticia-da-demo"  # nunca use uma senha real aqui


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "demo.vault.json"
        # Poucas iterações só para a demo ser instantânea; o padrão do
        # projeto é 600_000 (OWASP para PBKDF2-HMAC-SHA256).
        vault = Vault.create(path, MASTER, iterations=10_000)
        vault.add_entry(Entry(
            title="Site Exemplo", username="usuario.exemplo",
            password=generate_password(20),
            url="https://exemplo.invalid", tags=["demo"],
        ))
        vault.add_entry(Entry(
            title="Conta Fraca Fictícia", username="ana.exemplo",
            password="123456", tags=["demo"],
        ))
        print("Entradas:", [e.title for e in vault.list_entries()])
        print("\nAuditoria do cofre:")
        for entry, report in vault.audit():
            print(f"- {entry.title}: {report.score}/4 ({report.label})")
            for tip in report.feedback:
                print(f"    - {tip}")

        raw = path.read_text(encoding="utf-8")
        print("\nO arquivo contém título/senha em texto claro?",
              "Site Exemplo" in raw or "123456" in raw)

        reopened = Vault.open(path, MASTER)
        print("Reaberto com a senha certa:", len(reopened), "entradas")
        try:
            Vault.open(path, "senha-errada")
        except AuthenticationError as exc:
            print("Senha errada rejeitada:", exc)

        document = json.loads(raw)
        document["kdf"]["iterations"] = 1  # tentativa de enfraquecer o KDF
        path.write_text(json.dumps(document), encoding="utf-8")
        try:
            Vault.open(path, MASTER)
        except AuthenticationError as exc:
            print("Adulteração do KDF rejeitada:", exc)

    print("\nAuditoria avulsa de '123456':", audit_password("123456").label)
    print("Senha gerada de exemplo:", generate_password(20))


if __name__ == "__main__":
    main()
