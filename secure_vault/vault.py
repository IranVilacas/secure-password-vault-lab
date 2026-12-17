"""Cofre local: formato de arquivo, entradas e persistência atômica.

Formato (JSON, versão 1) — tudo que é sensível fica dentro do blob cifrado,
inclusive títulos e usuários; por fora só há parâmetros públicos do KDF:

    {
      "format": "secure-password-vault-lab",
      "version": 1,
      "kdf": {"name": "PBKDF2-HMAC-SHA256", "iterations": 600000,
              "salt": "<base64>"},
      "cipher": {"name": "HMAC-SHA256-CTR-XOR + HMAC (encrypt-then-MAC)",
                 "nonce": "<base64>", "tag": "<base64>"},
      "ciphertext": "<base64>"
    }

O cabeçalho (formato, versão e parâmetros do KDF) entra como dado
associado da tag: adulterar as iterações ou o salt invalida a abertura.

Persistência: grava em arquivo temporário no mesmo diretório, faz
``fsync`` e ``os.replace`` (atômico no mesmo sistema de arquivos), com
permissão 0600 onde o SO suporta. Assim, uma queda no meio da gravação
não deixa um cofre truncado.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import tempfile
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .crypto import (
    DEFAULT_ITERATIONS,
    NONCE_BYTES,
    SALT_BYTES,
    SealedBlob,
    derive_keys,
    seal,
    unseal,
)
from .errors import (
    DuplicateEntryError,
    EntryNotFoundError,
    InvalidVaultError,
    VaultAlreadyExistsError,
    VaultNotFoundError,
)

FORMAT_NAME = "secure-password-vault-lab"
FORMAT_VERSION = 1
KDF_NAME = "PBKDF2-HMAC-SHA256"
CIPHER_NAME = "HMAC-SHA256-CTR-XOR + HMAC (encrypt-then-MAC)"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _b64encode(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64decode(text: object, field_name: str) -> bytes:
    if not isinstance(text, str):
        raise InvalidVaultError(f"campo {field_name!r} inválido no arquivo do cofre")
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError) as exc:
        raise InvalidVaultError(
            f"campo {field_name!r} não é base64 válido"
        ) from exc


@dataclass
class Entry:
    """Uma credencial guardada no cofre (dados sempre fictícios aqui)."""

    title: str
    username: str = ""
    password: str = ""
    url: str = ""
    notes: str = ""
    tags: list[str] = field(default_factory=list)
    id: str = field(default_factory=lambda: uuid.uuid4().hex)
    created_at: str = field(default_factory=_now)
    updated_at: str = field(default_factory=_now)

    def public_dict(self) -> dict:
        """Visão sem a senha, segura para listagens."""
        data = asdict(self)
        data.pop("password")
        return data


class Vault:
    """Cofre aberto em memória; use :meth:`create` ou :meth:`open`."""

    def __init__(
        self,
        path: Path,
        password: str,
        *,
        salt: bytes,
        iterations: int,
        entries: list[Entry] | None = None,
    ) -> None:
        self.path = Path(path)
        self._password = password
        self._salt = salt
        self._iterations = iterations
        self._entries: list[Entry] = list(entries or [])

    # -- construção -----------------------------------------------------
    @classmethod
    def create(
        cls,
        path: str | Path,
        password: str,
        *,
        iterations: int = DEFAULT_ITERATIONS,
        overwrite: bool = False,
    ) -> "Vault":
        path = Path(path)
        if path.exists() and not overwrite:
            raise VaultAlreadyExistsError(
                f"já existe um arquivo em {path} (use overwrite para substituir)"
            )
        if iterations < 1:
            raise ValueError("iterações devem ser positivas")
        vault = cls(
            path, password, salt=os.urandom(SALT_BYTES), iterations=iterations
        )
        vault.save()
        return vault

    @classmethod
    def open(cls, path: str | Path, password: str) -> "Vault":
        path = Path(path)
        if not path.exists():
            raise VaultNotFoundError(f"cofre não encontrado: {path}")
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise InvalidVaultError("arquivo do cofre ilegível ou corrompido") from exc
        header, salt, iterations, blob = cls._parse(document)
        keys = derive_keys(password, salt, iterations)
        plaintext = unseal(keys, blob, header=header)  # AuthenticationError
        try:
            payload = json.loads(plaintext.decode("utf-8"))
            entries = [Entry(**item) for item in payload["entries"]]
        except (KeyError, TypeError, ValueError, UnicodeDecodeError) as exc:
            raise InvalidVaultError("conteúdo do cofre corrompido") from exc
        return cls(path, password, salt=salt, iterations=iterations, entries=entries)

    @staticmethod
    def _parse(document: object) -> tuple[bytes, bytes, int, SealedBlob]:
        if not isinstance(document, dict):
            raise InvalidVaultError("arquivo do cofre inválido")
        if document.get("format") != FORMAT_NAME:
            raise InvalidVaultError("arquivo não é um cofre deste laboratório")
        if document.get("version") != FORMAT_VERSION:
            raise InvalidVaultError(
                f"versão de formato não suportada: {document.get('version')!r}"
            )
        try:
            kdf = document["kdf"]
            cipher = document["cipher"]
            iterations = int(kdf["iterations"])
            salt = _b64decode(kdf["salt"], "kdf.salt")
            nonce = _b64decode(cipher["nonce"], "cipher.nonce")
            tag = _b64decode(cipher["tag"], "cipher.tag")
            ciphertext = _b64decode(document["ciphertext"], "ciphertext")
        except (KeyError, TypeError, ValueError) as exc:
            if isinstance(exc, InvalidVaultError):
                raise
            raise InvalidVaultError("arquivo do cofre incompleto") from exc
        if kdf.get("name") != KDF_NAME or cipher.get("name") != CIPHER_NAME:
            raise InvalidVaultError("algoritmos do cofre não suportados")
        if iterations < 1 or len(nonce) != NONCE_BYTES:
            raise InvalidVaultError("parâmetros do cofre inválidos")
        header = Vault._header(salt, iterations)
        return header, salt, iterations, SealedBlob(nonce, ciphertext, tag)

    @staticmethod
    def _header(salt: bytes, iterations: int) -> bytes:
        """Dados associados autenticados junto ao texto cifrado."""
        return json.dumps(
            {
                "format": FORMAT_NAME,
                "version": FORMAT_VERSION,
                "kdf": KDF_NAME,
                "iterations": iterations,
                "salt": _b64encode(salt),
                "cipher": CIPHER_NAME,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

    # -- persistência ---------------------------------------------------
    def save(self) -> None:
        """Cifra o estado atual (nonce novo) e grava atomicamente."""
        payload = json.dumps(
            {"entries": [asdict(e) for e in self._entries]},
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        keys = derive_keys(self._password, self._salt, self._iterations)
        blob = seal(keys, payload, header=self._header(self._salt, self._iterations))
        document = {
            "format": FORMAT_NAME,
            "version": FORMAT_VERSION,
            "kdf": {
                "name": KDF_NAME,
                "iterations": self._iterations,
                "salt": _b64encode(self._salt),
            },
            "cipher": {
                "name": CIPHER_NAME,
                "nonce": _b64encode(blob.nonce),
                "tag": _b64encode(blob.tag),
            },
            "ciphertext": _b64encode(blob.ciphertext),
        }
        self._write_atomically(
            json.dumps(document, indent=2, ensure_ascii=False) + "\n"
        )

    def _write_atomically(self, text: str) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            dir=str(self.path.parent), prefix=self.path.name + ".", suffix=".tmp"
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(text)
                handle.flush()
                os.fsync(handle.fileno())
            try:
                os.chmod(tmp_name, 0o600)
            except OSError:
                pass  # sistemas sem permissões POSIX: melhor esforço
            os.replace(tmp_name, self.path)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    def change_master_password(self, new_password: str) -> None:
        """Troca a senha mestra: salt novo e recifragem completa."""
        if not new_password:
            raise ValueError("a nova senha mestra não pode ser vazia")
        self._password = new_password
        self._salt = os.urandom(SALT_BYTES)
        self.save()

    # -- entradas -------------------------------------------------------
    def add_entry(self, entry: Entry, *, save: bool = True) -> Entry:
        title = entry.title.strip()
        if not title:
            raise ValueError("o título da entrada é obrigatório")
        if any(e.title.casefold() == title.casefold() for e in self._entries):
            raise DuplicateEntryError(f"já existe uma entrada chamada {title!r}")
        entry.title = title
        entry.tags = sorted({t.strip().lower() for t in entry.tags if t.strip()})
        self._entries.append(entry)
        if save:
            self.save()
        return entry

    def get_entry(self, title_or_id: str) -> Entry:
        for entry in self._entries:
            if entry.id == title_or_id or (
                entry.title.casefold() == title_or_id.strip().casefold()
            ):
                return entry
        raise EntryNotFoundError(f"entrada não encontrada: {title_or_id!r}")

    def update_entry(self, title_or_id: str, *, save: bool = True, **changes) -> Entry:
        entry = self.get_entry(title_or_id)
        allowed = {"title", "username", "password", "url", "notes", "tags"}
        unknown = set(changes) - allowed
        if unknown:
            raise ValueError(f"campos não editáveis: {sorted(unknown)}")
        if "title" in changes:
            new_title = str(changes["title"]).strip()
            if not new_title:
                raise ValueError("o título da entrada é obrigatório")
            if any(
                e is not entry and e.title.casefold() == new_title.casefold()
                for e in self._entries
            ):
                raise DuplicateEntryError(f"já existe uma entrada chamada {new_title!r}")
            changes["title"] = new_title
        for key, value in changes.items():
            setattr(entry, key, value)
        if "tags" in changes:
            entry.tags = sorted({t.strip().lower() for t in entry.tags if t.strip()})
        entry.updated_at = _now()
        if save:
            self.save()
        return entry

    def remove_entry(self, title_or_id: str, *, save: bool = True) -> Entry:
        entry = self.get_entry(title_or_id)
        self._entries.remove(entry)
        if save:
            self.save()
        return entry

    def list_entries(self) -> list[Entry]:
        return sorted(self._entries, key=lambda e: e.title.casefold())

    def search(self, term: str) -> list[Entry]:
        needle = term.strip().casefold()
        if not needle:
            return self.list_entries()
        return [
            e
            for e in self.list_entries()
            if needle in e.title.casefold()
            or needle in e.username.casefold()
            or needle in e.url.casefold()
            or any(needle in tag for tag in e.tags)
        ]

    def audit(self) -> list[tuple[Entry, object]]:
        """Força de cada senha guardada + reutilização entre entradas.

        Devolve ``(entrada, relatório)``; senhas repetidas em mais de uma
        entrada ganham um aviso extra no relatório (via ``feedback``).
        """
        from dataclasses import replace

        from .strength import audit_password

        counts: dict[str, int] = {}
        for entry in self._entries:
            if entry.password:
                counts[entry.password] = counts.get(entry.password, 0) + 1
        results = []
        for entry in self.list_entries():
            report = audit_password(entry.password)
            if entry.password and counts.get(entry.password, 0) > 1:
                report = replace(
                    report,
                    score=min(report.score, 1),
                    feedback=report.feedback
                    + ("senha reutilizada em outra entrada — use uma única por site",),
                )
            results.append((entry, report))
        return results

    def __len__(self) -> int:
        return len(self._entries)
