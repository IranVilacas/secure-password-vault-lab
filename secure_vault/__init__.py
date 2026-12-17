"""Cofre de senhas local educacional — apenas biblioteca padrão.

Projeto de estudo/portfólio. Não guarde senhas reais: para uso de verdade,
prefira um gerenciador de senhas auditado. Veja o README.
"""

from .crypto import DEFAULT_ITERATIONS, derive_keys, seal, unseal
from .errors import (
    AuthenticationError,
    DuplicateEntryError,
    EntryNotFoundError,
    InvalidVaultError,
    VaultAlreadyExistsError,
    VaultError,
    VaultNotFoundError,
)
from .generator import generate_passphrase, generate_password
from .strength import StrengthReport, audit_password
from .vault import Entry, Vault

__version__ = "1.0.0"

__all__ = [
    "DEFAULT_ITERATIONS",
    "AuthenticationError",
    "DuplicateEntryError",
    "Entry",
    "EntryNotFoundError",
    "InvalidVaultError",
    "StrengthReport",
    "Vault",
    "VaultAlreadyExistsError",
    "VaultError",
    "VaultNotFoundError",
    "__version__",
    "audit_password",
    "derive_keys",
    "generate_passphrase",
    "generate_password",
    "seal",
    "unseal",
]
