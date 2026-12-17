"""Exceções públicas do cofre.

As mensagens são propositalmente genéricas quando envolvem autenticação:
quem abre o arquivo não deve conseguir distinguir "senha errada" de
"arquivo adulterado/corrompido" apenas pela mensagem de erro.
"""


class VaultError(Exception):
    """Erro base do projeto."""


class VaultAlreadyExistsError(VaultError):
    """Tentativa de criar um cofre sobre um arquivo existente."""


class VaultNotFoundError(VaultError):
    """Arquivo do cofre não encontrado."""


class InvalidVaultError(VaultError):
    """Arquivo existe, mas não é um cofre válido/suportado."""


class AuthenticationError(VaultError):
    """Senha mestra incorreta ou dados adulterados (indistinguíveis)."""


class EntryNotFoundError(VaultError):
    """Nenhuma entrada corresponde ao identificador/título informado."""


class DuplicateEntryError(VaultError):
    """Já existe uma entrada com o mesmo título (comparação sem caixa)."""
