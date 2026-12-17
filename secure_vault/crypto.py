"""Primitivas criptográficas educacionais, apenas com a biblioteca padrão.

AVISO EDUCACIONAL
-----------------
Este módulo demonstra os *conceitos* de um cofre de senhas local:

1. Derivação de chave com PBKDF2-HMAC-SHA256, salt aleatório e muitas
   iterações (``hashlib.pbkdf2_hmac``).
2. Separação de chaves: da chave mestra derivam-se, via HMAC com rótulos
   distintos, uma chave de cifragem e uma chave de autenticação.
3. Cifragem autenticada no esquema *encrypt-then-MAC*: um fluxo de bytes
   gerado por HMAC-SHA256(chave, nonce || contador) é combinado (XOR) com
   o texto claro e, depois, um HMAC cobre cabeçalho + nonce + texto
   cifrado. A tag é verificada com ``hmac.compare_digest`` **antes** de
   qualquer decifragem.

Isso NÃO é uma implementação auditada nem um substituto de bibliotecas
consagradas. Em produção, use Argon2id/scrypt para a senha mestra e uma
AEAD auditada (AES-GCM ou ChaCha20-Poly1305, ex.: via ``cryptography``),
além de considerar gerenciadores de senhas estabelecidos. Não guarde
senhas reais neste cofre de laboratório.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import struct
from dataclasses import dataclass

from .errors import AuthenticationError

# OWASP (2023+) recomenda 600_000 iterações para PBKDF2-HMAC-SHA256.
DEFAULT_ITERATIONS = 600_000
MIN_ITERATIONS = 100_000
SALT_BYTES = 16
NONCE_BYTES = 16
KEY_BYTES = 32
TAG_BYTES = 32  # saída completa do HMAC-SHA256

_ENC_LABEL = b"secure-password-vault-lab/v1/encryption"
_MAC_LABEL = b"secure-password-vault-lab/v1/authentication"


@dataclass(frozen=True)
class DerivedKeys:
    """Chaves separadas por finalidade (nunca reutilize a mesma chave)."""

    encryption: bytes
    authentication: bytes


@dataclass(frozen=True)
class SealedBlob:
    """Resultado da cifragem autenticada de um bloco de bytes."""

    nonce: bytes
    ciphertext: bytes
    tag: bytes


def derive_keys(password: str, salt: bytes, iterations: int) -> DerivedKeys:
    """Deriva chaves de cifragem/autenticação a partir da senha mestra.

    A senha é codificada em UTF-8. O salt deve ser aleatório e único por
    cofre; as iterações tornam cada tentativa de força bruta mais cara.
    """
    if not password:
        raise ValueError("a senha mestra não pode ser vazia")
    if len(salt) < 8:
        raise ValueError("salt muito curto")
    if iterations < 1:
        raise ValueError("iterações devem ser positivas")
    master = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, iterations, dklen=KEY_BYTES
    )
    return DerivedKeys(
        encryption=hmac.new(master, _ENC_LABEL, hashlib.sha256).digest(),
        authentication=hmac.new(master, _MAC_LABEL, hashlib.sha256).digest(),
    )


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    """Gera ``length`` bytes pseudoaleatórios: HMAC(key, nonce || contador)."""
    blocks = []
    counter = 0
    produced = 0
    while produced < length:
        block = hmac.new(
            key, nonce + struct.pack(">Q", counter), hashlib.sha256
        ).digest()
        blocks.append(block)
        produced += len(block)
        counter += 1
    return b"".join(blocks)[:length]


def _xor(data: bytes, stream: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(data, stream))


def _tag(mac_key: bytes, header: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    # Comprimentos prefixados evitam ambiguidade entre os campos (um
    # atacante não consegue "mover" bytes de um campo para outro).
    mac = hmac.new(mac_key, digestmod=hashlib.sha256)
    for part in (header, nonce, ciphertext):
        mac.update(struct.pack(">Q", len(part)))
        mac.update(part)
    return mac.digest()


def seal(
    keys: DerivedKeys,
    plaintext: bytes,
    header: bytes = b"",
    nonce: bytes | None = None,
) -> SealedBlob:
    """Cifra e autentica ``plaintext`` (encrypt-then-MAC).

    ``header`` são dados associados: não são cifrados, mas são cobertos
    pela tag (ex.: versão do formato e parâmetros do KDF). Assim, ninguém
    consegue enfraquecer os parâmetros gravados sem invalidar a tag.
    Um nonce novo e aleatório é gerado a cada chamada — reutilizar nonce
    com a mesma chave vazaria o XOR de dois textos claros.
    """
    if nonce is None:
        nonce = os.urandom(NONCE_BYTES)
    if len(nonce) != NONCE_BYTES:
        raise ValueError(f"nonce deve ter {NONCE_BYTES} bytes")
    ciphertext = _xor(plaintext, _keystream(keys.encryption, nonce, len(plaintext)))
    return SealedBlob(
        nonce=nonce,
        ciphertext=ciphertext,
        tag=_tag(keys.authentication, header, nonce, ciphertext),
    )


def unseal(keys: DerivedKeys, blob: SealedBlob, header: bytes = b"") -> bytes:
    """Verifica a tag e só então decifra. Falha de forma genérica."""
    expected = _tag(keys.authentication, header, blob.nonce, blob.ciphertext)
    if len(blob.tag) != TAG_BYTES or not hmac.compare_digest(expected, blob.tag):
        raise AuthenticationError(
            "não foi possível abrir o cofre: senha incorreta ou arquivo adulterado"
        )
    return _xor(
        blob.ciphertext,
        _keystream(keys.encryption, blob.nonce, len(blob.ciphertext)),
    )
