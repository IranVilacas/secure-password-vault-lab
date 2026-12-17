"""Gerador de senhas e frases-senha usando ``secrets`` (CSPRNG do SO).

Nunca use ``random`` para senhas: ele é previsível. ``secrets`` usa a
fonte de aleatoriedade criptográfica do sistema operacional.
"""

from __future__ import annotations

import math
import secrets
import string

LOWERCASE = string.ascii_lowercase
UPPERCASE = string.ascii_uppercase
DIGITS = string.digits
# Símbolos comuns e seguros para colar em formulários (sem aspas/barras).
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?~"
AMBIGUOUS = "Il1O0|`'\""

# Lista curta e fictícia para frases-senha de laboratório. Uma lista real
# (ex.: EFF diceware) tem 7.776 palavras (~12,9 bits/palavra); com ~145
# palavras aqui, cada palavra vale ~7,2 bits — use mais palavras.
_WORDS = (
    "abacaxi acacia agulha alce alvorada ambar ancora andorinha anel apito "
    "arara arco areia arpoa arvore asa atlas atum aurora aveia azul bacia "
    "bagre baia bambu barco barril basalto bico bisao bloco bolha bosque "
    "botao brisa broto buzio cabana cacto cafe caixa calango campo canoa "
    "capim caracol carvalho cascata castor cavalo cedro ceu cha chuva "
    "cidade cima cipó circo cobra coco coelho colina cometa concha coral "
    "coruja costa cravo cristal cuia dente deserto diamante duna eclipse "
    "elefante embalo encosta enxada erva escada esmeralda espelho espuma "
    "estrela fada falcao farinha farol favo feixe felino ferro figo "
    "fileira flauta flor folha fonte forja formiga foto foz fragata "
    "fruta fumaça funil furacao gaivota galho galo gama garca garfo "
    "garoa gato gaveta gelo gemma girafa girassol glaciar goiaba golfo "
    "gota grao grilo gruta guarda guaxinim harpa hera horizonte horta "
    "ilha ima inverno ipe isca jabuti jacaranda jade janela jardim jato"
).split()


def generate_password(
    length: int = 20,
    *,
    lowercase: bool = True,
    uppercase: bool = True,
    digits: bool = True,
    symbols: bool = True,
    exclude_ambiguous: bool = False,
) -> str:
    """Gera uma senha com pelo menos um caractere de cada classe ativa."""
    classes: list[str] = []
    for enabled, alphabet in (
        (lowercase, LOWERCASE),
        (uppercase, UPPERCASE),
        (digits, DIGITS),
        (symbols, SYMBOLS),
    ):
        if not enabled:
            continue
        if exclude_ambiguous:
            alphabet = "".join(c for c in alphabet if c not in AMBIGUOUS)
        classes.append(alphabet)
    if not classes:
        raise ValueError("ative pelo menos uma classe de caracteres")
    if length < len(classes):
        raise ValueError(
            f"comprimento mínimo é {len(classes)} (um por classe ativa)"
        )
    if length > 1024:
        raise ValueError("comprimento máximo é 1024")
    pool = "".join(classes)
    chars = [secrets.choice(alphabet) for alphabet in classes]
    chars += [secrets.choice(pool) for _ in range(length - len(chars))]
    # Embaralhamento Fisher-Yates com CSPRNG: sem ele, a posição de cada
    # classe seria previsível (ex.: primeiro caractere sempre minúsculo).
    for i in range(len(chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        chars[i], chars[j] = chars[j], chars[i]
    return "".join(chars)


def password_entropy_bits(password: str) -> float:
    """Estimativa grosseira: comprimento × log2(tamanho do alfabeto usado).

    É um teto otimista — senhas escolhidas por humanos têm muito menos
    entropia real. Serve para comparar senhas *geradas*, não para auditar
    senhas humanas (veja ``strength.py``).
    """
    pool = 0
    if any(c in LOWERCASE for c in password):
        pool += len(LOWERCASE)
    if any(c in UPPERCASE for c in password):
        pool += len(UPPERCASE)
    if any(c in DIGITS for c in password):
        pool += len(DIGITS)
    if any(c in SYMBOLS for c in password):
        pool += len(SYMBOLS)
    if any(c not in LOWERCASE + UPPERCASE + DIGITS + SYMBOLS for c in password):
        pool += 32  # outros símbolos/acentos: aproximação conservadora
    if pool == 0:
        return 0.0
    return len(password) * math.log2(pool)


def generate_passphrase(
    words: int = 6, *, separator: str = "-", capitalize: bool = False,
    append_digit: bool = False,
) -> str:
    """Gera uma frase-senha, ex.: ``farol-brisa-cristal-...``."""
    if words < 3:
        raise ValueError("use pelo menos 3 palavras")
    if words > 32:
        raise ValueError("use no máximo 32 palavras")
    chosen = [secrets.choice(_WORDS) for _ in range(words)]
    if capitalize:
        chosen = [w.capitalize() for w in chosen]
    phrase = separator.join(chosen)
    if append_digit:
        phrase += str(secrets.randbelow(10))
    return phrase


def passphrase_entropy_bits(words: int) -> float:
    """Bits de entropia da frase: palavras × log2(tamanho da lista)."""
    return words * math.log2(len(_WORDS))
