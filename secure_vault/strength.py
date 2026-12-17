"""Auditoria heurística de força de senhas (educacional).

Combina comprimento, variedade de classes e penalidades para padrões que
atacantes testam primeiro: senhas comuns, sequências (``abcd``, ``1234``),
repetições, anos e uma única classe de caracteres. O resultado é uma
estimativa para *orientar* o usuário — não é uma garantia. Ferramentas
reais (ex.: zxcvbn) usam dicionários e modelos bem mais completos.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .generator import password_entropy_bits

# Amostra pequena de senhas vazadas/comuns (listas reais têm milhões).
COMMON_PASSWORDS = frozenset(
    """
    123456 123456789 12345678 12345 1234567 1234567890 123123 111111
    1234 qwerty abc123 senha senha123 password password1 admin admin123
    letmein monkey dragon football iloveyou sunshine master shadow
    superman batman login welcome charlie aa123456 donald freedom
    whatever qazwsx trustno1 starwars pokemon naruto brasil flamengo
    corinthians palmeiras saopaulo gremio vasco santos botafogo
    102030 112233 121212 123321 654321 7777777 88888888 000000
    qwerty123 1q2w3e4r zxcvbnm asdfgh asdf1234 mudarsenha trocar123
    """.split()
)

_SEQUENCES = (
    "abcdefghijklmnopqrstuvwxyz",
    "0123456789",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
)

LABELS = ("muito fraca", "fraca", "razoável", "forte", "muito forte")


@dataclass(frozen=True)
class StrengthReport:
    score: int  # 0 (muito fraca) a 4 (muito forte)
    label: str
    entropy_bits: float  # teto teórico pelo alfabeto; ver generator.py
    feedback: tuple[str, ...] = field(default_factory=tuple)


def _has_sequence(password: str, size: int = 4) -> bool:
    lowered = password.lower()
    for seq in _SEQUENCES:
        for i in range(len(seq) - size + 1):
            chunk = seq[i : i + size]
            if chunk in lowered or chunk[::-1] in lowered:
                return True
    return False


def audit_password(password: str) -> StrengthReport:
    """Avalia ``password`` e devolve nota 0–4 com dicas acionáveis."""
    feedback: list[str] = []
    if not password:
        return StrengthReport(0, LABELS[0], 0.0, ("a senha está vazia",))

    lowered = password.lower()
    classes = sum(
        bool(re.search(pattern, password))
        for pattern in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]")
    )

    score = 0
    if len(password) >= 8:
        score += 1
    if len(password) >= 12:
        score += 1
    if len(password) >= 16:
        score += 1
    if classes >= 3:
        score += 1
    if classes == 4 and len(password) >= 14:
        score += 1

    # Penalidades: padrões previsíveis derrubam a nota.
    if lowered in COMMON_PASSWORDS or re.sub(r"\d+$", "", lowered) in COMMON_PASSWORDS:
        score = 0
        feedback.append("é uma senha comum/conhecida — troque por uma gerada")
    if _has_sequence(password):
        score -= 1
        feedback.append("evite sequências como abcd, 1234 ou qwerty")
    if re.search(r"(.)\1{2,}", password):
        score -= 1
        feedback.append("evite repetir o mesmo caractere várias vezes")
    if re.search(r"(19|20)\d{2}", password):
        score -= 1
        feedback.append("evite anos e datas (fáceis de adivinhar)")
    if classes == 1 and len(password) < 16:
        score -= 1
        feedback.append("misture maiúsculas, minúsculas, dígitos e símbolos")
    if len(password) < 12:
        feedback.append("use pelo menos 12 caracteres (16+ é melhor)")
    if classes < 3:
        feedback.append("use pelo menos 3 classes de caracteres")

    score = max(0, min(4, score))
    if score >= 4 and not feedback:
        feedback.append("boa senha — guarde-a no cofre e não reutilize")
    return StrengthReport(
        score=score,
        label=LABELS[score],
        entropy_bits=round(password_entropy_bits(password), 1),
        feedback=tuple(feedback),
    )
