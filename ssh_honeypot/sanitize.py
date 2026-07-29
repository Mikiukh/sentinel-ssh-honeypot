"""Sanitização de todo texto controlado por clientes remotos."""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class SanitizedText:
    """Texto seguro e metadados que preservam a informação de truncamento."""

    value: str
    original_length: int
    truncated: bool


def _visible_escape(character: str) -> str:
    """Representa um caractere perigoso sem inseri-lo literalmente no log."""

    codepoint = ord(character)
    if codepoint <= 0xFF:
        return f"\\x{codepoint:02x}"
    if codepoint <= 0xFFFF:
        return f"\\u{codepoint:04x}"
    return f"\\U{codepoint:08x}"


def sanitize_untrusted(
    value: object,
    max_chars: int,
    *,
    escape_backslash: bool = True,
) -> SanitizedText:
    """Remove a capacidade de texto remoto controlar logs ou terminais.

    Não normalizamos Unicode porque isso alteraria credenciais legítimas. Em
    vez disso, mantemos caracteres imprimíveis e escapamos toda a categoria
    Unicode "Other", que inclui controles ANSI, CR/LF, surrogates, controles
    bidirecionais e caracteres invisíveis de formatação.
    """

    if max_chars < 1:
        raise ValueError("max_chars deve ser positivo")

    text = value if isinstance(value, str) else str(value)
    original_length = len(text)
    limited = text[:max_chars]
    safe: list[str] = []

    for character in limited:
        category = unicodedata.category(character)
        # Escapar a própria barra torna a representação reversível: uma
        # quebra de linha vira "\x0a", enquanto a entrada literal "\x0a"
        # vira "\\x0a" e não é confundida com o controle original.
        if character == "\\" and escape_backslash:
            safe.append("\\\\")
        elif category.startswith("C") or not character.isprintable():
            safe.append(_visible_escape(character))
        else:
            safe.append(character)

    return SanitizedText(
        value="".join(safe),
        original_length=original_length,
        truncated=original_length > max_chars,
    )


def neutralize_mentions(value: str) -> str:
    """Impede que credenciais virem menções em serviços de mensagens."""

    return value.replace("@", "＠")


def escape_discord_markdown(value: str) -> str:
    """Escapa Markdown do Discord sem reintroduzir caracteres de controle."""

    escaped: list[str] = []
    for character in value:
        if character in "\\`*_{}[]()#+-.!|>~":
            escaped.append("\\")
        escaped.append(character)
    return "".join(escaped)
