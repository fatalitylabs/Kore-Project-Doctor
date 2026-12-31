"""Leitura de arquivo de ignore do Kore Project Doctor (`.kore-doctorignore`).

Formato por linha, estilo gitify simplificado:
- `#` inicia comentário; linha em branco é ignorada
- `/` no final marca padrão de pasta (vale para tudo sob esse nome)
- regra com `/` no meio ou início fica ancorada à raiz
- sem `/`, casa com nome de arquivo ou qualquer segmento do caminho
- `*` casa dentro de um segmento, `?` casa um caractere, `[abc]` casa um do conjunto, `**` atravessa pastas
- negação `!` não é suportada (desconsiderada)
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Iterable


def _translate(pattern: str) -> str:
    """Converte um padrão de ignore em expressão regular.

    `**` vira `.*` (atravessa pastas), `*` vira `[^/]*` (dentro de um segmento),
    `?` vira `[^/]`. Padrão sem `/` é prefixado por `(^|.*/)` para casar em
    qualquer nível. Pasta (terminada em `/`) casa tudo sob ela.
    """
    pat = pattern.strip()
    if pat.endswith("/"):
        # pasta: casa o diretório e tudo sob ele
        pat = pat[:-1]
        regex = "(^|.*/)" + re.escape(pat) + "(/.*)?$"
        return regex

    # Converte curingas glob para regex
    out = []
    i = 0
    while i < len(pat):
        ch = pat[i]
        if ch == "*" and i + 1 < len(pat) and pat[i + 1] == "*":
            out.append(".*")
            i += 2
            continue
        if ch == "*":
            out.append("[^/]*")
            i += 1
            continue
        if ch == "?":
            out.append("[^/]")
            i += 1
            continue
        if ch == "[":
            # copia a classe de colchetes até o fechamento
            j = i + 1
            while j < len(pat) and pat[j] != "]":
                j += 1
            out.append(pat[i : j + 1])
            i = j + 1
            continue
        out.append(re.escape(ch))
        i += 1

    body = "".join(out)
    if "/" in pat:
        # ancorado à raiz
        regex = "^" + body + "$"
    else:
        # casa em qualquer nível do caminho, ou só o nome do arquivo
        regex = "(^|.*/)" + body + "$"
    return regex


class IgnoreSet:
    """Conjunto de padrões de ignore com teste de caminho."""

    def __init__(self, patterns: Iterable[str] | None = None):
        self._regexes: list[re.Pattern[str]] = []
        for pat in patterns or []:
            pat = pat.strip()
            if not pat or pat.startswith("#") or pat.startswith("!"):
                continue
            self._regexes.append(re.compile(_translate(pat)))

    def is_ignored(self, path: str) -> bool:
        posix = path.replace("\\", "/")
        for rx in self._regexes:
            if rx.search(posix):
                return True
        return False

    @classmethod
    def from_file(cls, path: Path) -> "IgnoreSet":
        if not path.is_file() or path.is_symlink():
            return cls()
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return cls()
        return cls(lines)

    @classmethod
    def from_root(cls, root: Path) -> "IgnoreSet":
        return cls.from_file(root / ".kore-doctorignore")
