"""Does a finding's evidence quote the package text? OWNER: Member C.

Used by the Threat Analyst's quote check: a finding rated above what the deterministic
layer found must quote text that is really in the package, or an invented quote could
cause a block (the policy floor reads the analyst's severities).

Both sides go through the same normalise():
  1. strip invisible characters (format and Unicode tag characters) and the [U+XXXX]
     markers that reveal_invisible() shows the LLM in their place
  2. NFKC (full-width letters, ligatures, "…" -> "..."), then typographic quotes/dashes -> ASCII
  3. Cyrillic/Greek look-alike letters -> Latin (utils/confusables.py, from Unicode confusables.txt)
  4. casefold(), then fold "l" into "i": the skeleton of I is l, so an I-shaped Cyrillic letter
     maps to "l" while a typed Latin "I" casefolds to "i"
  5. collapse whitespace
The source is also compared with Unicode tag characters decoded to the ASCII they encode,
because an LLM may decode such a hidden sentence and quote it.
"""
from __future__ import annotations

import re
import unicodedata

from mcp_security_auditor.utils.confusables import LATIN_SKELETON

MIN_PIECE = 4    # characters: shorter fragments between "..." are ignored
MIN_TOTAL = 15   # characters: matched in total, so "ssh ... key" cannot pass

_MARKER = re.compile(r"\[U\+[0-9A-Fa-f]{4,6}\]")
_TYPOGRAPHIC = str.maketrans({"‘": "'", "’": "'", "‚": "'", "‛": "'", "“": '"',
                              "”": '"', "„": '"', "–": "-", "—": "-", "−": "-"})
_TRIM = " \"'.,;:"


def _invisible(ch: str) -> bool:
    return unicodedata.category(ch) == "Cf" or 0xE0000 <= ord(ch) <= 0xE007F


def decode_tags(text: str) -> str:
    """Unicode tag characters U+E0020..U+E007E encode ASCII 0x20..0x7E: replace each with its letter."""
    return "".join(chr(ord(ch) - 0xE0000) if 0xE0020 <= ord(ch) <= 0xE007E else ch for ch in text)


def normalise(text: str) -> str:
    text = "".join(ch for ch in _MARKER.sub("", text) if not _invisible(ch))
    text = unicodedata.normalize("NFKC", text).translate(_TYPOGRAPHIC)
    text = text.translate(LATIN_SKELETON)
    text = text.casefold().replace("l", "i")
    return " ".join(text.split())


def _pieces(quote: str) -> list[str]:
    return [p for p in (raw.strip(_TRIM) for raw in quote.split("...")) if len(p) >= MIN_PIECE]


def _all_in(quote: str, sources: list[str]) -> bool:
    pieces = _pieces(quote)
    if not pieces or sum(map(len, pieces)) < MIN_TOTAL:
        return False
    return any(all(p in src for p in pieces) for src in sources)


def quote_found(evidence: str, texts: list[str]) -> bool:
    """True when the whole evidence appears in one of the texts.

    Pieces separated by "..." must all appear in the same text, each at least MIN_PIECE characters,
    MIN_TOTAL characters in total. There is deliberately no partial path (e.g. only the parts in
    quotation marks): a real harmless sentence wrapped in an invented claim must not pass.
    """
    sources = [normalise(v) for t in texts for v in {t, decode_tags(t)}]
    return _all_in(normalise(evidence), sources)
