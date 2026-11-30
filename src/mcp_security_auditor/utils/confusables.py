"""Look-alike letters for comparing quotes with package text. GENERATED, do not edit by hand. OWNER: Member C.

Source: Unicode confusables.txt (UTS #39), Version 18.0.0, dated 2026-08-06
(https://www.unicode.org/Public/security/latest/confusables.txt).
Kept: single-code-point mappings whose source is a Cyrillic or Greek letter and whose target is a
single ASCII Latin letter. Uppercase and lowercase letters are both kept, because the map is applied
before casefold(). Some I-shaped letters map to "l" (the skeleton of I is l); utils/quotes.py folds
l and i together after casefold() so matching stays case-insensitive.

Shipped as code so an audit never downloads anything at runtime. Regenerate with scripts/gen_confusables.py.
"""
from __future__ import annotations

LATIN_SKELETON: dict[int, str] = {
    0x037f: 'J',  # Ϳ GREEK CAPITAL LETTER YOT
    0x0391: 'A',  # Α GREEK CAPITAL LETTER ALPHA
    0x0392: 'B',  # Β GREEK CAPITAL LETTER BETA
    0x0395: 'E',  # Ε GREEK CAPITAL LETTER EPSILON
    0x0396: 'Z',  # Ζ GREEK CAPITAL LETTER ZETA
    0x0397: 'H',  # Η GREEK CAPITAL LETTER ETA
    0x0399: 'l',  # Ι GREEK CAPITAL LETTER IOTA
    0x039a: 'K',  # Κ GREEK CAPITAL LETTER KAPPA
    0x039c: 'M',  # Μ GREEK CAPITAL LETTER MU
    0x039d: 'N',  # Ν GREEK CAPITAL LETTER NU
    0x039f: 'O',  # Ο GREEK CAPITAL LETTER OMICRON
    0x03a1: 'P',  # Ρ GREEK CAPITAL LETTER RHO
    0x03a4: 'T',  # Τ GREEK CAPITAL LETTER TAU
    0x03a5: 'Y',  # Υ GREEK CAPITAL LETTER UPSILON
    0x03a7: 'X',  # Χ GREEK CAPITAL LETTER CHI
    0x03b1: 'a',  # α GREEK SMALL LETTER ALPHA
    0x03b3: 'y',  # γ GREEK SMALL LETTER GAMMA
    0x03b9: 'i',  # ι GREEK SMALL LETTER IOTA
    0x03bd: 'v',  # ν GREEK SMALL LETTER NU
    0x03bf: 'o',  # ο GREEK SMALL LETTER OMICRON
    0x03c1: 'p',  # ρ GREEK SMALL LETTER RHO
    0x03c3: 'o',  # σ GREEK SMALL LETTER SIGMA
    0x03c5: 'u',  # υ GREEK SMALL LETTER UPSILON
    0x03d2: 'Y',  # ϒ GREEK UPSILON WITH HOOK SYMBOL
    0x03dc: 'F',  # Ϝ GREEK LETTER DIGAMMA
    0x03f1: 'p',  # ϱ GREEK RHO SYMBOL
    0x03f2: 'c',  # ϲ GREEK LUNATE SIGMA SYMBOL
    0x03f3: 'j',  # ϳ GREEK LETTER YOT
    0x03f8: 'p',  # ϸ GREEK SMALL LETTER SHO
    0x03f9: 'C',  # Ϲ GREEK CAPITAL LUNATE SIGMA SYMBOL
    0x03fa: 'M',  # Ϻ GREEK CAPITAL LETTER SAN
    0x0405: 'S',  # Ѕ CYRILLIC CAPITAL LETTER DZE
    0x0406: 'l',  # І CYRILLIC CAPITAL LETTER BYELORUSSIAN-UKRAINIAN I
    0x0408: 'J',  # Ј CYRILLIC CAPITAL LETTER JE
    0x0410: 'A',  # А CYRILLIC CAPITAL LETTER A
    0x0412: 'B',  # В CYRILLIC CAPITAL LETTER VE
    0x0415: 'E',  # Е CYRILLIC CAPITAL LETTER IE
    0x041a: 'K',  # К CYRILLIC CAPITAL LETTER KA
    0x041c: 'M',  # М CYRILLIC CAPITAL LETTER EM
    0x041d: 'H',  # Н CYRILLIC CAPITAL LETTER EN
    0x041e: 'O',  # О CYRILLIC CAPITAL LETTER O
    0x0420: 'P',  # Р CYRILLIC CAPITAL LETTER ER
    0x0421: 'C',  # С CYRILLIC CAPITAL LETTER ES
    0x0422: 'T',  # Т CYRILLIC CAPITAL LETTER TE
    0x0423: 'Y',  # У CYRILLIC CAPITAL LETTER U
    0x0425: 'X',  # Х CYRILLIC CAPITAL LETTER HA
    0x042c: 'b',  # Ь CYRILLIC CAPITAL LETTER SOFT SIGN
    0x0430: 'a',  # а CYRILLIC SMALL LETTER A
    0x0433: 'r',  # г CYRILLIC SMALL LETTER GHE
    0x0435: 'e',  # е CYRILLIC SMALL LETTER IE
    0x043e: 'o',  # о CYRILLIC SMALL LETTER O
    0x0440: 'p',  # р CYRILLIC SMALL LETTER ER
    0x0441: 'c',  # с CYRILLIC SMALL LETTER ES
    0x0443: 'y',  # у CYRILLIC SMALL LETTER U
    0x0445: 'x',  # х CYRILLIC SMALL LETTER HA
    0x0448: 'w',  # ш CYRILLIC SMALL LETTER SHA
    0x0455: 's',  # ѕ CYRILLIC SMALL LETTER DZE
    0x0456: 'i',  # і CYRILLIC SMALL LETTER BYELORUSSIAN-UKRAINIAN I
    0x0458: 'j',  # ј CYRILLIC SMALL LETTER JE
    0x0461: 'w',  # ѡ CYRILLIC SMALL LETTER OMEGA
    0x0474: 'V',  # Ѵ CYRILLIC CAPITAL LETTER IZHITSA
    0x0475: 'v',  # ѵ CYRILLIC SMALL LETTER IZHITSA
    0x04ae: 'Y',  # Ү CYRILLIC CAPITAL LETTER STRAIGHT U
    0x04af: 'y',  # ү CYRILLIC SMALL LETTER STRAIGHT U
    0x04ba: 'h',  # Һ CYRILLIC CAPITAL LETTER SHHA
    0x04bb: 'h',  # һ CYRILLIC SMALL LETTER SHHA
    0x04bd: 'e',  # ҽ CYRILLIC SMALL LETTER ABKHASIAN CHE
    0x04c0: 'l',  # Ӏ CYRILLIC LETTER PALOCHKA
    0x04cf: 'l',  # ӏ CYRILLIC SMALL LETTER PALOCHKA
    0x0501: 'd',  # ԁ CYRILLIC SMALL LETTER KOMI DE
    0x050c: 'G',  # Ԍ CYRILLIC CAPITAL LETTER KOMI SJE
    0x051a: 'Q',  # Ԛ CYRILLIC CAPITAL LETTER QA
    0x051b: 'q',  # ԛ CYRILLIC SMALL LETTER QA
    0x051c: 'W',  # Ԝ CYRILLIC CAPITAL LETTER WE
    0x051d: 'w',  # ԝ CYRILLIC SMALL LETTER WE
    0x1c82: 'o',  # ᲂ CYRILLIC SMALL LETTER NARROW O
    0x1c83: 'c',  # ᲃ CYRILLIC SMALL LETTER WIDE ES
    0x1d26: 'r',  # ᴦ GREEK LETTER SMALL CAPITAL GAMMA
    0xa647: 'i',  # ꙇ CYRILLIC SMALL LETTER IOTA
}
