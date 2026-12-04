"""Generate src/mcp_security_auditor/utils/confusables.py from Unicode's confusables.txt. OWNER: Member C.

Run once per Unicode release and commit the output; the audit never downloads anything at runtime.

    curl -o confusables.txt https://www.unicode.org/Public/security/latest/confusables.txt
    python scripts/gen_confusables.py confusables.txt src/mcp_security_auditor/utils/confusables.py

The rule is generic (not derived from any sample): keep single-code-point mappings whose source is a
Cyrillic or Greek letter and whose target is a single ASCII Latin letter.
"""
import re
import sys
import unicodedata

path, out = sys.argv[1], sys.argv[2]
text = open(path, encoding="utf-8-sig").read()
version = re.search(r"^# Version: (\S+)", text, re.M).group(1)
date = re.search(r"^# Date: ([0-9-]+)", text, re.M).group(1)
rows = {}
for line in text.splitlines():
    line = line.split("#")[0].strip()
    if not line:
        continue
    src, tgt, *_ = [p.strip() for p in line.split(";")]
    s = [chr(int(x, 16)) for x in src.split()]
    t = [chr(int(x, 16)) for x in tgt.split()]
    if len(s) != 1 or len(t) != 1:
        continue
    s, t = s[0], t[0]
    if not (t.isascii() and t.isalpha()):
        continue
    if unicodedata.category(s).startswith("L") and unicodedata.name(s, "").startswith(("CYRILLIC", "GREEK")):
        rows[s] = t
lines = [f"    {ord(s):#06x}: {t!r},  # {s} {unicodedata.name(s)}" for s, t in sorted(rows.items(), key=lambda kv: ord(kv[0]))]
body = "\n".join(lines)
open(out, "w", encoding="utf-8").write(f'''"""Look-alike letters for comparing quotes with package text. GENERATED, do not edit by hand. OWNER: Member C.

Source: Unicode confusables.txt (UTS #39), Version {version}, dated {date}
(https://www.unicode.org/Public/security/latest/confusables.txt).
Kept: single-code-point mappings whose source is a Cyrillic or Greek letter and whose target is a
single ASCII Latin letter. Uppercase and lowercase letters are both kept, because the map is applied
before casefold(). Some I-shaped letters map to "l" (the skeleton of I is l); utils/quotes.py folds
l and i together after casefold() so matching stays case-insensitive.

Shipped as code so an audit never downloads anything at runtime. Regenerate with scripts/gen_confusables.py.
"""
from __future__ import annotations

LATIN_SKELETON: dict[int, str] = {{
{body}
}}
''')
print(version, date, len(rows))
