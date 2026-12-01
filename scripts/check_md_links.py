"""Check relative links and #anchors in Markdown files.

Usage: python3 -I scripts/check_md_links.py FILE.md...
Checks relative links and anchors in any Markdown files in this repo; see docs/security/README.md for how the checklists use it.
"""
import re, sys, pathlib
def slug(h):
    h = re.sub(r'`', '', h.strip().lower())
    h = re.sub(r'[^\w\- ]', '', h)
    return h.replace(' ', '-')
def fence_state(fence, line):
    # A fence closes only with the same character, at least as long as the opening.
    m = re.match(r'\s*(`{3,}|~{3,})', line)
    if fence is None:
        return (m.group(1), True) if m else (None, False)
    if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= len(fence):
        return None, True
    return fence, True
def anchors(p):
    out, seen = set(), {}
    fence = None
    for line in p.read_text().splitlines():
        fence, skip = fence_state(fence, line)
        if skip:
            continue
        m = re.match(r'#+\s+(.*)', line)
        if m:
            s = slug(m.group(1)); n = seen.get(s, 0); seen[s] = n + 1
            out.add(s if n == 0 else f"{s}-{n}")
    return out
if len(sys.argv) < 2:
    sys.exit('usage: scripts/check_md_links.py FILE.md... (see docs/security/README.md)')
bad = 0
for f in sys.argv[1:]:
    p = pathlib.Path(f)
    fence = None
    for i, line in enumerate(p.read_text().splitlines(), 1):
        fence, skip = fence_state(fence, line)
        if skip:
            continue
        line = re.sub(r'`[^`]*`', '', line)
        for t in re.findall(r'\]\(([^)\s]+)\)', line):
            if re.match(r'[a-z]+:', t): continue
            path, _, frag = t.partition('#')
            tp = (p.parent / path).resolve() if path else p.resolve()
            if not tp.exists():
                print(f"{f}:{i}: missing {t}"); bad += 1
            elif frag and tp.suffix == '.md' and frag not in anchors(tp):
                print(f"{f}:{i}: no anchor {t}"); bad += 1
sys.exit(1 if bad else 0)
