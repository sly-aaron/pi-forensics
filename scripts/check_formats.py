import pathlib
import re
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
t = pathlib.Path(sys.argv[1])
bad = []
for p in (t / "answers").glob("Q*.md"):
    s = p.read_text(encoding="utf-8-sig")
    fm = dict(re.findall(r'^(answer|status):\s*"?(.*?)"?$', s, re.M))
    q = (t / "questions" / f"{p.stem}.md").read_text(encoding="utf-8-sig")
    typ = "single" if "单选题" in q else ("multi" if "多选题" in q else "fill")
    ans = fm.get("answer", "")
    if not ans:
        bad.append((p.stem, "EMPTY"))
    elif typ == "single" and not re.fullmatch(r"[A-Z]", ans):
        bad.append((p.stem, ans))
    elif typ == "multi" and not re.fullmatch(r"[A-Z]+", ans):
        bad.append((p.stem, ans))
print("bad", bad)
