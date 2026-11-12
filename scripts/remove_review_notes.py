"""Remove the REVIEW-NOTE markers added for code review.

Run from anywhere:
    python scripts/remove_review_notes.py --dry-run   # show what would change
    python scripts/remove_review_notes.py             # make the changes

What it removes:
  * Python / YAML lines that start with   # REVIEW-NOTE
  * Markdown lines that start with        > **REVIEW-NOTE
  * docs/REVIEW_NOTES.md
  * this script (and the scripts/ folder if it ends up empty)

Only whole comment/note lines are deleted, so program behaviour is unchanged.
Run `python -m pytest` afterwards to confirm.
"""

from __future__ import annotations

import argparse
import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", ".pytest_cache", "reports", "evidence", "node_modules"}
NOTES_FILE = ROOT / "docs" / "REVIEW_NOTES.md"
THIS_FILE = Path(__file__).resolve()

CODE_MARKER = "# REVIEW-NOTE"        # .py, .yaml, .yml
MD_MARKER = "> **REVIEW-NOTE"        # .md


def _files():
    for path in ROOT.rglob("*"):
        if not path.is_file() or any(part in SKIP_DIRS for part in path.relative_to(ROOT).parts):
            continue
        if path in (NOTES_FILE, THIS_FILE):
            continue
        if path.suffix in (".py", ".yaml", ".yml", ".md"):
            yield path


def _strip(path: Path) -> tuple[str, int]:
    text = path.read_text(encoding="utf-8")
    marker = MD_MARKER if path.suffix == ".md" else CODE_MARKER
    kept, removed = [], 0
    for line in text.splitlines(keepends=True):
        if line.lstrip().startswith(marker):
            removed += 1
        else:
            kept.append(line)
    new = "".join(kept)
    if path.suffix == ".md" and removed:
        new = re.sub(r"\n{3,}", "\n\n", new)   # tidy the blank line a note leaves behind
    return new, removed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dry-run", action="store_true", help="only list what would be removed")
    args = parser.parse_args()

    total = 0
    for path in sorted(_files()):
        new, removed = _strip(path)
        if not removed:
            continue
        total += removed
        print(f"  {removed:3d} note line(s)  {path.relative_to(ROOT)}")
        if not args.dry_run:
            path.write_text(new, encoding="utf-8")

    extras = [p for p in (NOTES_FILE, THIS_FILE) if p.exists()]
    for p in extras:
        print(f"  delete file      {p.relative_to(ROOT)}")

    if args.dry_run:
        print(f"\nDry run: {total} note line(s) and {len(extras)} file(s) would be removed. Nothing changed.")
        return 0

    for p in extras:
        p.unlink()
    scripts_dir = THIS_FILE.parent
    shutil.rmtree(scripts_dir / "__pycache__", ignore_errors=True)
    if scripts_dir.exists() and not any(scripts_dir.iterdir()):
        scripts_dir.rmdir()

    leftovers = [str(p.relative_to(ROOT)) for p in _files() if "REVIEW-NOTE" in p.read_text(encoding="utf-8")]
    print(f"\nRemoved {total} note line(s) and {len(extras)} file(s).")
    if leftovers:
        print("Still mentions REVIEW-NOTE (check by hand):", ", ".join(leftovers))
        return 1
    print("No REVIEW-NOTE text left. Now run:  python -m pytest")
    return 0


if __name__ == "__main__":
    sys.exit(main())
