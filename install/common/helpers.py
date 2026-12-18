#!/usr/bin/env python3
"""Small, testable helpers shared by the macOS and Windows installers.

    helpers.py agent-rules add    <target.md> <block.md>
    helpers.py agent-rules remove <target.md>
    helpers.py codex-conflicts    <config.toml>      exit 3 if conflicting lines exist
    helpers.py codex-fix          <config.toml>      comment them out (backup first)
    helpers.py codex-unfix        <config.toml>      undo codex-fix
    helpers.py manifest           <out.json> <file>...
    helpers.py check-json         <file>...
    helpers.py check-toml         <file>...         (needs Python 3.11+ tomllib; skipped otherwise)

Standard library only, Python 3.9+.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import sys
import time
from pathlib import Path
from typing import List

BEGIN = "<!-- AI-GUARD:BEGIN"
END = "<!-- AI-GUARD:END -->"
FIX_PREFIX = "# [AI Guard 已停用，與系統規範衝突] "


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return ""


def _backup(path: Path) -> Path:
    stamp = time.strftime("%Y%m%d-%H%M%S")
    dest = path.with_name(path.name + ".aiguard-backup-" + stamp)
    shutil.copy2(path, dest)
    return dest


def strip_block(text: str) -> str:
    pattern = re.compile(r"\n*" + re.escape(BEGIN) + r".*?" + re.escape(END) + r"\n?", re.S)
    return pattern.sub("\n", text).rstrip("\n") + ("\n" if text.strip() else "")


def agent_rules_add(target: Path, block_file: Path) -> None:
    block = _read(block_file).strip("\n")
    original = _read(target)
    body = strip_block(original) if original else ""
    new = (body.rstrip("\n") + "\n\n" if body.strip() else "") + block + "\n"
    if new == original:
        print("  不用變更：%s" % target)
        return
    target.parent.mkdir(parents=True, exist_ok=True)
    if original:
        print("  已備份：%s" % _backup(target))
    target.write_text(new, encoding="utf-8")
    print("  已加入安全守則：%s" % target)


def agent_rules_remove(target: Path) -> None:
    original = _read(target)
    if BEGIN not in original:
        return
    remaining = strip_block(original)
    if remaining.strip():
        target.write_text(remaining, encoding="utf-8")
    else:
        target.unlink()  # we created it; nothing of yours is left in it
    print("  已移除安全守則：%s" % target)


def codex_conflicts(text: str) -> List[int]:
    """Line indexes that conflict with managed permission profiles."""
    lines = text.splitlines()
    hits: List[int] = []
    in_table = False
    for i, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        if re.match(r"^\[", stripped):
            in_table = bool(re.match(r"^\[\s*sandbox_workspace_write\s*\]", stripped))
            if in_table:
                hits.append(i)
            continue
        if in_table and stripped:
            hits.append(i)
            continue
        if re.match(r'^(sandbox_mode\s*=|approval_policy\s*=\s*"(never|untrusted)")', stripped):
            hits.append(i)
    return hits


def codex_fix(path: Path) -> int:
    text = _read(path)
    hits = codex_conflicts(text)
    if not hits:
        print("  ~/.codex/config.toml 沒有衝突的設定")
        return 0
    print("  已備份：%s" % _backup(path))
    lines = text.splitlines()
    for i in hits:
        lines[i] = FIX_PREFIX + lines[i]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("  已註解 %d 行衝突設定（之後可用 codex-unfix 還原）" % len(hits))
    return 0


def codex_unfix(path: Path) -> int:
    text = _read(path)
    if FIX_PREFIX not in text:
        return 0
    path.write_text(text.replace(FIX_PREFIX, ""), encoding="utf-8")
    print("  已還原 ~/.codex/config.toml 先前被註解的設定")
    return 0


def manifest(out: Path, files: List[str]) -> None:
    data = {"version": 1, "installed_at": time.strftime("%Y-%m-%dT%H:%M:%S"), "files": {}}
    for f in files:
        p = Path(f)
        data["files"][str(p)] = hashlib.sha256(p.read_bytes()).hexdigest()
    out.write_text(json.dumps(data, indent=1, ensure_ascii=False), encoding="utf-8")


def check_json(files: List[str]) -> int:
    bad = 0
    for f in files:
        raw = Path(f).read_bytes()
        if raw.startswith(b"\xef\xbb\xbf"):
            print("BOM 不允許：%s" % f)
            bad += 1
            continue
        try:
            json.loads(raw.decode("utf-8"))
        except Exception as exc:
            print("JSON 錯誤 %s：%s" % (f, exc))
            bad += 1
    return 1 if bad else 0


def check_toml(files: List[str]) -> int:
    try:
        import tomllib  # type: ignore
    except ImportError:
        print("（Python 3.11 以下沒有 tomllib，略過 TOML 檢查）")
        return 0
    bad = 0
    for f in files:
        try:
            with open(f, "rb") as fh:
                tomllib.load(fh)
        except Exception as exc:
            print("TOML 錯誤 %s：%s" % (f, exc))
            bad += 1
    return 1 if bad else 0


def main(argv: List[str]) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 2
    cmd = argv[1]
    if cmd == "agent-rules" and len(argv) >= 4:
        if argv[2] == "add" and len(argv) == 5:
            agent_rules_add(Path(argv[3]), Path(argv[4]))
            return 0
        if argv[2] == "remove":
            agent_rules_remove(Path(argv[3]))
            return 0
    if cmd == "codex-conflicts" and len(argv) == 3:
        text = _read(Path(argv[2]))
        hits = codex_conflicts(text)
        lines = text.splitlines()
        for i in hits:
            print("  第 %d 行：%s" % (i + 1, lines[i]))
        return 3 if hits else 0
    if cmd == "codex-fix" and len(argv) == 3:
        return codex_fix(Path(argv[2]))
    if cmd == "codex-unfix" and len(argv) == 3:
        return codex_unfix(Path(argv[2]))
    if cmd == "manifest" and len(argv) >= 4:
        manifest(Path(argv[2]), argv[3:])
        return 0
    if cmd == "check-json":
        return check_json(argv[2:])
    if cmd == "check-toml":
        return check_toml(argv[2:])
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
