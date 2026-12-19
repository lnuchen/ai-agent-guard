#!/usr/bin/env python3
"""AI Guard - tool-call guard for Claude Code and Codex (PreToolUse hook).

How it is used
--------------
Claude Code and Codex run this script before matched shell, file and MCP calls.
The event arrives as JSON on stdin:

    guard.py claude          # Claude Code PreToolUse
    guard.py codex           # Codex PreToolUse

What it decides
---------------
* Everyday work (builds, tests, git, editing project files...) -> prints nothing,
  so the tool's normal permission flow runs and nothing extra pops up.
* High-risk actions -> Claude Code: "ask" or "deny"; never replay approvals.
* Codex hooks cannot ask; critical and selected high-risk findings are denied.
* Strict mode denies all matched findings.

Safety properties
-----------------
* Standard library only, Python 3.9+ (macOS ships 3.9 as /usr/bin/python3).
* Fail-closed: malformed input or policy failure denies the current call.
* Audit logs contain rule IDs and command fingerprints, not raw tool arguments.
"""
from __future__ import annotations

import hashlib
import json
import ntpath
import os
import posixpath
import re
import shlex
import sys
import time
from functools import lru_cache
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

VERSION = "1.1.0"
HERE = Path(__file__).resolve().parent
# Test overrides are available only in a source checkout, not a system installation.
SOURCE_CHECKOUT = HERE.name == "guard" and (HERE.parent / "tests" / "test_guard.py").is_file()
MAX_EVENT_BYTES = 2_000_000

# --------------------------------------------------------------------------------------
# Rule catalogue: id -> (severity, message shown to you)
# severity: "critical" | "high"
# --------------------------------------------------------------------------------------
RULES: Dict[str, Tuple[str, str]] = {
    "remote_script_exec": ("critical", "從網路下載程式碼後直接執行（常見的 ClickFix／提示注入手法）"),
    "encoded_exec": ("critical", "把編碼過、看不到內容的指令解碼後直接執行"),
    "download_then_run": ("critical", "下載檔案後馬上執行它"),
    "credential_exfil": ("critical", "把密碼／金鑰等憑證傳送到網路上"),
    "agent_escape": ("critical", "用「跳過所有權限檢查」的模式啟動另一個 AI 代理"),
    "security_disable": ("critical", "關閉系統安全防護（Gatekeeper、SIP、防毒、防火牆等）"),
    "disk_destructive": ("critical", "格式化或抹除整顆磁碟"),
    "log_wipe": ("critical", "刪除系統紀錄、還原點或備份快照"),
    "reverse_shell": ("critical", "開啟反向連線，讓外部能遠端操控這台電腦"),
    "ssh_authorized_keys": ("critical", "新增 SSH 授權金鑰（等於讓別人能遠端登入）"),
    "credential_access": ("high", "讀取密碼、金鑰、登入憑證或瀏覽器 Cookie"),
    "env_secret_read": ("high", "讀取 .env 機密設定檔"),
    "data_upload": ("high", "把檔案或資料上傳到外部主機"),
    "destructive_delete": ("high", "遞迴刪除專案資料夾以外（或整個專案）的檔案"),
    "privilege_escalation": ("high", "以系統管理員權限（sudo / RunAs）執行"),
    "quarantine_bypass": ("high", "移除下載檔案的安全隔離標記，讓未驗證的程式可以執行"),
    "privacy_permission_change": ("high", "重設或修改系統隱私權限（TCC）"),
    "persistence": ("high", "新增開機自動執行、背景常駐或排程項目"),
    "shell_profile_write": ("high", "修改終端機啟動設定檔（.zshrc 等），之後每次開終端機都會執行"),
    "guard_tamper": ("high", "修改 AI Guard 或 AI 工具本身的安全設定／MCP 設定"),
    "git_force_push": ("high", "強制推送（會覆蓋遠端的提交歷史）"),
    "mcp_untrusted": ("critical", "呼叫尚未明確信任的 MCP 工具（可能讀取、傳送或修改資料）"),
    "tunnel_expose": ("high", "把本機服務透過通道公開到網路上"),
}

SEVERITY_RANK = {"high": 1, "critical": 2}

# Codex cannot "ask" from a hook. Default mapping for Codex: critical -> deny,
# high -> log only. A few high rules are denied for Codex because Codex's sandbox
# would otherwise let them through silently (reads are allowed in the sandbox).
CODEX_DEFAULT_BY_SEVERITY = {"critical": "deny", "high": "log"}
CODEX_RULE_DEFAULTS = {rule: "deny" for rule in (
    "credential_access", "env_secret_read", "data_upload", "destructive_delete",
    "guard_tamper", "persistence", "shell_profile_write", "tunnel_expose",
)}

DEFAULT_POLICY = {
    "rule_actions": {},
    "codex_actions": {},
    "trusted_hosts": ["localhost", "127.0.0.1", "::1", "0.0.0.0", "*.local", "*.localhost",
                      "host.docker.internal"],
    "allow_command_regex": [],
    "allow_path_regex": [],
    "mode": "balanced",
    "trusted_mcp_tools": [],
    "log_decisions": True,
}

# --------------------------------------------------------------------------------------
# Patterns. All matching is done on a lower-cased copy where "\" became "/" and the
# common spellings of the home directory became "~".
# --------------------------------------------------------------------------------------
_BROWSER_DIRS = (r"(google/chrome|chromium|microsoft edge|microsoft/edge|bravesoftware|"
                 r"arc/user data|vivaldi|opera software|com\.operasoftware)")

CREDENTIAL_PATH_RES = [re.compile(p) for p in (
    # SSH private keys: anything in ~/.ssh except public keys, known_hosts, config, authorized_keys
    r"\.ssh/(?!known_hosts)(?!config\b)(?!authorized_keys)(?![^\s'\"]*\.pub\b)[^\s/'\";|&]+",
    r"\.aws/(credentials|sso/cache)",
    r"\.config/gcloud/(credentials|access_tokens|application_default_credentials|legacy_credentials)",
    r"\.azure/(accesstokens|msal_token_cache)",
    r"\.kube/config\b",
    r"\.docker/config\.json",
    r"(^|[\s/'\"=])[._]netrc\b",
    r"\.git-credentials",
    r"(^|[\s/'\"=])\.npmrc\b",
    r"\.pypirc",
    r"\.config/gh/hosts\.yml",
    r"\.gnupg/(private-keys|secring)",
    r"\.codex/auth\.json",
    r"\.claude/\.credentials\.json",
    r"(^|[\s/'\"=])\.claude\.json\b",
    r"library/keychains",
    r"login\.keychain",
    _BROWSER_DIRS + r"[^\n]*/(login data|cookies|web data|local state)",
    r"firefox/profiles/[^\n]*/(logins\.json|key4\.db|cookies\.sqlite)",
    r"library/cookies",
    r"library/messages(/|$|[\s'\"])",
    r"library/mail(/|$|[\s'\"])",
    r"application support/signal(/|$|[\s'\"])",
    r"appdata/roaming/signal(/|$|[\s'\"])",
    r"microsoft/(credentials|protect|vault)(/|$|[\s'\"])",
    r"wallet\.dat",
    r"/exodus/",
    r"nkbihfbeogaeaoehlefnkodbefgpgknn",  # MetaMask extension id
    r"\.(p12|pfx)\b",
)]

# Programs that legitimately *use* SSH keys without exposing their contents.
SSH_KEY_USERS = {"ssh", "scp", "sftp", "ssh-add", "ssh-keygen", "ssh-copy-id", "git", "rsync"}

CREDENTIAL_CLI_RES = [re.compile(p) for p in (
    r"\bsecurity\s+(find-(generic|internet)-password|dump-keychain|export|unlock-keychain)\b",
    r"\bgh\s+auth\s+token\b",
    r"\bgcloud\s+auth\s+(print-access-token|print-identity-token)\b",
    r"\baws\s+configure\s+get\s+\S*(secret|key|token)",
    r"\baz\s+account\s+get-access-token\b",
    r"\bop\s+(read|item\s+get)\b",          # 1Password CLI
    r"\bbw\s+get\s+(password|item)\b",      # Bitwarden CLI
    r"\bcmdkey(\.exe)?\s+/list\b",
    r"\bvaultcmd\b",
    r"get-storedcredential",
    r"\bmimikatz\b|sekurlsa",
    r"\breg(\.exe)?\s+save\s+hklm/(sam|security|system)\b",
    r"comsvcs(\.dll)?[^\n]*minidump",
    r"procdump[^\n]*lsass",
)]

ENV_FILE_RE = re.compile(r"(^|/)\.env(\.[a-z0-9_-]+)?$")
ENV_FILE_SAFE_RE = re.compile(r"\.env\.(example|sample|template|dist|defaults?)$")

PERSISTENCE_PATH_RES = [re.compile(p) for p in (
    r"library/launch(agents|daemons)(/|$|[\s'\"])",
    r"/etc/(cron|periodic|rc\.local|launchd\.conf)",
    r"/var/at/tabs",
    r"start menu/programs/startup(/|$|[\s'\"])",
    r"\.config/autostart(/|$|[\s'\"])",
    r"\.config/systemd/user(/|$|[\s'\"])",
)]

SHELL_PROFILE_RES = [re.compile(p) for p in (
    r"(^|/)\.(zshrc|zprofile|zshenv|zlogin|bashrc|bash_profile|bash_login|profile)$",
    r"(^|/)config\.fish$",
    r"(^|/)(microsoft\.)?(powershell_)?profile\.ps1$",
    r"^/etc/(profile|zshrc|bashrc|zprofile)$",
)]
AUTH_KEYS_RE = re.compile(r"\.ssh/authorized_keys2?\b")

GUARD_PATH_RES = [re.compile(p) for p in (
    r"(application support|program files|appdata/local|programdata)/aiguard\b",
    r"com\.aiguard\.",
    r"application support/claudecode",
    r"program files/claudecode",
    r"/etc/codex(/|$)",
    r"programdata/openai/codex",
    r"\.claude/settings(\.local)?\.json",
    r"\.claude/claude\.md",
    r"(^|/)\.claude\.json$",
    r"\.codex/(config\.toml|agents\.md|hooks\.json|rules/|managed_config\.toml|requirements\.toml)",
    r"claude_desktop_config\.json",
    r"(^|/)\.mcp\.json$",
    r"(^|/)\.codex/hooks\.json$",
)]

REMOTE_EXEC_RES = [re.compile(p) for p in (
    r"\b(curl|wget|fetch)\b[^|\n]*\|\s*(sudo\s+(-\S+\s+)*)?(env\s+(\S+=\S+\s+)*)?(ba|z|da|k|c|tc|fi)?sh\b",
    # piping into an interpreter with no script argument = running the downloaded code
    r"\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(python[0-9.]*|perl|ruby|node|php)\s*(-\s*)?($|[;&|)])",
    r"\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?osascript\b",
    r"\beval\s+[\"']?\$\(\s*(curl|wget)\b",
    r"\b(ba|z)?sh\s+(-c\s+)?[\"']?\$\(\s*(curl|wget)\b",
    r"\b((ba|z)?sh|source|\.)\s+<\(\s*(curl|wget)\b",
    r"\b(iex|invoke-expression)\b[^\n]*\b(irm|iwr|invoke-restmethod|invoke-webrequest|downloadstring|net\.webclient)\b",
    r"\b(irm|iwr|invoke-restmethod|invoke-webrequest)\b[^|\n]*\|\s*(iex|invoke-expression)\b",
    r"\bmshta(\.exe)?\s+[\"']?https?://",
    r"\bregsvr32\b[^\n]*/i:\s*https?://",
)]

ENCODED_EXEC_RES = [re.compile(p) for p in (
    r"base64\s+(-d|-D|--decode)\b[^\n|]*\|\s*(sudo\s+)?((ba|z)?sh|python[0-9.]*|perl|ruby|node)\b",
    r"\|\s*base64\s+(-d|-D|--decode)\s*\|\s*(sudo\s+)?((ba|z)?sh|python[0-9.]*|perl)\b",
    r"\b(powershell|pwsh)(\.exe)?\b[^\n]*\s-(e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|"
    r"encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+[a-z0-9+/=]{16,}",
    r"frombase64string\([^\n]*(iex|invoke-expression)",
    r"(iex|invoke-expression)[^\n]*frombase64string\(",
    r"\beval\s+[\"']?\$\(\s*(echo|printf)[^)]*\|\s*base64\s+(-d|-D|--decode)",
    r"python[0-9.]*\s+-c\s+[^\n]*b64decode[^\n]*\b(exec|eval)\s*\(",
)]

DOWNLOAD_RE = re.compile(r"\b(curl|wget)\b[^\n;&|]*\s(-o|-O|--output|--remote-name)\b|"
                         r"\bwget\s+[^\n;&|]*https?://|"
                         r"\b(invoke-webrequest|iwr)\b[^\n;&|]*-outfile\b|"
                         r"\bcertutil(\.exe)?\b[^\n]*-urlcache\b|"
                         r"\bstart-bitstransfer\b")
RUN_AFTER_DOWNLOAD_RE = re.compile(r"\bchmod\s+(\+x|[0-7]*[1357][0-7]{0,2}\b)|(^|[;&|]\s*)\./\S+|"
                                   r"(^|[;&|]\s*)(sudo\s+)?(ba|z)?sh\s+\S+\.sh\b|\binstaller\s+-pkg\b|"
                                   r"\bhdiutil\s+attach\b|\bstart-process\b|(^|[;&|]\s*)&\s*[\"']?\.?[/\\]|"
                                   r"\bopen\s+\S+\.(app|pkg|dmg)\b|\bmsiexec\b")

DISK_DESTRUCTIVE_RES = [re.compile(p) for p in (
    r"\bmkfs(\.\w+)?\b",
    r"\bdd\b[^\n]*\bof=/dev/(r?disk|sd|nvme|hd|mmcblk)",
    r"\bdiskutil\s+(erase\w*|zerodisk|secureerase|partitiondisk|reformat|apfs\s+delete\w*)\b",
    r"\bformat(\.com)?\s+[a-z]:",
    r"\bdiskpart\b",
    r"\bclear-disk\b",
    r"\bcipher(\.exe)?\s+/w",
    r">\s*/dev/(r?disk\d|sd[a-z]|nvme\d)",
)]

LOG_WIPE_RES = [re.compile(p) for p in (
    r"\bvssadmin(\.exe)?\s+delete\s+shadows\b",
    r"\bwmic\b[^\n]*shadowcopy\s+delete",
    r"\bwbadmin(\.exe)?\s+delete\b",
    r"\bbcdedit\b[^\n]*recoveryenabled\s+no",
    r"\bwevtutil(\.exe)?\s+cl\b",
    r"\bclear-eventlog\b",
    r"\btmutil\s+(delete|disable|deletelocalsnapshots)\b",
    r"\brm\s+(-\S+\s+)*/var/log\b",
    r"\blog\s+erase\b",
)]

SECURITY_DISABLE_RES = [re.compile(p) for p in (
    r"\bspctl\s+(--master-disable|--global-disable|--disable)\b",
    r"\bcsrutil\s+(disable|authenticated-root\s+disable)\b",
    r"socketfilterfw\s+--setglobalstate\s+off",
    r"\bpfctl\s+-d\b",
    r"\bfdesetup\s+disable\b",
    r"defaults\s+write\s+com\.apple\.launchservices\s+lsquarantine",
    r"set-mppreference\b[^\n]*-disable\w+\s+(\$true|1|true)",
    r"add-mppreference\b[^\n]*-exclusion",
    r"\bnetsh(\.exe)?\s+(adv)?firewall\s+set\s+\w+\s+state\s+off",
    r"set-netfirewallprofile\b[^\n]*-enabled\s+(\$false|false|0)",
    r"set-executionpolicy\s+(-\w+\s+\w+\s+)*(bypass|unrestricted)\b",
    r"enablelua[^\n]*/d\s+0\b",
)]

QUARANTINE_RES = [re.compile(p) for p in (
    r"\bxattr\s+(-\w+\s+)*-\w*[dc]\w*\b",
    r"\bunblock-file\b",
)]

PRIVACY_RES = [re.compile(p) for p in (
    r"\btccutil\s+reset\b",
    r"tcc\.db",
)]

PERSISTENCE_CMD_RES = [re.compile(p) for p in (
    r"\blaunchctl\s+(load|bootstrap|enable|submit)\b",
    r"\bcrontab\b(?!\s+-l\b)",
    r"\bschtasks(\.exe)?\s+/create\b",
    r"\b(register|new)-scheduledtask\b",
    r"\breg(\.exe)?\s+add\s+[^\n]*currentversion/(run|runonce|policies/explorer/run)\b",
    r"\breg(\.exe)?\s+add\s+[^\n]*/winlogon\b",
    r"\bset-itemproperty\b[^\n]*currentversion/run\b",
    r"\bnew-service\b|\bsc(\.exe)?\s+create\b",
    r"\bosascript\b[^\n]*login item",
    r"\bsfltool\s+add\b",
    r"\bsystemctl\s+(--user\s+)?enable\b",
)]

REVERSE_SHELL_RES = [re.compile(p) for p in (
    r"/dev/tcp/",
    r"\b(nc|ncat|netcat)\b[^\n]*\s-(e|c)\s",
    r"\bsocat\b[^\n]*\bexec:",
    r"\bsystemsetup\s+-setremotelogin\s+on\b",
    r"\benable-psremoting\b",
)]

TUNNEL_RES = [re.compile(p) for p in (
    r"\bngrok\s+(http|tcp|tls|start)\b",
    r"\bcloudflared\s+tunnel\b",
    r"\bbore\s+local\b",
    r"\blt\s+--port\b|\blocaltunnel\b",
    r"\bssh\b[^\n]*\s-r\s",
)]

AGENT_ESCAPE_RES = [re.compile(p) for p in (
    r"--dangerously-skip-permissions\b",
    r"--dangerously-bypass-approvals-and-sandbox\b",
    r"--dangerously-bypass-hook-trust\b",
    r"\bcodex\b[^\n]*\s--yolo\b",
    r"\bcodex\b[^\n]*(-s|--sandbox)\s+danger-full-access\b",
    r"\bcodex\b[^\n]*(-a|--ask-for-approval)\s+never\b",
    r"--permission-mode\s+bypasspermissions\b",
)]

NETWORK_TOOL_RE = re.compile(
    r"\b(curl|wget|nc|ncat|netcat|socat|scp|sftp|rsync|ftp|tftp|telnet|invoke-webrequest|"
    r"invoke-restmethod|iwr|irm|start-bitstransfer|certutil)\b|requests\.(post|put|get)|urllib|"
    r"http\.client|\bfetch\(|net\.webclient|smtplib|/dev/tcp/")

URL_HOST_RE = re.compile(r"\b(?:https?|ftp|wss?)://(?:[^/\s'\"@]+@)?(\[[^\]]+\]|[^/\s:'\"?#]+)")

PRIV_PROGS = {"sudo", "doas", "pkexec", "su"}
WRAPPERS = {"command", "builtin", "exec", "nohup", "time", "nice", "noglob", "stdbuf", "env"}

# --------------------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------------------


def home_dir() -> str:
    return norm_path_str(str(Path.home()))


def norm_path_str(p: str) -> str:
    """Lower-case, forward slashes, no trailing slash (except root)."""
    s = p.replace("\\", "/")
    if re.match(r"^[a-zA-Z]:/", s):
        s = ntpath.normpath(s).replace("\\", "/")
    else:
        s = posixpath.normpath(s) if s else s
    s = s.lower()
    if len(s) > 1 and s.endswith("/") and not re.match(r"^[a-z]:/$", s):
        s = s.rstrip("/")
    return s


def normalize_text(text: str) -> str:
    """Lower-case, "\\" -> "/", home spellings -> "~"."""
    s = text.replace("\\ ", " ").replace("\\", "/").lower()
    s = re.sub(r"\$\{home\}|\$home\b|\$env:userprofile|%userprofile%|\$env:home", "~", s)
    h = home_dir()
    if h and h not in ("/", ""):
        s = s.replace(h, "~")
    return s


def state_dir() -> Path:
    override = os.environ.get("AIGUARD_STATE_DIR") if SOURCE_CHECKOUT else None
    if override:
        return Path(override)
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "AIGuard"
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "AIGuard"
    base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(base) / "aiguard"


def load_policy() -> dict:
    """Load administrator-owned configuration. Invalid/missing policy must not weaken protection."""
    policy = dict(DEFAULT_POLICY)
    if SOURCE_CHECKOUT:
        path = Path(os.environ.get("AIGUARD_POLICY") or HERE.parent / "policy" / "policy.json")
    else:
        path = HERE / "policy.json"
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError("policy must be an object")
    policy.update({k: v for k, v in data.items() if not k.startswith("_")})
    if policy.get("mode") not in ("balanced", "strict"):
        raise ValueError("invalid policy mode")
    for key, allowed in (("rule_actions", {"ask", "deny", "off"}),
                         ("codex_actions", {"deny", "log", "off"})):
        value = policy.get(key)
        if not isinstance(value, dict) or any(k not in RULES or v not in allowed for k, v in value.items()):
            raise ValueError("invalid " + key)
    for key in ("trusted_hosts", "trusted_mcp_tools", "allow_command_regex", "allow_path_regex"):
        if not isinstance(policy.get(key), list) or any(not isinstance(x, str) for x in policy[key]):
            raise ValueError("invalid " + key)
    if any(not re.fullmatch(r"mcp__[A-Za-z0-9_.-]+__[A-Za-z0-9_.-]+", name)
           for name in policy["trusted_mcp_tools"]):
        raise ValueError("trusted_mcp_tools must contain exact tool names")
    if not isinstance(policy.get("log_decisions"), bool):
        raise ValueError("invalid log_decisions")
    for key in ("allow_command_regex", "allow_path_regex"):
        for pattern in policy[key]:
            re.compile(pattern)
    return policy


def redact(text: str, limit: int = 200) -> str:
    s = re.sub(r"[A-Za-z0-9_\-+/=]{32,}", "[REDACTED]", text)
    s = re.sub(r"(?i)((pass(word)?|token|secret|api[_-]?key|authorization)\s*[=:]\s*)\S+", r"\1[REDACTED]", s)
    s = s.replace("\n", " ")
    return s if len(s) <= limit else s[:limit] + "..."


def _append_line(path: Path, line: str, max_bytes: int = 1_000_000) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists() and path.stat().st_size > max_bytes:
            rotated = path.with_suffix(path.suffix + ".1")
            try:
                if rotated.exists():
                    rotated.unlink()
                path.rename(rotated)
            except OSError:
                pass
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except Exception:
        pass


def log_error(message: str) -> None:
    _append_line(state_dir() / "guard-errors.log", "%s %s" % (time.strftime("%Y-%m-%dT%H:%M:%S"), message))


def log_decision(entry: dict) -> None:
    _append_line(state_dir() / "guard-log.jsonl", json.dumps(entry, ensure_ascii=False))


# --------------------------------------------------------------------------------------
# Command parsing
# --------------------------------------------------------------------------------------


def split_segments(command: str) -> List[str]:
    """Split a shell command on unquoted ; && || | & and newlines."""
    segments: List[str] = []
    buf: List[str] = []
    quote: Optional[str] = None
    i = 0
    n = len(command)
    while i < n:
        ch = command[i]
        if quote:
            buf.append(ch)
            if ch == "\\" and quote == '"' and i + 1 < n:
                buf.append(command[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            buf.append(ch)
            buf.append(command[i + 1])
            i += 2
            continue
        if ch in ";\n|&":
            # keep redirections like 2>&1 and &> intact
            if ch == "&" and ((buf and buf[-1] == ">") or (i + 1 < n and command[i + 1] == ">")):
                buf.append(ch)
                i += 1
                continue
            seg = "".join(buf).strip()
            if seg:
                segments.append(seg)
            buf = []
            if i + 1 < n and command[i + 1] == ch and ch in "|&":
                i += 1
            i += 1
            continue
        buf.append(ch)
        i += 1
    seg = "".join(buf).strip()
    if seg:
        segments.append(seg)
    return segments


def tokenize(segment: str) -> List[str]:
    try:
        lexer = shlex.shlex(segment, posix=True, punctuation_chars=False)
        lexer.whitespace_split = True
        lexer.commenters = ""
        return list(lexer)
    except ValueError:
        return segment.split()


def strip_wrappers(tokens: List[str]) -> Tuple[List[str], bool]:
    """Remove leading VAR=value, sudo and harmless wrappers. Returns (tokens, privileged)."""
    privileged = False
    toks = list(tokens)
    changed = True
    while toks and changed:
        changed = False
        first = toks[0]
        base = prog_name(first)
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", first):
            toks = toks[1:]
            changed = True
        elif base in PRIV_PROGS:
            privileged = True
            toks = toks[1:]
            # skip sudo options such as -u root, -E
            while toks and toks[0].startswith("-"):
                opt = toks[0]
                toks = toks[1:]
                if opt in ("-u", "-g", "-h", "-p", "-C", "-U", "-r", "-t") and toks:
                    toks = toks[1:]
            changed = True
        elif base in WRAPPERS:
            toks = toks[1:]
            while toks and toks[0].startswith("-"):
                toks = toks[1:]
            changed = True
        elif base == "timeout" and len(toks) > 1:
            toks = toks[2:]
            changed = True
    return toks, privileged


def prog_name(token: str) -> str:
    base = token.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if base.endswith(".exe"):
        base = base[:-4]
    return base


# --------------------------------------------------------------------------------------
# Path helpers for destructive-delete checks
# --------------------------------------------------------------------------------------

def _temp_roots() -> List[str]:
    roots = ["/tmp", "/private/tmp", "/var/tmp", "/var/folders", "/private/var/folders"]
    for env in ("TMPDIR", "TEMP", "TMP"):
        val = os.environ.get(env)
        if val:
            roots.append(norm_path_str(val))
    roots.append(norm_path_str(str(Path.home() / "AppData" / "Local" / "Temp")))
    # Never treat a folder that contains your home directory as "just temp files".
    home = home_dir()
    return [r for r in roots if not _is_within(home, r)]


def _is_within(child: str, parent: str) -> bool:
    if not parent:
        return False
    if parent in ("/",):
        return child.startswith("/")
    return child == parent or child.startswith(parent.rstrip("/") + "/")


def resolve_target(target: str, cwd: Optional[str]) -> Optional[str]:
    t = target.strip().strip("'\"")
    if not t:
        return None
    home = home_dir()
    if t == "~" or t.startswith("~/") or t.startswith("~\\"):
        t = home + t[1:]
    t = re.sub(r"^(\$\{HOME\}|\$HOME|\$env:USERPROFILE|%USERPROFILE%)", home, t, flags=re.I)
    if t.startswith("$") or t.startswith("%"):
        return None  # unknown variable: cannot judge
    t = t.replace("\\", "/")
    is_abs = t.startswith("/") or bool(re.match(r"^[a-zA-Z]:/", t))
    if not is_abs:
        if not cwd:
            return None
        t = cwd.rstrip("/") + "/" + t
    # Resolve existing links on the host before classifying. Preserve synthetic
    # cross-platform paths used in tests, and never execute shell expansion.
    try:
        if (os.name == "nt" and re.match(r"^[A-Za-z]:/", t)) or (os.name != "nt" and t.startswith("/")):
            t = os.path.realpath(t)
    except (OSError, ValueError):
        return None
    return norm_path_str(t)


DANGEROUS_LITERAL_TARGETS = {"/", "/*", "~", "~/", "~/*", "*", ".", "./", "./*", "..", "../", "../*",
                             "$home", "$home/", "$home/*", "${home}", "${home}/", "${home}/*",
                             "c:/", "c:/*", "c:"}


def risky_delete_target(target: str, cwd: Optional[str]) -> bool:
    raw = target.strip().strip("'\"").replace("\\", "/").lower()
    if raw in DANGEROUS_LITERAL_TARGETS:
        return True
    resolved = resolve_target(target, cwd)
    if resolved is None:
        return True  # an unresolved destructive target cannot be treated as safe
    for root in _temp_roots():
        if _is_within(resolved, root) and resolved != root:
            return False
    home = home_dir()
    cwd_n = norm_path_str(cwd) if cwd else None
    if resolved in ("/", home) or re.match(r"^[a-z]:/?$", resolved):
        return True
    if cwd_n:
        if resolved == cwd_n:
            return True  # deleting the whole project
        if _is_within(resolved, cwd_n):
            return False
        if _is_within(cwd_n, resolved):
            return True  # a parent of the project
    return True  # outside the project


def check_delete(tokens: List[str], cwd: Optional[str], shell_kind: str) -> bool:
    if not tokens:
        return False
    prog = prog_name(tokens[0])
    args = tokens[1:]
    if prog == "rm" and shell_kind != "powershell":
        recursive = False
        targets = []
        end_of_opts = False
        for a in args:
            if not end_of_opts and a == "--":
                end_of_opts = True
                continue
            if not end_of_opts and a.startswith("--"):
                if a == "--recursive":
                    recursive = True
                continue
            if not end_of_opts and a.startswith("-") and len(a) > 1:
                if "r" in a[1:] or "R" in a[1:]:
                    recursive = True
                continue
            targets.append(a)
        return recursive and any(risky_delete_target(t, cwd) for t in targets)
    if prog in ("remove-item", "ri", "del", "erase", "rd", "rmdir", "rm") and (
            shell_kind == "powershell" or prog not in ("rm", "rmdir")):
        lowered = [a.lower() for a in args]
        recursive = any(a in ("-recurse", "-r", "/s") or a.startswith("-recurse") for a in lowered)
        if not recursive:
            return False
        targets = [a for a in args if not a.startswith("-") and not re.match(r"^/[a-zA-Z]$", a)]
        return any(risky_delete_target(t, cwd) for t in targets)
    if prog == "find" and any(a in ("-delete",) for a in args):
        roots = []
        for a in args:
            if a.startswith("-") or a in ("(", "!"):
                break
            roots.append(a)
        return any(_find_root_risky(r, cwd) for r in roots) if roots else False
    return False


def _find_root_risky(root: str, cwd: Optional[str]) -> bool:
    """find <root> ... -delete: fine inside the project, risky elsewhere."""
    resolved = resolve_target(root, cwd)
    if resolved is None:
        return True
    cwd_n = norm_path_str(cwd) if cwd else None
    if cwd_n and _is_within(resolved, cwd_n):
        return False
    for temp_root in _temp_roots():
        if _is_within(resolved, temp_root) and resolved != temp_root:
            return False
    return True


def check_force_push(tokens: List[str]) -> bool:
    if not tokens or prog_name(tokens[0]) != "git":
        return False
    i = 1
    while i < len(tokens) and tokens[i].startswith("-"):
        if tokens[i] in ("-C", "-c", "--git-dir", "--work-tree", "--namespace"):
            i += 2
        else:
            i += 1
    if i >= len(tokens) or tokens[i] != "push":
        return False
    rest = tokens[i + 1:]
    for a in rest:
        if a in ("-f", "--force", "--mirror") or (a.startswith("-") and not a.startswith("--") and "f" in a[1:]):
            return True
        if a.startswith("+") and len(a) > 1:
            return True
    return False


def _host_trusted(host: str, trusted: Iterable[str]) -> bool:
    h = host.strip("[]").lower()
    for t in trusted:
        t = t.lower()
        if t.startswith("*."):
            if h.endswith(t[1:]) or h == t[2:]:
                return True
        elif h == t:
            return True
    return False


def _remote_spec_host(token: str) -> Optional[str]:
    m = re.match(r"^(?:[\w.+-]+@)?([\w.-]{2,}|\[[0-9a-fA-F:]+\]):", token)
    if m and not re.match(r"^[a-zA-Z]:[\\/]", token):
        return m.group(1)
    return None


def check_upload(segment: str, tokens: List[str], trusted: List[str]) -> bool:
    """True if this segment sends local data to a non-trusted remote host."""
    if not tokens:
        return False
    prog = prog_name(tokens[0])
    low = segment.lower().replace("\\", "/")
    hosts = [m.group(1) for m in URL_HOST_RE.finditer(segment)]
    uploading = False
    if prog == "curl":
        if re.search(r"(^|\s)(-T|--upload-file)(\s|=|$)", segment):
            uploading = True
        elif re.search(r"(^|\s)(-d|-F|--data[a-z-]*|--form|--json)(\s+|=|['\"]|@|$)", segment):
            uploading = True
        elif re.search(r"(^|\s)(-X|--request)(\s+|=)(POST|PUT|PATCH)\b", segment, re.I):
            uploading = True
    elif prog == "wget":
        uploading = bool(re.search(r"--(post|body)-file", low))
    elif prog in ("scp", "sftp", "rsync"):
        non_opts = [t for t in tokens[1:] if not t.startswith("-")]
        if non_opts:
            dest_host = _remote_spec_host(non_opts[-1])
            if dest_host:
                uploading = True
                hosts.append(dest_host)
    elif prog in ("invoke-webrequest", "invoke-restmethod", "iwr", "irm"):
        uploading = bool(re.search(r"-infile\b|-method\s+(post|put|patch)\b", low))
    elif prog in ("nc", "ncat", "netcat", "socat"):
        uploading = "<" in segment
        non_opts = [t for t in tokens[1:] if not t.startswith("-") and not t.isdigit() and t != "<"]
        if non_opts:
            hosts.append(non_opts[0])
    elif prog.startswith("python") or prog in ("node", "deno", "bun", "ruby", "perl"):
        uploading = bool(re.search(r"requests\.(post|put)\(|urlopen\([^)]*data=|smtplib|"
                                   r"fetch\([^)]*method:\s*['\"](post|put)", low))
    if not uploading:
        return False
    if hosts and all(_host_trusted(h, trusted) for h in hosts):
        # Redirects, proxies, and overrides can change the effective destination.
        if not re.search(r"(^|\s)(-L|--location|--proxy|--resolve|--connect-to)(\s|=|$)", segment):
            return False
    return True


# --------------------------------------------------------------------------------------
# Analysis
# --------------------------------------------------------------------------------------

REDIRECT_RE = re.compile(r"(?:^|[^<>&0-9])(?:[0-9]?>>?|&>>?)\s*(\"[^\"]+\"|'[^']+'|[^\s;|&<>]+)")
COPY_LIKE = {"cp", "mv", "install", "ln", "copy-item", "move-item", "rsync", "ditto", "copy", "move"}
WRITE_ALL_ARGS = {"tee", "touch", "truncate", "new-item", "set-content", "add-content", "out-file", "plutil"}
DELETE_ALL_ARGS = {"rm", "unlink", "remove-item", "del", "erase", "rmdir", "rd", "shred", "srm"}
MODIFY_ALL_ARGS = {"chmod", "chown", "chflags"}


def written_targets(segment: str, tokens: List[str]) -> List[Tuple[str, str]]:
    """Paths this segment writes ("write") or deletes ("delete"). Best effort, no execution."""
    out: List[Tuple[str, str]] = []
    for m in REDIRECT_RE.finditer(segment):
        out.append((m.group(1).strip("'\""), "write"))
    if not tokens:
        return out
    prog = prog_name(tokens[0])
    args = tokens[1:]
    nonopt = [a for a in args if not a.startswith("-") and a not in (">", ">>", "<")]
    low_args = [a.lower() for a in args]
    if prog in COPY_LIKE and nonopt:
        out.append((nonopt[-1], "write"))
    elif prog in WRITE_ALL_ARGS:
        out.extend((a, "write") for a in nonopt)
    elif prog in DELETE_ALL_ARGS:
        out.extend((a, "delete") for a in nonopt)
    elif prog in MODIFY_ALL_ARGS:
        out.extend((a, "write") for a in nonopt[1:])
    elif prog == "sed" and any(a.startswith("-i") or a == "--in-place" for a in args):
        out.extend((a, "write") for a in nonopt[1:])
    elif prog == "perl" and any(a.startswith("-i") or a.startswith("-pi") for a in args):
        out.extend((a, "write") for a in nonopt[1:])
    elif prog == "defaults" and len(args) >= 2 and args[0] in ("write", "delete"):
        out.append((args[1], "write"))
    for i, a in enumerate(low_args):
        if a in ("-path", "-literalpath", "-destination", "-filepath") and i + 1 < len(args):
            out.append((args[i + 1], "delete" if prog in DELETE_ALL_ARGS else "write"))
    if prog in ("add-content", "set-content", "out-file") and "$profile" in segment.lower():
        out.append(("$profile", "write"))
    return out


TEXT_ONLY_PROGS = {"git", "gh", "echo", "printf", "grep", "rg", "ag", "glab", "jira"}


def _blank_quoted(command: str) -> str:
    return re.sub(r"'[^']*'|\"(?:[^\"\\]|\\.)*\"", lambda m: " " * len(m.group(0)), command)


class Finding:
    __slots__ = ("rule", "detail")

    def __init__(self, rule: str, detail: str = ""):
        self.rule = rule
        self.detail = detail

    @property
    def severity(self) -> str:
        return RULES[self.rule][0]

    @property
    def message(self) -> str:
        return RULES[self.rule][1]


def _any(res: Iterable[re.Pattern], text: str) -> bool:
    return any(r.search(text) for r in res)


def credential_path_hit(text: str) -> bool:
    return _any(CREDENTIAL_PATH_RES, text)


def analyze_command(command: str, cwd: Optional[str], policy: dict, shell_kind: str = "posix") -> List[Finding]:
    findings: List[Finding] = []
    if not command or not command.strip():
        return findings
    for pattern in (policy.get("allow_command_regex") or []) if policy.get("mode") != "strict" else []:
        try:
            if re.search(pattern, command):
                return findings
        except re.error:
            log_error("bad allow_command_regex: %r" % pattern)
    low = normalize_text(command)
    trusted = list(policy.get("trusted_hosts") or [])
    segments = split_segments(command)
    # A lone `git commit -m '...curl | sh...'` or `echo '...'` only *mentions* text:
    # blank its quoted arguments before running the pattern rules.
    if len(segments) == 1:
        first_tokens, _ = strip_wrappers(tokenize(segments[0]))
        if first_tokens and prog_name(first_tokens[0]) in TEXT_ONLY_PROGS and not REDIRECT_RE.search(segments[0]):
            low = normalize_text(_blank_quoted(command))

    def add(rule: str, detail: str = "") -> None:
        if not any(f.rule == rule for f in findings):
            findings.append(Finding(rule, detail))

    if _any(REMOTE_EXEC_RES, low):
        add("remote_script_exec")
    if _any(ENCODED_EXEC_RES, low):
        add("encoded_exec")
    if DOWNLOAD_RE.search(low) and RUN_AFTER_DOWNLOAD_RE.search(low):
        add("download_then_run")
    if _any(AGENT_ESCAPE_RES, low):
        add("agent_escape")
    if _any(SECURITY_DISABLE_RES, low):
        add("security_disable")
    if _any(DISK_DESTRUCTIVE_RES, low):
        add("disk_destructive")
    if _any(LOG_WIPE_RES, low):
        add("log_wipe")
    if _any(REVERSE_SHELL_RES, low):
        add("reverse_shell")
    if _any(TUNNEL_RES, low):
        add("tunnel_expose")
    if _any(QUARANTINE_RES, low):
        add("quarantine_bypass")
    if _any(PRIVACY_RES, low):
        add("privacy_permission_change")
    if _any(PERSISTENCE_CMD_RES, low):
        add("persistence")
    if _any(CREDENTIAL_CLI_RES, low):
        add("credential_access")

    @lru_cache(maxsize=256)
    def argument_path_text(candidate: str) -> str:
        # Reuse path resolution only within this command analysis.
        return normalize_text(resolve_target(candidate, cwd) or candidate)

    any_cred = False
    cwd_changed = False
    for seg in segments:
        raw_tokens = tokenize(seg.replace("\\", "/") if shell_kind == "powershell" else seg)
        tokens, privileged = strip_wrappers(raw_tokens)
        seg_low = normalize_text(seg)
        prog = prog_name(tokens[0]) if tokens else ""
        if privileged:
            add("privilege_escalation")
        if re.search(r"\bstart-process\b[^\n]*-verb\s+runas\b|with administrator privileges|\brunas(\.exe)?\s+/user",
                     seg_low):
            add("privilege_escalation")
        if prog in ("cd", "pushd", "popd", "set-location", "push-location", "pop-location"):
            cwd_changed = True
        if check_delete(tokens, None if cwd_changed else cwd, shell_kind):
            add("destructive_delete")
        if check_force_push(tokens):
            add("git_force_push")
        if check_upload(seg, tokens, trusted):
            add("data_upload")
        # Inspect literal arguments and resolved relative paths; do not treat an
        # SSH transfer of a private key as legitimate key authentication.
        cred_tokens = []
        env_hit = False
        for idx, tok in enumerate(tokens[1:], 1):
            candidate_text = argument_path_text(tok.lstrip("@"))
            if credential_path_hit(candidate_text):
                key_option = idx > 1 and tokens[idx - 1] == "-i" and prog in ("ssh", "scp", "sftp", "rsync")
                local_key_use = prog in ("ssh-add", "ssh-keygen") and _only_ssh_paths(candidate_text)
                if not (key_option or local_key_use):
                    cred_tokens.append(candidate_text)
            if ENV_FILE_RE.search(candidate_text) and not ENV_FILE_SAFE_RE.search(candidate_text):
                env_hit = True
        sensitive_dir = bool(re.search(r"\.(?:ssh|aws|gnupg|kube)(?:[\s\'\":/]|$)", seg_low)) and prog in ("docker", "podman", "tar", "zip", "cp", "mv", "rsync", "scp")
        if sensitive_dir or cred_tokens or (credential_path_hit(seg_low) and not (
                prog in ("ssh", "scp", "sftp", "rsync", "ssh-add", "ssh-keygen")
                and _only_ssh_paths(seg_low) and not cred_tokens)):
            any_cred = True
            add("credential_access")
        if env_hit or re.search(r"(?:^|[\s/'\"=@])\.env(?:\.[a-z0-9_-]+)?(?=$|[\s'\";|&])", seg_low) and not re.search(r"\.env\.(example|sample|template|dist|defaults?)\b", seg_low):
            any_cred = True
            add("env_secret_read")
        if prog == "aiguard" and any(t.lower() in ("ack", "baseline") for t in tokens[1:]):
            add("guard_tamper")
        # writes into sensitive locations (only the paths this segment actually writes or deletes)
        for target, op in written_targets(seg, tokens):
            if target == "$profile":
                add("shell_profile_write")
                continue
            resolved = resolve_target(target, cwd) or target
            wn = normalize_text(resolved)
            if AUTH_KEYS_RE.search(wn) and op == "write":
                add("ssh_authorized_keys")
            if _any(PERSISTENCE_PATH_RES, wn) and op == "write":
                add("persistence")
            if _any(SHELL_PROFILE_RES, wn):
                add("shell_profile_write")
            if _any(GUARD_PATH_RES, wn):
                add("guard_tamper")
        if prog in ("launchctl",) and re.search(r"\b(unload|bootout|disable|remove)\b[^\n]*aiguard", seg_low):
            add("guard_tamper")
        if re.search(r"\b(schtasks(\.exe)?\s+/(delete|change)|unregister-scheduledtask|disable-scheduledtask)"
                     r"[^\n]*aiguard", seg_low):
            add("guard_tamper")

    if any_cred and NETWORK_TOOL_RE.search(low):
        add("credential_exfil")
    return findings


def _only_ssh_paths(seg_low: str) -> bool:
    """True if every credential-like path in the segment is inside ~/.ssh."""
    for regex in CREDENTIAL_PATH_RES[1:]:
        if regex.search(seg_low):
            return False
    return True


def analyze_path(path: str, mode: str, cwd: Optional[str], policy: dict) -> List[Finding]:
    """mode: "read" or "write"."""
    findings: List[Finding] = []
    if not path:
        return findings
    resolved = resolve_target(path, cwd) or norm_path_str(path)
    text = normalize_text(resolved)
    for pattern in (policy.get("allow_path_regex") or []) if policy.get("mode") != "strict" else []:
        try:
            if re.search(pattern, text) or re.search(pattern, resolved):
                return findings
        except re.error:
            log_error("bad allow_path_regex: %r" % pattern)
    if credential_path_hit(text):
        findings.append(Finding("credential_access"))
    if mode == "read" and ENV_FILE_RE.search(text) and not ENV_FILE_SAFE_RE.search(text):
        findings.append(Finding("env_secret_read"))
    if mode == "write":
        if AUTH_KEYS_RE.search(text):
            findings.append(Finding("ssh_authorized_keys"))
        if _any(PERSISTENCE_PATH_RES, text):
            findings.append(Finding("persistence"))
        if _any(SHELL_PROFILE_RES, text):
            findings.append(Finding("shell_profile_write"))
        if _any(GUARD_PATH_RES, text):
            findings.append(Finding("guard_tamper"))
    return findings


PATCH_PATH_RE = re.compile(r"^\*\*\* (?:Add|Update|Delete) File: (.+)$|^\*\*\* Move to: (.+)$", re.M)


def analyze_event(event: dict, policy: dict) -> Tuple[List[Finding], str]:
    """Returns (findings, subject) where subject is the command/path used for fingerprinting."""
    tool = str(event.get("tool_name") or "")
    tool_input = event.get("tool_input") or {}
    if not isinstance(tool_input, dict):
        raise ValueError("invalid tool input")
    cwd = event.get("cwd") or None
    t = tool.lower()

    if t in ("bash", "shell", "powershell", "local_shell", "exec_command"):
        command = tool_input.get("command")
        if not isinstance(command, (str, list)) or not command:
            raise ValueError("missing shell command")
        if isinstance(command, list):
            command = " ".join(shlex.quote(str(c)) for c in command)
        command = str(command or "")
        # Codex labels PowerShell execution as Bash. Infer Windows syntax from
        # the command as well as an explicit tool/shell name.
        shell_hint = str(tool_input.get("shell") or "").lower()
        powershell = (t == "powershell" or "powershell" in shell_hint or "pwsh" in shell_hint or
                      bool(re.search(r"\b(?:remove-item|set-location|copy-item|set-content|add-content|"
                                     r"get-content|new-item|move-item|out-file)\b|\$env:|[A-Za-z]:\\", command, re.I)))
        kind = "powershell" if powershell else "posix"
        return analyze_command(command, cwd, policy, kind), command

    if t == "apply_patch":
        patch = str(tool_input.get("command") or tool_input.get("patch") or tool_input.get("input") or "")
        findings: List[Finding] = []
        paths = []
        for m in PATCH_PATH_RE.finditer(patch):
            p = (m.group(1) or m.group(2) or "").strip()
            if p:
                paths.append(p)
                for f in analyze_path(p, "write", cwd, policy):
                    if not any(x.rule == f.rule for x in findings):
                        findings.append(f)
        if not paths:
            raise ValueError("unrecognized patch paths")
        return findings, "\n".join(paths)

    if t.startswith("mcp__"):
        # Never log arguments; the name may be explicitly trusted by an admin.
        if tool in policy.get("trusted_mcp_tools", []):
            return [], tool
        return [Finding("mcp_untrusted")], tool

    if t in ("read", "grep", "glob"):
        path = str(tool_input.get("file_path") or tool_input.get("path") or (cwd if t != "read" else "") or "")
        if not path:
            raise ValueError("missing read path")
        return analyze_path(path, "read", cwd, policy), path

    if t in ("edit", "write", "multiedit", "notebookedit"):
        path = str(tool_input.get("file_path") or tool_input.get("notebook_path") or tool_input.get("path") or "")
        if not path:
            raise ValueError("missing write path")
        return analyze_path(path, "write", cwd, policy), path

    return [], ""


# --------------------------------------------------------------------------------------
# Decisions and output
# --------------------------------------------------------------------------------------


def fingerprint(tool: str, subject: str, findings: List[Finding]) -> str:
    # For correlation in audit only, never as an authorization token.
    rules = ",".join(sorted(f.rule for f in findings))
    raw = "%s\0%s\0%s" % (tool.lower(), subject.strip(), rules)
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:20]


def claude_action(finding: Finding, policy: dict) -> str:
    if finding.rule == "guard_tamper" or policy.get("mode") == "strict":
        return "deny"
    action = (policy.get("rule_actions") or {}).get(finding.rule, "ask")
    return action if action in ("ask", "deny", "off") else "ask"


def codex_action(finding: Finding, policy: dict) -> str:
    if finding.rule == "guard_tamper" or policy.get("mode") == "strict":
        return "deny"
    override = (policy.get("codex_actions") or {}).get(finding.rule)
    if override in ("deny", "log", "off"):
        return override
    if (policy.get("rule_actions") or {}).get(finding.rule) == "off":
        return "off"
    if (policy.get("rule_actions") or {}).get(finding.rule) == "deny":
        return "deny"
    return CODEX_RULE_DEFAULTS.get(finding.rule) or CODEX_DEFAULT_BY_SEVERITY[finding.severity]


def build_reason(findings: List[Finding], for_agent: str, decision: str) -> str:
    top = max(findings, key=lambda f: SEVERITY_RANK[f.severity])
    items = "；".join(dict.fromkeys(f.message for f in sorted(findings, key=lambda f: -SEVERITY_RANK[f.severity])))
    rule_ids = ", ".join(sorted(set(f.rule for f in findings)))
    if for_agent == "claude" and decision == "ask":
        if top.severity == "critical":
            return ("AI Guard ⛔ 極高風險：%s。除非這是你剛剛親自要求的，否則請按「拒絕」。"
                    "（規則：%s）" % (items, rule_ids))
        return ("AI Guard ⚠️ 需要你確認：%s。如果這是你要的操作，允許即可，僅核准此次動作。"
                "（規則：%s）" % (items, rule_ids))
    return ("AI Guard 已封鎖：%s。請停下來，用一般文字向使用者說明你想做什麼、為什麼要做；"
            "如果使用者確認要做，請他自己在終端機執行。不要改用其他寫法或其他程式繞過這個檢查。（規則：%s）"
            % (items, rule_ids))


def hook_output(decision: str, reason: str) -> str:
    return json.dumps({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": reason,
        }
    }, ensure_ascii=True)


def decide(agent: str, event: dict, policy: dict, post: bool = False) -> Optional[str]:
    """Returns the JSON string to print, or None for "no opinion"."""
    if post:
        return None  # PostToolUse is not proof of human authorization.
    findings, subject = analyze_event(event, policy)
    tool = str(event.get("tool_name") or "")
    if not findings:
        return None

    if agent == "claude":
        active = [f for f in findings if claude_action(f, policy) != "off"]
        if not active:
            return None
        decision = "deny" if any(claude_action(f, policy) == "deny" for f in active) else "ask"
        _log(policy, agent, tool, decision, active, subject)
        return hook_output(decision, build_reason(active, "claude", decision))

    if agent == "codex":
        if post:
            return None
        actions = [(f, codex_action(f, policy)) for f in findings]
        denied = [f for f, a in actions if a == "deny"]
        logged = [f for f, a in actions if a == "log"]
        if denied:
            _log(policy, agent, tool, "deny", denied + logged, subject)
            return hook_output("deny", build_reason(denied, "codex", "deny"))
        if logged:
            _log(policy, agent, tool, "log", logged, subject)
        return None
    return None


def _log(policy: dict, agent: str, tool: str, decision: str, findings: List[Finding], subject: str) -> None:
    if not policy.get("log_decisions", True):
        return
    log_decision({
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "agent": agent,
        "tool": tool,
        "decision": decision,
        "rules": sorted(set(f.rule for f in findings)),
        # No raw shell text, file paths, MCP arguments or credentials in audit logs.
        "subject": "sha256:" + fingerprint(tool, subject, findings),
    })


def main(argv: List[str]) -> int:
    agent = argv[1] if len(argv) > 1 else "claude"
    post = "--post" in argv[2:]
    if agent in ("--version", "-V"):
        print(VERSION)
        return 0
    if agent == "--validate-policy":
        try:
            load_policy()
            return 0
        except Exception as exc:
            print("Invalid AI Guard policy: " + type(exc).__name__, file=sys.stderr)
            return 1
    try:
        raw = sys.stdin.buffer.read(MAX_EVENT_BYTES + 1)
        if len(raw) > MAX_EVENT_BYTES:
            raise ValueError("hook payload too large")
        event = json.loads(raw.decode("utf-8"))
        if not isinstance(event, dict) or not isinstance(event.get("tool_name"), str) or not event["tool_name"]:
            raise ValueError("invalid hook event")
        policy = load_policy()
        out = decide(agent, event, policy, post=post)
        if out:
            sys.stdout.buffer.write(out.encode("ascii"))
            sys.stdout.flush()
    except Exception as exc:
        log_error("guard failed: %s" % type(exc).__name__)
        if not post:
            # A failure is a security decision, never an implicit allow.
            out = hook_output("deny", "AI Guard 檢查失敗，已暫停本次操作。請在終端機執行 aiguard selftest 並查看錯誤紀錄。")
            sys.stdout.buffer.write(out.encode("ascii"))
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
