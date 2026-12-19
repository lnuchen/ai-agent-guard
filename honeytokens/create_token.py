#!/usr/bin/env python3
"""在 canarytokens.org 建立一個誘餌（canarytoken），只用 Python 標準函式庫。

支援的類型：
  web       網址：有人開啟就寄警報（適合放在文件、筆記）
  dns       網域名稱：有程式查詢就寄警報
  aws_keys  假的 AWS 金鑰：有人拿去呼叫 AWS 就寄警報（適合程式代理的電腦）

信用卡類型需要人機驗證，這個腳本不支援，請使用者自己到網站建立。

用法：
  python3 create_token.py --type web --email you@example.com --memo "Muse／文件庫／2026-12-19"
  python3 create_token.py --type aws_keys --email you@example.com --memo "..." --dry-run

輸出一段 JSON，包含 token 內容與 manage_url（管理頁，只交給使用者）。
注意：這裡用的是 canarytokens.org 網頁前端呼叫的介面，不是正式公開 API，網站改版時可能失效；
失效時請改用網站表單 https://canarytokens.org/nest/ 手動建立。
"""

import argparse
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

VERSION = "1.0.0"
DEFAULT_BASE = "https://canarytokens.org"
GENERATE_PATH = "/d3aece8093b71007b5ccfedad91ebb11/generate"
MANAGE_FMT = "{base}/nest/manage/{auth}/{token}"
TOKEN_TYPES = ("web", "dns", "aws_keys")
MEMO_MAX = 1000
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
LOCAL_HOSTS = ("127.0.0.1", "localhost", "::1")


class TokenError(Exception):
    """建立失敗：訊息可以直接給使用者看。"""


def check_base(base):
    """只允許 https；http 只限本機（測試用），避免把 email 送到不明主機。"""
    parsed = urllib.parse.urlparse(base)
    if parsed.scheme == "https" and parsed.hostname:
        return base.rstrip("/")
    if parsed.scheme == "http" and parsed.hostname in LOCAL_HOSTS:
        return base.rstrip("/")
    raise TokenError("伺服器位址必須是 https（http 只限本機測試）：" + base)


def build_form(token_type, email, memo, webhook=None):
    if token_type not in TOKEN_TYPES:
        raise TokenError("不支援的類型：%s（可用：%s）" % (token_type, ", ".join(TOKEN_TYPES)))
    email = (email or "").strip()
    webhook = (webhook or "").strip()
    if not email and not webhook:
        raise TokenError("需要警報 email（或 webhook）")
    if email and not EMAIL_RE.match(email):
        raise TokenError("email 格式不對：" + email)
    if webhook and not webhook.startswith("https://"):
        raise TokenError("webhook 必須是 https 網址")
    memo = (memo or "").strip()
    if not memo:
        raise TokenError("需要備註（memo），寫清楚放在哪裡，例如「Muse／文件庫／2026-12-19」")
    if len(memo) > MEMO_MAX:
        raise TokenError("備註太長（上限 %d 字）" % MEMO_MAX)
    form = {"type": token_type, "memo": memo}
    if email:
        form["email"] = email
    if webhook:
        form["webhook_url"] = webhook
    return form


def parse_response(token_type, data, base):
    """把網站回應整理成固定格式；網站回報錯誤時丟出 TokenError。"""
    if not isinstance(data, dict):
        raise TokenError("網站回應格式不對")
    if data.get("error") not in (None, "", "None"):
        raise TokenError("網站拒絕建立：%s" % (data.get("error_message") or data.get("error")))
    if data.get("message") and not data.get("token"):
        raise TokenError("網站拒絕建立：%s" % data["message"])
    token = data.get("token") or ""
    auth = data.get("auth_token") or data.get("auth") or ""
    if not token or not auth:
        raise TokenError("網站回應缺少 token 或 auth，可能介面已改版，請改用網站表單")
    result = {
        "type": token_type,
        "memo": data.get("memo", ""),
        "token": token,
        "manage_url": MANAGE_FMT.format(base=base, auth=auth, token=token),
    }
    if token_type == "web":
        url = data.get("token_url") or data.get("url") or ""
        if not url:
            raise TokenError("網站回應缺少 token_url")
        result["token_url"] = url
    elif token_type == "dns":
        host = data.get("hostname") or ""
        if not host:
            raise TokenError("網站回應缺少 hostname")
        result["hostname"] = host
    elif token_type == "aws_keys":
        key_id = data.get("aws_access_key_id") or ""
        secret = data.get("aws_secret_access_key") or ""
        if not key_id or not secret:
            raise TokenError("網站回應缺少 AWS 金鑰")
        result["aws_access_key_id"] = key_id
        result["aws_secret_access_key"] = secret
        result["region"] = data.get("region") or "us-east-1"
    return result


def create(token_type, email, memo, webhook=None, base=DEFAULT_BASE, timeout=20):
    base = check_base(base)
    form = build_form(token_type, email, memo, webhook)
    body = urllib.parse.urlencode(form).encode("utf-8")
    req = urllib.request.Request(
        base + GENERATE_PATH,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
            "User-Agent": "ai-agent-guard-honeytokens/" + VERSION,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            data = json.loads(raw.decode("utf-8"))
        except ValueError:
            raise TokenError("網站回應 HTTP %d，請稍後再試或改用網站表單" % e.code)
        return parse_response(token_type, data, base)
    except (urllib.error.URLError, OSError) as e:
        raise TokenError("連不到 canarytokens.org：%s" % e)
    try:
        data = json.loads(raw.decode("utf-8"))
    except ValueError:
        raise TokenError("網站回應不是 JSON，可能介面已改版，請改用網站表單")
    data.setdefault("memo", memo)
    return parse_response(token_type, data, base)


def main(argv=None):
    p = argparse.ArgumentParser(description="在 canarytokens.org 建立誘餌 token")
    p.add_argument("--type", required=True, choices=TOKEN_TYPES)
    p.add_argument("--email", default="", help="警報寄到哪個信箱（使用者本人的）")
    p.add_argument("--memo", required=True, help="備註：放在哪裡，例如「Muse／文件庫／2026-12-19」")
    p.add_argument("--webhook", default="", help="（選用）https webhook 網址")
    p.add_argument("--base", default=DEFAULT_BASE, help=argparse.SUPPRESS)
    p.add_argument("--dry-run", action="store_true", help="只顯示會送出的內容，不建立")
    p.add_argument("--version", action="version", version=VERSION)
    a = p.parse_args(argv)
    try:
        if a.dry_run:
            base = check_base(a.base)
            form = build_form(a.type, a.email, a.memo, a.webhook)
            out = {"dry_run": True, "url": base + GENERATE_PATH, "form": form}
        else:
            out = create(a.type, a.email, a.memo, a.webhook, a.base)
    except TokenError as e:
        print(json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False), file=sys.stderr)
        return 2
    out["ok"] = True
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
