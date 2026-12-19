"""Tests for honeytokens/create_token.py against a local stand-in for canarytokens.org.

The stand-in follows the request/response shapes in thinkst/canarytokens
(frontend/app.py api_generate, canarytokens/models/common.py response_error).
No request ever leaves this machine.
"""
import io
import json
import os
import sys
import threading
import unittest
import urllib.parse
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "honeytokens"))
os.environ["NO_PROXY"] = "127.0.0.1,localhost"
os.environ["no_proxy"] = "127.0.0.1,localhost"

import create_token as ct  # noqa: E402


def _error(code, message):
    return 400, {
        "error": str(code), "error_message": message, "url": "", "url_components": None,
        "token": "", "email": "", "hostname": "", "auth": "",
    }


class FakeCanary(BaseHTTPRequestHandler):
    requests = []
    mode = "ok"

    def log_message(self, *args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("utf-8")
        form = dict(urllib.parse.parse_qsl(body))
        FakeCanary.requests.append({"path": self.path, "form": form,
                                    "ctype": self.headers.get("Content-Type")})
        status, data = self._answer(form)
        raw = json.dumps(data).encode("utf-8") if isinstance(data, dict) else data
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _answer(self, form):
        if self.path != ct.GENERATE_PATH:
            return 404, {"detail": "Not Found"}
        if FakeCanary.mode == "html":
            return 200, b"<html>maintenance</html>"
        if FakeCanary.mode == "aws_down":
            return 400, {"message": "Failed to generate AWS Keys. We looking into it."}
        if not form.get("memo"):
            return _error(2, "No memo supplied")
        if "@" not in form.get("email", "@"):
            return _error(5, "Invalid email supplied")
        kind = form.get("type")
        base = {
            "token": "abc123token", "auth_token": "authXYZ", "hostname": "abc123token.canarytokens.com",
            "token_url": "http://canarytokens.com/stuff/abc123token/index.html",
            "email": form.get("email", ""), "webhook_url": "", "url_components": [],
            "error": None, "error_message": None, "token_type": kind,
        }
        if kind == "aws_keys":
            base.update({"aws_access_key_id": "AKIAEXAMPLE", "aws_secret_access_key": "SECRETEXAMPLE",
                         "region": "us-east-2", "output": "json"})
        return 200, base


class HoneytokenTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), FakeCanary)
        cls.base = "http://127.0.0.1:%d" % cls.server.server_port
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        FakeCanary.requests = []
        FakeCanary.mode = "ok"

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = ct.main(list(args))
        return code, out.getvalue(), err.getvalue()

    # --- creating tokens ---

    def test_web_token(self):
        r = ct.create("web", "me@example.com", "Muse／文件庫／2026-12-19", base=self.base)
        self.assertEqual(r["token_url"], "http://canarytokens.com/stuff/abc123token/index.html")
        self.assertEqual(r["manage_url"], self.base + "/nest/manage/authXYZ/abc123token")
        self.assertEqual(r["memo"], "Muse／文件庫／2026-12-19")
        sent = FakeCanary.requests[0]
        self.assertEqual(sent["path"], ct.GENERATE_PATH)
        self.assertEqual(sent["ctype"], "application/x-www-form-urlencoded")
        self.assertEqual(sent["form"], {"type": "web", "memo": "Muse／文件庫／2026-12-19",
                                        "email": "me@example.com"})

    def test_aws_token(self):
        r = ct.create("aws_keys", "me@example.com", "Mac／備份資料夾", base=self.base)
        self.assertEqual(r["aws_access_key_id"], "AKIAEXAMPLE")
        self.assertEqual(r["aws_secret_access_key"], "SECRETEXAMPLE")
        self.assertEqual(r["region"], "us-east-2")
        self.assertNotIn("token_url", r)

    def test_dns_token(self):
        r = ct.create("dns", "me@example.com", "memo", base=self.base)
        self.assertEqual(r["hostname"], "abc123token.canarytokens.com")

    def test_cli_success_prints_json(self):
        code, out, _ = self.run_cli("--type", "web", "--email", "me@example.com",
                                    "--memo", "Muse", "--base", self.base)
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertTrue(data["ok"])
        self.assertIn("manage_url", data)

    # --- refusals from the site ---

    def test_site_error_is_reported(self):
        with self.assertRaises(ct.TokenError) as cm:
            ct.parse_response("web", _error(5, "Invalid email supplied")[1], self.base)
        self.assertIn("Invalid email supplied", str(cm.exception))

    def test_site_message_failure(self):
        FakeCanary.mode = "aws_down"
        with self.assertRaises(ct.TokenError) as cm:
            ct.create("aws_keys", "me@example.com", "memo", base=self.base)
        self.assertIn("AWS", str(cm.exception))

    def test_non_json_reply(self):
        FakeCanary.mode = "html"
        with self.assertRaises(ct.TokenError):
            ct.create("web", "me@example.com", "memo", base=self.base)

    def test_missing_fields_means_changed_api(self):
        with self.assertRaises(ct.TokenError):
            ct.parse_response("web", {"error": None, "token": "t"}, self.base)
        with self.assertRaises(ct.TokenError):
            ct.parse_response("web", {"error": None, "token": "t", "auth_token": "a"}, self.base)

    def test_unreachable_host(self):
        with self.assertRaises(ct.TokenError):
            ct.create("web", "me@example.com", "memo", base="http://127.0.0.1:9", timeout=2)

    # --- checks before sending anything ---

    def test_input_checks_send_nothing(self):
        bad = [
            ("web", "", "memo"),                # no email or webhook
            ("web", "not-an-email", "memo"),    # bad email
            ("web", "me@example.com", "   "),   # empty memo
            ("web", "me@example.com", "x" * 1001),
            ("credit_card_v2", "me@example.com", "memo"),  # needs a CAPTCHA: unsupported
        ]
        for args in bad:
            with self.assertRaises(ct.TokenError, msg=str(args)):
                ct.create(*args, base=self.base)
        self.assertEqual(FakeCanary.requests, [])

    def test_only_https_or_local_http(self):
        self.assertEqual(ct.check_base("https://canarytokens.org/"), "https://canarytokens.org")
        self.assertEqual(ct.check_base(self.base), self.base)
        for b in ("http://canarytokens.org", "http://evil.example", "ftp://x", "canarytokens.org"):
            with self.assertRaises(ct.TokenError, msg=b):
                ct.check_base(b)

    def test_webhook_must_be_https(self):
        with self.assertRaises(ct.TokenError):
            ct.build_form("web", "", "memo", webhook="http://hook.example")
        form = ct.build_form("web", "", "memo", webhook="https://hook.example/x")
        self.assertEqual(form["webhook_url"], "https://hook.example/x")
        self.assertNotIn("email", form)

    def test_dry_run_sends_nothing(self):
        code, out, _ = self.run_cli("--type", "aws_keys", "--email", "me@example.com",
                                    "--memo", "memo", "--dry-run")
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertTrue(data["dry_run"])
        self.assertEqual(data["url"], "https://canarytokens.org" + ct.GENERATE_PATH)
        self.assertEqual(FakeCanary.requests, [])

    def test_cli_error_exit_code(self):
        code, out, err = self.run_cli("--type", "web", "--email", "bad", "--memo", "m",
                                      "--base", self.base)
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertFalse(json.loads(err)["ok"])


class PlaybookTest(unittest.TestCase):
    """The playbook and README must stay consistent with the script."""

    def setUp(self):
        self.playbook = (ROOT / "honeytokens" / "AGENT-PLAYBOOK.md").read_text(encoding="utf-8")
        self.readme = (ROOT / "honeytokens" / "README.md").read_text(encoding="utf-8")

    def test_playbook_matches_script(self):
        self.assertIn(ct.GENERATE_PATH, self.playbook)
        self.assertIn("/nest/manage/<auth_token>/<token>", self.playbook)
        for t in ct.TOKEN_TYPES:
            if t != "dns":
                self.assertIn("`%s`" % t, self.playbook)

    def test_readme_points_to_playbook(self):
        url = "https://raw.githubusercontent.com/lnuchen/ai-agent-guard/main/honeytokens/AGENT-PLAYBOOK.md"
        self.assertIn(url, self.readme)

    def test_hard_rules_present(self):
        for phrase in ("絕對不要開啟", "不放任何真實資料", "不要照抄", "不要記住哪些是誘餌",
                       "本人的 email", "人機驗證", "刪掉這段設定的對話"):
            self.assertIn(phrase, self.playbook, phrase)


if __name__ == "__main__":
    unittest.main()
