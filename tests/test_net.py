import email.message, io, sys, unittest, urllib.error, urllib.request
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import _net  # noqa: E402


class Resp:
    def __init__(self, body):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self):
        return self.body


class Opener:
    def __init__(self, body=b"{}", error=None):
        self.body, self.error, self.req = body, error, None

    def open(self, req, timeout=None):
        self.req = req
        if self.error:
            raise self.error
        return Resp(self.body)


def http_error(code, body=b"", **headers):
    msg = email.message.Message()
    for k, v in headers.items():
        msg[k.replace("_", "-")] = v
    return urllib.error.HTTPError("https://api.github.com/x", code, "err", msg, io.BytesIO(body))


def fetch(error=None, body=b"{}"):
    opener = Opener(body, error)
    with mock.patch.object(_net, "build_opener", lambda: opener):
        return _net.fetch_json("https://api.github.com/x")


class Redirects(unittest.TestCase):
    def follow(self, newurl):
        req = urllib.request.Request("https://api.github.com/x")
        req.add_unredirected_header("Authorization", "Bearer secret")
        return _net.SafeRedirect().redirect_request(req, None, 302, "Found", {}, newurl)

    def test_REG_W5_redirect_to_another_host_is_refused(self):
        with self.assertRaises(_net.ApiError):
            self.follow("https://evil.example/steal")

    def test_REG_W5_https_to_http_downgrade_is_refused(self):
        with self.assertRaises(_net.ApiError):
            self.follow("http://api.github.com/x")

    def test_REG_W5_lookalike_host_is_refused(self):
        for url in ("https://api.github.com.evil.example/x", "https://evil.example/api.github.com", "https://user@evil.example/x"):
            with self.subTest(url=url), self.assertRaises(_net.ApiError):
                self.follow(url)

    def test_REG_W5_allowed_https_redirect_is_followed_without_the_token(self):
        for host in sorted(_net.ALLOWED_HOSTS):
            with self.subTest(host=host):
                new = self.follow(f"https://{host}/y")
                self.assertEqual(new.full_url, f"https://{host}/y")
                self.assertNotIn("Authorization", dict(new.header_items()))

    def test_REG_W5_refused_redirect_surfaces_through_the_real_opener_as_api_error(self):
        class Handler(urllib.request.BaseHandler):
            handler_order = 100

            def https_open(self, req):
                hdrs = email.message.Message()
                hdrs["Location"] = "https://evil.example/x"
                return self.parent.error("https", req, io.BytesIO(), 302, "Found", hdrs)

        opener = urllib.request.build_opener(Handler, _net.SafeRedirect)
        with mock.patch.object(_net, "build_opener", lambda: opener), self.assertRaises(_net.ApiError) as cm:
            _net.fetch_json("https://api.github.com/x", secret_headers={"Authorization": "Bearer secret"})
        self.assertNotIn("secret", str(cm.exception))

    def test_REG_W5_initial_url_outside_the_allowlist_is_refused(self):
        for url in ("http://api.github.com/x", "https://example.com/x", "file:///etc/passwd"):
            with self.subTest(url=url), self.assertRaises(_net.ApiError):
                _net.fetch_json(url)


class ErrorMapping(unittest.TestCase):
    def test_REG_I6_404_keeps_its_status(self):
        with self.assertRaises(_net.ApiError) as cm:
            fetch(http_error(404))
        self.assertEqual((cm.exception.status, cm.exception.rate_limited), (404, False))

    def test_REG_I6_403_with_zero_remaining_is_a_rate_limit(self):
        with self.assertRaises(_net.ApiError) as cm:
            fetch(http_error(403, b"{}", X_RateLimit_Remaining="0"))
        self.assertEqual((cm.exception.status, cm.exception.rate_limited), (403, True))

    def test_REG_I6_403_body_naming_rate_limit_is_a_rate_limit(self):
        with self.assertRaises(_net.ApiError) as cm:
            fetch(http_error(403, b'{"message": "API rate limit exceeded"}'))
        self.assertTrue(cm.exception.rate_limited)

    def test_REG_I6_other_403_is_not_a_rate_limit(self):
        with self.assertRaises(_net.ApiError) as cm:
            fetch(http_error(403, b'{"message": "list too large"}', X_RateLimit_Remaining="4999"))
        self.assertEqual((cm.exception.status, cm.exception.rate_limited), (403, False))

    def test_REG_I6_429_is_a_rate_limit(self):
        with self.assertRaises(_net.ApiError) as cm:
            fetch(http_error(429))
        self.assertTrue(cm.exception.rate_limited)

    def test_REG_I6_url_error_becomes_api_error_without_a_status(self):
        with self.assertRaises(_net.ApiError) as cm:
            fetch(urllib.error.URLError("refused"))
        self.assertIsNone(cm.exception.status)

    def test_REG_I6_non_json_body_is_an_api_error(self):
        with self.assertRaises(_net.ApiError):
            fetch(body=b"<html>")

    def test_empty_body_is_none(self):
        self.assertIsNone(fetch(body=b"  "))

    def test_json_body_is_parsed(self):
        self.assertEqual(fetch(body=b'{"a": 1}'), {"a": 1})


class Sanitize(unittest.TestCase):
    def test_REG_W8_control_characters_and_newlines_become_one_line(self):
        self.assertEqual(_net.sanitize("a\nb\r\nc\td\x00e"), "a b c d e")

    def test_REG_W8_ansi_escapes_are_removed(self):
        self.assertEqual(_net.sanitize("x\x1b[31mred\x1b[0m\x1b[2Jy\x1b]0;title\x07z"), "xredyz")

    def test_REG_W8_long_text_is_truncated_with_an_ellipsis(self):
        out = _net.sanitize("a" * 500)
        self.assertEqual(len(out), 160)
        self.assertTrue(out.endswith("..."))
        self.assertEqual(_net.sanitize("a" * 160), "a" * 160)

    def test_REG_W8_bidi_and_zero_width_characters_are_removed(self):
        self.assertNotIn("‮", _net.sanitize("a‮b"))
        self.assertNotIn("​", _net.sanitize("a​b"))


class Guard(unittest.TestCase):
    def test_REG_W1_unexpected_exception_exits_three_with_the_contract_text(self):
        def boom(argv):
            raise RuntimeError("encrypted\nzip")
        err = io.StringIO()
        with mock.patch("sys.stderr", err):
            code = _net.guard(boom, [])
        self.assertEqual(code, 3)
        self.assertIn("error: RuntimeError: encrypted zip", err.getvalue())
        self.assertIn("No check ran. Do not ADMIT on this result.", err.getvalue())

    def test_system_exit_passes_through(self):
        def bye(argv):
            raise SystemExit(0)
        with self.assertRaises(SystemExit):
            _net.guard(bye, [])


if __name__ == "__main__":
    unittest.main()
