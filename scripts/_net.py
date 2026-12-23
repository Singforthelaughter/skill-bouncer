"""Shared network and output helpers for provenance.py and deps.py. Standard library only."""
import json, re, sys, unicodedata, urllib.error, urllib.parse, urllib.request

ALLOWED_HOSTS = frozenset({"api.github.com", "api.osv.dev", "registry.npmjs.org", "pypi.org"})
TIMEOUT = 20
ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?|[@-Z\\-_])")


class ApiError(Exception):
    def __init__(self, message, status=None, rate_limited=False):
        super().__init__(message)
        self.status = status
        self.rate_limited = rate_limited


def sanitize(text, limit=160):
    s = ANSI.sub("", str(text))
    s = "".join(" " if unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp") else c for c in s)
    s = " ".join(s.split())
    return s if len(s) <= limit else s[:max(limit - 3, 0)] + "..."


def check_url(url):
    p = urllib.parse.urlparse(url)
    if p.scheme != "https" or (p.hostname or "") not in ALLOWED_HOSTS:
        raise ApiError(f"refused URL outside the allowed hosts over https: {sanitize(url)}")


class SafeRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def build_opener():
    return urllib.request.build_opener(SafeRedirect)


def _rate_limited(code, headers, body):
    if code == 429:
        return True
    if code != 403:
        return False
    remaining = headers.get("X-RateLimit-Remaining") if headers is not None else None
    return (remaining is not None and str(remaining).strip() == "0") or "rate limit" in body.lower()


def fetch_json(url, data=None, headers=None, secret_headers=None):
    check_url(url)
    hdrs = {"Accept": "application/json", "User-Agent": "skill-bouncer"}
    hdrs.update(headers or {})
    body = None
    if data is not None:
        body = json.dumps(data).encode()
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=hdrs)
    for k, v in (secret_headers or {}).items():
        req.add_unredirected_header(k, v)
    try:
        with build_opener().open(req, timeout=TIMEOUT) as resp:
            raw = resp.read()
    except urllib.error.HTTPError as e:
        try:
            text = e.read(4000).decode("utf-8", "replace")
        except Exception:
            text = ""
        raise ApiError(f"HTTP {e.code} for {url}", e.code, _rate_limited(e.code, e.headers, text))
    except (urllib.error.URLError, OSError) as e:
        raise ApiError(f"network failure for {url}: {sanitize(e)}")
    if not raw.strip():
        return None
    try:
        return json.loads(raw)
    except ValueError:
        raise ApiError(f"non-JSON response for {url}")


def guard(fn, argv):
    try:
        return fn(argv)
    except Exception as e:
        print(f"error: {type(e).__name__}: {sanitize(e)}\nNo check ran. Do not ADMIT on this result.", file=sys.stderr)
        return 3
