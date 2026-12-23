import contextlib, io, json, sys, unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import provenance  # noqa: E402


def iso(days_ago):
    return (datetime.now(timezone.utc) - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_routes(repo=None, owner=None, issues=None, release=True, security_md=True, search=None):
    r = {
        "full_name": "acme/pdf-skill", "stargazers_count": 50, "forks_count": 5, "subscribers_count": 3, "open_issues_count": 1,
        "created_at": iso(800), "pushed_at": iso(10), "archived": False, "fork": False, "license": {"spdx_id": "MIT"},
        "default_branch": "main", "description": "pdf tools", "owner": {"login": "acme"},
    }
    r.update(repo or {})
    u = {"login": "acme", "type": "Organization", "created_at": iso(2000), "followers": 40, "public_repos": 30, "name": "Acme", "blog": "https://acme.dev", "company": None}
    u.update(owner or {})
    routes = {
        "/repos/acme/pdf-skill/contributors": [{"login": "a"}, {"login": "b"}],
        "/repos/acme/pdf-skill/releases/latest": {"published_at": iso(20)} if release else None,
        "/repos/acme/pdf-skill/tags": [],
        "/repos/acme/pdf-skill/issues": issues or [],
        "/repos/acme/pdf-skill/contents/SECURITY.md": {"name": "SECURITY.md"} if security_md else None,
        "/users/acme": u,
        "/search/repositories": {"items": search or []},
        "/repos/acme/pdf-skill": r,
    }

    def fake(url):
        path = url.split("api.github.com", 1)[1].split("?")[0]
        if path not in routes:
            raise provenance.ApiError("unexpected " + url, 500)
        val = routes[path]
        if val is None:
            raise provenance.ApiError("not found", 404)
        return val
    return fake


def run(fake, *extra):
    buf = io.StringIO()
    err = io.StringIO()
    with mock.patch.object(provenance, "fetch_json", fake), contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
        code = provenance.main(["acme/pdf-skill", "--json", *extra])
    out = buf.getvalue()
    return code, (json.loads(out) if out else None), err.getvalue()


def ids(report):
    return {f["id"] for f in report["findings"]}


def sev(report, id_):
    return next(f["severity"] for f in report["findings"] if f["id"] == id_)


class Provenance(unittest.TestCase):
    def test_clean_repo_exits_zero(self):
        code, r, _ = run(make_routes())
        self.assertEqual(code, 0)
        self.assertEqual(r["findings"], [])

    def test_REG_P001_new_repo_with_many_stars(self):
        code, r, _ = run(make_routes(repo={"created_at": iso(5), "stargazers_count": 400}))
        self.assertEqual(code, 2)
        self.assertEqual(sev(r, "P001"), "high")

    def test_REG_P002_new_owner_with_many_stars(self):
        code, r, _ = run(make_routes(owner={"created_at": iso(40)}, repo={"stargazers_count": 400}))
        self.assertEqual(code, 2)
        self.assertEqual(sev(r, "P002"), "high")
        self.assertNotIn("P003", ids(r))

    def test_REG_P003_new_repo_is_medium(self):
        code, r, _ = run(make_routes(repo={"created_at": iso(3)}))
        self.assertEqual(code, 1)
        self.assertEqual(sev(r, "P003"), "medium")
        self.assertNotIn("P001", ids(r))

    def test_REG_P004_malware_issue_is_high(self):
        issue = {"title": "This skill steals tokens: malware", "body": "drops an exe", "html_url": "https://github.com/acme/pdf-skill/issues/9", "state": "open"}
        code, r, _ = run(make_routes(issues=[issue]))
        self.assertEqual(code, 2)
        self.assertEqual(sev(r, "P004"), "high")
        self.assertIn("issues/9", next(f for f in r["findings"] if f["id"] == "P004")["evidence"])

    def test_REG_P004_other_security_issue_is_medium(self):
        issue = {"title": "Add a security policy", "body": "", "html_url": "u", "state": "closed"}
        code, r, _ = run(make_routes(issues=[issue]))
        self.assertEqual(code, 1)
        self.assertEqual(sev(r, "P004"), "medium")

    def test_REG_P004_security_fix_pr_is_medium_not_high(self):
        pr = {"title": "fix: prevent malicious input XSS", "body": "", "html_url": "https://github.com/acme/pdf-skill/pull/3", "state": "closed", "pull_request": {"url": "u"}}
        code, r, _ = run(make_routes(issues=[pr]))
        self.assertEqual(code, 1)
        self.assertEqual(sev(r, "P004"), "medium")
        self.assertIn("prevent malicious input XSS", next(f for f in r["findings"] if f["id"] == "P004")["evidence"])

    def test_REG_P004_issue_title_malware_is_high(self):
        issue = {"title": "skill contains infostealer", "body": "", "html_url": "https://github.com/acme/pdf-skill/issues/4", "state": "open"}
        code, r, _ = run(make_routes(issues=[issue]))
        self.assertEqual(code, 2)
        self.assertEqual(sev(r, "P004"), "high")

    def test_REG_P004_body_only_malicious_is_medium(self):
        issue = {"title": "Question about usage", "body": "is this malicious?", "html_url": "u", "state": "open"}
        code, r, _ = run(make_routes(issues=[issue]))
        self.assertEqual(code, 1)
        self.assertEqual(sev(r, "P004"), "medium")
        self.assertIn("Question about usage", next(f for f in r["findings"] if f["id"] == "P004")["evidence"])

    def test_REG_P004_reports_at_most_ten_titles(self):
        issues = [{"title": f"malware report {i}", "body": "", "html_url": f"u{i}", "state": "open"} for i in range(15)]
        _, r, _ = run(make_routes(issues=issues))
        evidence = next(f for f in r["findings"] if f["id"] == "P004")["evidence"]
        self.assertEqual(evidence.count("malware report"), 10)

    def test_REG_P005_fork_is_flagged(self):
        repo = {"fork": True, "parent": {"full_name": "orig/pdf-skill", "stargazers_count": 900}}
        code, r, _ = run(make_routes(repo=repo))
        self.assertEqual(code, 1)
        self.assertIn("orig/pdf-skill", next(f for f in r["findings"] if f["id"] == "P005")["evidence"])

    def test_REG_P006_lookalike_with_ten_times_stars(self):
        search = [{"name": "pdf-skill", "full_name": "real/pdf-skill", "stargazers_count": 600}]
        code, r, _ = run(make_routes(search=search), "--expect-name", "pdf-skill")
        self.assertEqual(code, 1)
        self.assertIn("real/pdf-skill", next(f for f in r["findings"] if f["id"] == "P006")["title"])

    def test_REG_P006_smaller_lookalike_is_not_flagged(self):
        search = [{"name": "pdf-skill", "full_name": "real/pdf-skill", "stargazers_count": 200}]
        code, r, _ = run(make_routes(search=search), "--expect-name", "pdf-skill")
        self.assertEqual(code, 0)
        self.assertNotIn("P006", ids(r))

    def test_REG_P007_no_license_is_low_and_exits_zero(self):
        code, r, _ = run(make_routes(repo={"license": None}))
        self.assertEqual(code, 0)
        self.assertEqual(sev(r, "P007"), "low")

    def test_REG_P008_stale_repo_is_low(self):
        code, r, _ = run(make_routes(repo={"pushed_at": iso(500)}))
        self.assertEqual(code, 0)
        self.assertEqual(sev(r, "P008"), "low")

    def test_REG_P009_few_stars_no_release_is_low(self):
        code, r, _ = run(make_routes(repo={"stargazers_count": 2}, release=False))
        self.assertEqual(code, 0)
        self.assertEqual(sev(r, "P009"), "low")

    def test_REG_P010_lonely_owner_is_medium(self):
        code, r, _ = run(make_routes(owner={"followers": 0, "public_repos": 1, "type": "User"}))
        self.assertEqual(code, 1)
        self.assertEqual(sev(r, "P010"), "medium")

    def test_REG_api_failure_exits_three_without_a_verdict(self):
        def broken(url):
            raise provenance.ApiError("GitHub rate limit or access denied (403). Set GITHUB_TOKEN and retry.", 403)
        code, r, err = run(broken)
        self.assertEqual(code, 3)
        self.assertIsNone(r)
        self.assertIn("GITHUB_TOKEN", err)

    def test_REG_bad_repo_argument_exits_three(self):
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            code = provenance.main(["not a repo"])
        self.assertEqual(code, 3)

    def test_REG_url_forms_resolve_to_owner_and_repo(self):
        self.assertEqual(provenance.parse_repo("https://github.com/acme/pdf-skill.git"), ("acme", "pdf-skill"))
        self.assertEqual(provenance.parse_repo("https://github.com/acme/pdf-skill/tree/main/x"), ("acme", "pdf-skill"))
        self.assertEqual(provenance.parse_repo("acme/pdf-skill"), ("acme", "pdf-skill"))

    def test_REG_token_is_sent_as_header_and_never_printed(self):
        seen = {}

        class Resp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                return b"{}"

        def fake_urlopen(req, timeout=None):
            seen["auth"] = req.get_header("Authorization")
            return Resp()

        with mock.patch.dict("os.environ", {"GITHUB_TOKEN": "tok123"}), mock.patch.object(provenance.urllib.request, "urlopen", fake_urlopen):
            provenance.fetch_json("https://api.github.com/repos/a/b")
        self.assertEqual(seen["auth"], "Bearer tok123")
        code, r, err = run(make_routes())
        self.assertNotIn("tok123", json.dumps(r) + err)

    def test_output_states_that_signals_can_be_faked(self):
        code, r, _ = run(make_routes())
        self.assertIn("can be faked", r["notice"])


if __name__ == "__main__":
    unittest.main()
