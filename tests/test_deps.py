import contextlib, io, json, os, sys, tempfile, unittest, zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import deps  # noqa: E402


def make(files):
    d = tempfile.mkdtemp()
    for rel, content in files.items():
        p = Path(d) / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
    return d


def npm_doc(days_old=900):
    created = (datetime.now(timezone.utc) - timedelta(days=days_old)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    return {"time": {"created": created}, "dist-tags": {"latest": "1.0.0"}, "maintainers": [{"name": "a"}, {"name": "b"}]}


def pypi_doc(days_old=900):
    up = (datetime.now(timezone.utc) - timedelta(days=days_old)).strftime("%Y-%m-%dT%H:%M:%S.000000Z")
    return {"info": {"version": "1.0"}, "releases": {"1.0": [{"upload_time_iso_8601": up}]}}


def make_fake(npm=None, pypi=None, vulns=None, details=None):
    npm = npm or {}
    pypi = pypi or {}
    vulns = vulns or {}
    details = details or {}

    def fake(url, data=None):
        if url.startswith("https://registry.npmjs.org/"):
            name = url.rsplit("registry.npmjs.org/", 1)[1].replace("%2F", "/")
            if name not in npm:
                raise deps.ApiError("HTTP 404", 404)
            return npm[name]
        if url.startswith("https://pypi.org/pypi/"):
            name = url.split("/pypi/", 1)[1].rsplit("/json", 1)[0]
            if name not in pypi:
                raise deps.ApiError("HTTP 404", 404)
            return pypi[name]
        if url == deps.OSV_BATCH:
            results = []
            for q in data["queries"]:
                key = (q["package"]["ecosystem"], q["package"]["name"], q["version"])
                results.append({"vulns": [{"id": i} for i in vulns.get(key, [])]})
            return {"results": results}
        if url.startswith(deps.OSV_VULN):
            return details[url[len(deps.OSV_VULN):]]
        raise deps.ApiError("unexpected " + url, 500)
    return fake


def run(target, fake, *extra):
    out, err = io.StringIO(), io.StringIO()
    with mock.patch.object(deps, "fetch_json", fake), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = deps.main([target, "--json", *extra])
    text = out.getvalue()
    return code, (json.loads(text) if text else None), err.getvalue()


def ids(report):
    return {f["id"] for f in report["findings"]}


def pkg(**d):
    return json.dumps({"name": "x", **d})


class Deps(unittest.TestCase):
    def test_clean_deps_exit_zero(self):
        d = make({"package.json": pkg(dependencies={"left-pad": "1.3.0"})})
        code, r, _ = run(d, make_fake(npm={"left-pad": npm_doc()}))
        self.assertEqual((code, r["findings"]), (0, []))

    def test_REG_no_manifest_exits_zero_with_message(self):
        d = make({"SKILL.md": "---\nname: a\n---\n"})
        code, r, _ = run(d, make_fake())
        self.assertEqual(code, 0)
        self.assertIn("no declared dependencies", r["message"])

    def test_REG_repo_itself_has_no_declared_dependencies(self):
        root = str(Path(__file__).resolve().parent.parent)
        code, r, _ = run(root, make_fake())
        self.assertEqual(code, 0)
        self.assertEqual(r["message"], "no declared dependencies")

    def test_REG_D001_malicious_advisory_id(self):
        d = make({"package.json": pkg(dependencies={"evil-lib": "1.2.3"})})
        fake = make_fake(npm={"evil-lib": npm_doc()}, vulns={("npm", "evil-lib", "1.2.3"): ["MAL-2026-1"]},
                         details={"MAL-2026-1": {"id": "MAL-2026-1", "summary": "Malicious code in evil-lib"}})
        code, r, _ = run(d, fake)
        self.assertEqual(code, 2)
        f = next(f for f in r["findings"] if f["id"] == "D001")
        self.assertIn("MAL-2026-1", f["evidence"])

    def test_REG_D001_package_missing_from_registry(self):
        d = make({"requirements.txt": "totally-made-up-lib==1.0.0\n"})
        code, r, _ = run(d, make_fake())
        self.assertEqual(code, 2)
        self.assertIn("D001", ids(r))

    def test_REG_D002_high_severity_vulnerability(self):
        d = make({"requirements.txt": "requests==2.0.0\n"})
        fake = make_fake(pypi={"requests": pypi_doc()}, vulns={("PyPI", "requests", "2.0.0"): ["GHSA-aaaa"]},
                         details={"GHSA-aaaa": {"id": "GHSA-aaaa", "summary": "bad", "database_specific": {"severity": "HIGH"}}})
        code, r, _ = run(d, fake)
        self.assertEqual(code, 2)
        self.assertIn("D002", ids(r))

    def test_REG_D003_other_vulnerability_is_medium(self):
        d = make({"requirements.txt": "requests==2.0.0\n"})
        fake = make_fake(pypi={"requests": pypi_doc()}, vulns={("PyPI", "requests", "2.0.0"): ["GHSA-bbbb"]},
                         details={"GHSA-bbbb": {"id": "GHSA-bbbb", "summary": "meh", "database_specific": {"severity": "LOW"}}})
        code, r, _ = run(d, fake)
        self.assertEqual(code, 1)
        self.assertIn("D003", ids(r))

    def test_REG_D003_lockfile_transitive_vulnerability(self):
        lock = json.dumps({"packages": {"": {}, "node_modules/deep-dep": {"version": "0.1.0"}}})
        d = make({"package.json": pkg(dependencies={"left-pad": "1.3.0"}), "package-lock.json": lock})
        fake = make_fake(npm={"left-pad": npm_doc()}, vulns={("npm", "deep-dep", "0.1.0"): ["CVE-2026-1"]},
                         details={"CVE-2026-1": {"id": "CVE-2026-1", "summary": "x"}})
        code, r, _ = run(d, fake)
        self.assertEqual(code, 1)
        self.assertIn("deep-dep@0.1.0", next(f for f in r["findings"] if f["id"] == "D003")["evidence"])

    def test_REG_D004_very_new_package_is_high(self):
        d = make({"package.json": pkg(dependencies={"shiny-new": "1.0.0"})})
        code, r, _ = run(d, make_fake(npm={"shiny-new": npm_doc(days_old=2)}))
        self.assertEqual(code, 2)
        self.assertIn("D004", ids(r))

    def test_REG_D004_month_old_package_is_medium(self):
        d = make({"package.json": pkg(dependencies={"shiny-new": "1.0.0"})})
        code, r, _ = run(d, make_fake(npm={"shiny-new": npm_doc(days_old=15)}))
        self.assertEqual(code, 1)
        self.assertEqual(next(f for f in r["findings"] if f["id"] == "D004")["severity"], "medium")

    def test_REG_D005_postinstall_script(self):
        d = make({"package.json": pkg(scripts={"postinstall": "node setup.js", "test": "echo"})})
        code, r, _ = run(d, make_fake())
        self.assertEqual(code, 1)
        self.assertIn("postinstall", next(f for f in r["findings"] if f["id"] == "D005")["title"])

    def test_REG_D006_import_not_declared(self):
        d = make({"package.json": pkg(dependencies={"left-pad": "1.3.0"}), "run.js": "const s = require('sneaky-lib');\nconst p = require('node:path');\nconst l = require('left-pad');\n"})
        code, r, _ = run(d, make_fake(npm={"left-pad": npm_doc()}))
        self.assertEqual(code, 1)
        evidence = [f["evidence"] for f in r["findings"] if f["id"] == "D006"]
        self.assertEqual(len(evidence), 1)
        self.assertIn("sneaky-lib", evidence[0])

    def test_REG_D006_python_import_not_declared_but_stdlib_and_local_ignored(self):
        d = make({"requirements.txt": "pyyaml==6.0\n", "a.py": "import os\nimport yaml\nimport helper\nfrom stealer import grab\n", "helper.py": "X = 1\n"})
        code, r, _ = run(d, make_fake(pypi={"pyyaml": pypi_doc()}))
        names = [f["evidence"] for f in r["findings"] if f["id"] == "D006"]
        self.assertEqual(len(names), 1)
        self.assertIn("stealer", names[0])

    def test_REG_D007_git_url_dependency(self):
        d = make({"package.json": pkg(dependencies={"mylib": "github:someone/mylib", "other": "file:../x"})})
        code, r, _ = run(d, make_fake())
        self.assertEqual(code, 1)
        self.assertEqual(sum(1 for f in r["findings"] if f["id"] == "D007"), 2)

    def test_REG_D008_unpinned_is_low(self):
        d = make({"package.json": pkg(dependencies={"left-pad": "*"})})
        code, r, _ = run(d, make_fake(npm={"left-pad": npm_doc()}))
        self.assertEqual(code, 0)
        self.assertIn("D008", ids(r))

    def test_REG_D009_typosquat_name(self):
        d = make({"package.json": pkg(dependencies={"lodsh": "1.0.0", "lodash": "4.17.21"})})
        code, r, _ = run(d, make_fake(npm={"lodsh": npm_doc(), "lodash": npm_doc()}))
        self.assertEqual(code, 1)
        flagged = [f["evidence"] for f in r["findings"] if f["id"] == "D009"]
        self.assertEqual(flagged, ["lodsh"])

    def test_REG_network_failure_exits_three(self):
        def down(url, data=None):
            raise deps.ApiError("network failure", None)
        d = make({"package.json": pkg(dependencies={"left-pad": "1.3.0"})})
        code, r, err = run(d, down)
        self.assertEqual(code, 3)
        self.assertIsNone(r)
        self.assertIn("No dependency check ran", err)

    def test_REG_malformed_manifest_exits_three(self):
        d = make({"package.json": "{not json"})
        code, r, _ = run(d, make_fake())
        self.assertEqual(code, 3)

    def test_REG_zip_input_is_unpacked_and_checked(self):
        d = make({"package.json": pkg(dependencies={"left-pad": "1.3.0"})})
        z = os.path.join(tempfile.mkdtemp(), "skill.zip")
        with zipfile.ZipFile(z, "w") as zf:
            zf.write(os.path.join(d, "package.json"), "skill/package.json")
        code, r, _ = run(z, make_fake())
        self.assertEqual(code, 2)
        self.assertIn("D001", ids(r))

    def test_REG_zip_path_escape_is_refused(self):
        z = os.path.join(tempfile.mkdtemp(), "evil.zip")
        with zipfile.ZipFile(z, "w") as zf:
            zf.writestr("../escape/package.json", pkg(dependencies={"left-pad": "1.3.0"}))
        code, r, err = run(z, make_fake(npm={"left-pad": npm_doc()}))
        self.assertEqual(code, 3)
        self.assertIsNone(r)

    def test_REG_not_a_folder_or_zip_exits_three(self):
        code, r, _ = run(os.path.join(tempfile.mkdtemp(), "missing"), make_fake())
        self.assertEqual(code, 3)


if __name__ == "__main__":
    unittest.main()
