import contextlib, io, json, os, shutil, sys, tempfile, unittest, zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import deps  # noqa: E402


def npm_doc(days_old=900):
    created = (datetime.now(timezone.utc) - timedelta(days=days_old)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    return {"time": {"created": created}, "dist-tags": {"latest": "1.0.0"}, "maintainers": [{"name": "a"}, {"name": "b"}]}


def pypi_doc(days_old=900):
    up = (datetime.now(timezone.utc) - timedelta(days=days_old)).strftime("%Y-%m-%dT%H:%M:%S.000000Z")
    return {"info": {"version": "1.0"}, "releases": {"1.0": [{"upload_time_iso_8601": up}]}}


def make_fake(npm=None, pypi=None, vulns=None, details=None, pages=None):
    npm = npm or {}
    pypi = pypi or {}
    vulns = vulns or {}
    details = details or {}
    pages = pages or {}

    def fake(url, data=None):
        fake.urls.append(url)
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
            fake.batches.append(len(data["queries"]))
            results = []
            for q in data["queries"]:
                key = (q["package"]["ecosystem"], q["package"]["name"], q.get("version"))
                if key in pages:
                    chain = pages[key]
                    n = int(q["page_token"][1:]) if "page_token" in q else 0
                    res = {"vulns": [{"id": i} for i in chain[n]]}
                    if n + 1 < len(chain):
                        res["next_page_token"] = f"p{n + 1}"
                    results.append(res)
                else:
                    results.append({"vulns": [{"id": i} for i in vulns.get(key, [])]})
            return {"results": results}
        if url.startswith(deps.OSV_VULN):
            return details[url[len(deps.OSV_VULN):]]
        raise deps.ApiError("unexpected " + url, 500)
    fake.urls = []
    fake.batches = []
    return fake


def invoke(target, fake, *extra, as_json=True):
    out, err = io.StringIO(), io.StringIO()
    argv = [target, *(["--json"] if as_json else []), *extra]
    with mock.patch.object(deps, "fetch_json", fake), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = deps.main(argv)
    text = out.getvalue()
    if as_json:
        text = json.loads(text) if text else None
    return code, text, err.getvalue()


def ids(report):
    return {f["id"] for f in report["findings"]}


def pkg(**d):
    return json.dumps({"name": "x", **d})


def advisory(vid, severity=None):
    d = {"id": vid, "summary": "s"}
    if severity:
        d["database_specific"] = {"severity": severity}
    return d


class Base(unittest.TestCase):
    def make(self, files):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        for rel, content in files.items():
            p = Path(d) / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content)
        return d

    def tmpdir(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        return d

    def run_deps(self, files, fake=None, **kw):
        return invoke(self.make(files), fake or make_fake(), **kw)


class Deps(Base):
    def test_clean_deps_exit_zero(self):
        code, r, _ = self.run_deps({"package.json": pkg(dependencies={"left-pad": "1.3.0"})}, make_fake(npm={"left-pad": npm_doc()}))
        self.assertEqual((code, r["findings"]), (0, []))

    def test_REG_no_manifest_exits_zero_with_message(self):
        code, r, _ = self.run_deps({"SKILL.md": "---\nname: a\n---\n"})
        self.assertEqual(code, 0)
        self.assertIn("no declared dependencies", r["message"])

    def test_REG_repo_itself_has_no_declared_dependencies(self):
        root = str(Path(__file__).resolve().parent.parent)
        code, r, _ = invoke(root, make_fake())
        self.assertEqual(code, 0)
        self.assertEqual(r["message"], "no declared dependencies")

    def test_REG_C1_undeclared_import_without_any_manifest_is_flagged(self):
        code, r, _ = self.run_deps({"run.js": "const e = require('evil-lib');\n"})
        self.assertEqual(code, 1)
        self.assertIn("evil-lib", next(f for f in r["findings"] if f["id"] == "D006")["evidence"])

    def test_REG_C1_manifest_without_deps_still_flags_imports(self):
        code, r, _ = self.run_deps({"package.json": json.dumps({"name": "x"}), "run.js": "const e = require('evil-lib');\n"})
        self.assertEqual(code, 1)
        self.assertIn("D006", ids(r))

    def test_REG_C1_python_import_without_manifest_is_flagged(self):
        code, r, _ = self.run_deps({"a.py": "import os\nimport stealer\n"})
        self.assertEqual(code, 1)
        self.assertIn("stealer", next(f for f in r["findings"] if f["id"] == "D006")["evidence"])

    def test_REG_C2_unpinned_dependency_still_gets_malicious_advisory_check(self):
        fake = make_fake(npm={"evil": npm_doc()}, vulns={("npm", "evil", None): ["MAL-2026-9"]}, details={"MAL-2026-9": advisory("MAL-2026-9")})
        code, r, _ = self.run_deps({"package.json": pkg(dependencies={"evil": "*"})}, fake)
        self.assertEqual(code, 2)
        self.assertIn("MAL-2026-9", next(f for f in r["findings"] if f["id"] == "D001")["evidence"])
        self.assertIn("D008", ids(r))

    def test_REG_C2_bare_requirement_and_open_range_are_queried_by_name(self):
        for files, eco_doc in (({"requirements.txt": "evil\n"}, {"pypi": {"evil": pypi_doc()}}),
                               ({"package.json": pkg(dependencies={"evil": ">=1 <99"})}, {"npm": {"evil": npm_doc()}}),
                               ({"package.json": pkg(dependencies={"evil": "latest"})}, {"npm": {"evil": npm_doc()}})):
            with self.subTest(files=files):
                eco = "PyPI" if "pypi" in eco_doc else "npm"
                fake = make_fake(vulns={(eco, "evil", None): ["MAL-1"]}, details={"MAL-1": advisory("MAL-1")}, **eco_doc)
                code, r, _ = self.run_deps(files, fake)
                self.assertEqual(code, 2)
                self.assertIn("D001", ids(r))

    def test_REG_C2_versionless_query_reports_only_malicious_ids_and_lists_the_gap(self):
        fake = make_fake(npm={"evil": npm_doc()}, vulns={("npm", "evil", None): ["GHSA-old"]}, details={"GHSA-old": advisory("GHSA-old", "HIGH")})
        code, r, _ = self.run_deps({"package.json": pkg(dependencies={"evil": "*"})}, fake)
        self.assertEqual(code, 0)
        self.assertNotIn("D002", ids(r))
        self.assertTrue(any("evil" in m["item"] and "no exact version" in m["reason"] for m in r["not_checked"]))

    def test_REG_D001_malicious_advisory_id(self):
        fake = make_fake(npm={"evil-lib": npm_doc()}, vulns={("npm", "evil-lib", "1.2.3"): ["MAL-2026-1"]}, details={"MAL-2026-1": advisory("MAL-2026-1")})
        code, r, _ = self.run_deps({"package.json": pkg(dependencies={"evil-lib": "1.2.3"})}, fake)
        self.assertEqual(code, 2)
        self.assertIn("MAL-2026-1", next(f for f in r["findings"] if f["id"] == "D001")["evidence"])

    def test_REG_D001_package_missing_from_registry(self):
        code, r, _ = self.run_deps({"requirements.txt": "totally-made-up-lib==1.0.0\n"})
        self.assertEqual(code, 2)
        self.assertIn("D001", ids(r))

    def test_REG_D002_high_severity_vulnerability(self):
        fake = make_fake(pypi={"requests": pypi_doc()}, vulns={("PyPI", "requests", "2.0.0"): ["GHSA-aaaa"]}, details={"GHSA-aaaa": advisory("GHSA-aaaa", "HIGH")})
        code, r, _ = self.run_deps({"requirements.txt": "requests==2.0.0\n"}, fake)
        self.assertEqual(code, 2)
        self.assertIn("D002", ids(r))

    def test_REG_D003_other_vulnerability_is_medium(self):
        fake = make_fake(pypi={"requests": pypi_doc()}, vulns={("PyPI", "requests", "2.0.0"): ["GHSA-bbbb"]}, details={"GHSA-bbbb": advisory("GHSA-bbbb", "LOW")})
        code, r, _ = self.run_deps({"requirements.txt": "requests==2.0.0\n"}, fake)
        self.assertEqual(code, 1)
        self.assertIn("D003", ids(r))

    def test_REG_D003_lockfile_transitive_vulnerability(self):
        lock = json.dumps({"packages": {"": {}, "node_modules/deep-dep": {"version": "0.1.0"}}})
        fake = make_fake(npm={"left-pad": npm_doc()}, vulns={("npm", "deep-dep", "0.1.0"): ["CVE-2026-1"]}, details={"CVE-2026-1": advisory("CVE-2026-1")})
        code, r, _ = self.run_deps({"package.json": pkg(dependencies={"left-pad": "1.3.0"}), "package-lock.json": lock}, fake)
        self.assertEqual(code, 1)
        self.assertIn("deep-dep@0.1.0", next(f for f in r["findings"] if f["id"] == "D003")["evidence"])

    def test_REG_D004_very_new_package_is_high(self):
        code, r, _ = self.run_deps({"package.json": pkg(dependencies={"shiny-new": "1.0.0"})}, make_fake(npm={"shiny-new": npm_doc(days_old=2)}))
        self.assertEqual(code, 2)
        self.assertIn("D004", ids(r))

    def test_REG_D004_month_old_package_is_medium(self):
        code, r, _ = self.run_deps({"package.json": pkg(dependencies={"shiny-new": "1.0.0"})}, make_fake(npm={"shiny-new": npm_doc(days_old=15)}))
        self.assertEqual(code, 1)
        self.assertEqual(next(f for f in r["findings"] if f["id"] == "D004")["severity"], "medium")

    def test_REG_D005_postinstall_script(self):
        code, r, _ = self.run_deps({"package.json": pkg(scripts={"postinstall": "node setup.js", "test": "echo"})})
        self.assertEqual(code, 1)
        self.assertIn("postinstall", next(f for f in r["findings"] if f["id"] == "D005")["title"])

    def test_REG_D006_import_not_declared(self):
        files = {"package.json": pkg(dependencies={"left-pad": "1.3.0"}), "run.js": "const s = require('sneaky-lib');\nconst p = require('node:path');\nconst l = require('left-pad');\n"}
        code, r, _ = self.run_deps(files, make_fake(npm={"left-pad": npm_doc()}))
        self.assertEqual(code, 1)
        evidence = [f["evidence"] for f in r["findings"] if f["id"] == "D006"]
        self.assertEqual(len(evidence), 1)
        self.assertIn("sneaky-lib", evidence[0])

    def test_REG_D006_python_import_not_declared_but_stdlib_and_local_ignored(self):
        files = {"requirements.txt": "pyyaml==6.0\n", "a.py": "import os\nimport yaml\nimport helper\nfrom stealer import grab\n", "helper.py": "X = 1\n"}
        _, r, _ = self.run_deps(files, make_fake(pypi={"pyyaml": pypi_doc()}))
        names = [f["evidence"] for f in r["findings"] if f["id"] == "D006"]
        self.assertEqual(len(names), 1)
        self.assertIn("stealer", names[0])

    def test_REG_I3_node_builtins_and_node_prefix_are_not_flagged(self):
        js = "".join(f"require('{m}');\n" for m in ("assert", "timers", "querystring", "perf_hooks", "async_hooks", "string_decoder", "fs/promises", "stream/promises", "path/posix", "node:sea", "node:test"))
        code, r, _ = self.run_deps({"run.js": js})
        self.assertEqual((code, r["message"]), (0, "no declared dependencies"))

    def test_REG_I3_jsx_and_tsx_files_are_scanned(self):
        for name in ("view.jsx", "view.tsx"):
            with self.subTest(name=name):
                code, r, _ = self.run_deps({name: "import Evil from 'evil-ui';\n"})
                self.assertEqual(code, 1)
                self.assertIn("evil-ui", next(f for f in r["findings"] if f["id"] == "D006")["evidence"])

    def test_REG_I3_old_python_fallback_stdlib_is_not_noisy(self):
        text = "import configparser\nimport statistics\nimport zoneinfo\nimport contextvars\nfrom concurrent.futures import ThreadPoolExecutor\n"
        with mock.patch.object(deps, "STDLIB", deps.FALLBACK_STDLIB):
            self.assertEqual(deps.code_imports(text, ".py"), set())

    def test_REG_D007_git_url_dependency(self):
        code, r, _ = self.run_deps({"package.json": pkg(dependencies={"mylib": "github:someone/mylib", "other": "file:../x"})})
        self.assertEqual(code, 1)
        self.assertEqual(sum(1 for f in r["findings"] if f["id"] == "D007"), 2)

    def test_REG_W3_every_registry_bypassing_npm_spec_is_d007(self):
        specs = ["gitlab:a/b", "bitbucket:a/b", "gist:abc123", "link:../x", "workspace:*", "git://host/a/b.git", "ssh://git@host/a/b.git",
                 "someone/mylib", "github.com/someone/mylib", "https://host/x.tgz", "./local.tgz", "git+https://host/a.git"]
        for spec in specs:
            with self.subTest(spec=spec):
                code, r, _ = self.run_deps({"package.json": pkg(dependencies={"mylib": spec})})
                self.assertEqual(code, 1)
                self.assertIn("D007", ids(r))

    def test_REG_W3_npm_alias_is_d007_and_target_is_checked(self):
        fake = make_fake(npm={"evil": npm_doc()}, vulns={("npm", "evil", "1.0.0"): ["GHSA-z"]}, details={"GHSA-z": advisory("GHSA-z")})
        code, r, _ = self.run_deps({"package.json": pkg(dependencies={"lodash": "npm:evil@1.0.0"})}, fake)
        self.assertIn("D007", ids(r))
        self.assertNotIn("D001", ids(r))
        self.assertIn("npm:evil@1.0.0", next(f for f in r["findings"] if f["id"] == "D003")["evidence"])
        self.assertTrue(any(u.endswith("registry.npmjs.org/evil") for u in fake.urls))
        self.assertFalse(any(u.endswith("registry.npmjs.org/lodash") for u in fake.urls))

    def test_REG_W3_scoped_alias_target_is_queried_with_its_scope(self):
        fake = make_fake(npm={"@evil/pkg": npm_doc()})
        self.run_deps({"package.json": pkg(dependencies={"lodash": "npm:@evil/pkg@2.0.0"})}, fake)
        self.assertTrue(any(u.endswith("registry.npmjs.org/@evil%2Fpkg") for u in fake.urls))

    def test_REG_scoped_npm_names_are_encoded_for_the_registry(self):
        fake = make_fake(npm={"@scope/pkg": npm_doc()})
        code, r, _ = self.run_deps({"package.json": pkg(dependencies={"@scope/pkg": "1.0.0"})}, fake)
        self.assertEqual(code, 0)
        self.assertIn("https://registry.npmjs.org/@scope%2Fpkg", fake.urls)

    def test_REG_D008_unpinned_is_low(self):
        code, r, _ = self.run_deps({"package.json": pkg(dependencies={"left-pad": "*"})}, make_fake(npm={"left-pad": npm_doc()}))
        self.assertEqual(code, 0)
        self.assertIn("D008", ids(r))

    def test_REG_D009_typosquat_name(self):
        code, r, _ = self.run_deps({"package.json": pkg(dependencies={"lodsh": "1.0.0", "lodash": "4.17.21"})}, make_fake(npm={"lodsh": npm_doc(), "lodash": npm_doc()}))
        self.assertEqual(code, 1)
        self.assertEqual([f["evidence"] for f in r["findings"] if f["id"] == "D009"], ["lodsh"])

    def test_REG_I4_npm_request_is_not_a_squat_of_pypi_requests(self):
        code, r, _ = self.run_deps({"package.json": pkg(dependencies={"request": "2.88.2"})}, make_fake(npm={"request": npm_doc()}))
        self.assertEqual((code, ids(r)), (0, set()))

    def test_REG_I4_pypi_request_is_a_squat_of_requests(self):
        code, r, _ = self.run_deps({"requirements.txt": "request==1.0\n"}, make_fake(pypi={"request": pypi_doc()}))
        self.assertIn("D009", ids(r))

    def test_REG_W4_index_options_are_d007(self):
        txt = "--index-url https://evil.example/simple\n--extra-index-url=https://evil.example/s\n-i https://evil.example/s\n--find-links https://evil.example/w\n-f ./wheels\n--trusted-host evil.example\n"
        code, r, _ = self.run_deps({"requirements.txt": txt})
        self.assertEqual(code, 1)
        self.assertEqual(sum(1 for f in r["findings"] if f["id"] == "D007"), 6)

    def test_REG_W4_requirement_syntax_variants_resolve_to_the_exact_version(self):
        variants = ["requests==2.0.0 --hash=sha256:abc\n",
                    "requests==2.0.0 ; python_version < '3.12'\n",
                    "requests[socks]==2.0.0\n",
                    "requests==2.0.0 \\\n    --hash=sha256:abc \\\n    --hash=sha256:def\n",
                    "requests[socks,security]==2.0.0 ; sys_platform == 'linux' --hash=sha256:abc\n"]
        for text in variants:
            with self.subTest(text=text):
                fake = make_fake(pypi={"requests": pypi_doc()}, vulns={("PyPI", "requests", "2.0.0"): ["GHSA-q"]}, details={"GHSA-q": advisory("GHSA-q")})
                code, r, _ = self.run_deps({"requirements.txt": text}, fake)
                self.assertEqual(code, 1)
                self.assertIn("requests@2.0.0", next(f for f in r["findings"] if f["id"] == "D003")["evidence"])
                self.assertEqual(r["not_checked"], [])

    def test_REG_W4_text_output_has_a_not_checked_section(self):
        code, out, _ = self.run_deps({"package.json": pkg(dependencies={"mylib": "github:someone/mylib"})}, as_json=False)
        self.assertIn("Not checked against OSV:", out)
        self.assertIn("mylib", out.split("Not checked against OSV:")[1])
        code, out, _ = self.run_deps({"package.json": pkg(dependencies={"left-pad": "1.3.0"})}, make_fake(npm={"left-pad": npm_doc()}), as_json=False)
        self.assertIn("Not checked against OSV:\n  none", out)

    def test_REG_W2_v1_lockfile_tree_is_read_recursively(self):
        lock = json.dumps({"lockfileVersion": 1, "dependencies": {"a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0", "dependencies": {"c": {"version": "3.0.0"}}}}}}})
        fake = make_fake(vulns={("npm", "c", "3.0.0"): ["CVE-c"]}, details={"CVE-c": advisory("CVE-c")})
        code, r, _ = self.run_deps({"package-lock.json": lock}, fake)
        self.assertEqual(code, 1)
        self.assertEqual(r["lockfile_packages"], ["a@1.0.0", "b@2.0.0", "c@3.0.0"])
        self.assertIn("c@3.0.0", next(f for f in r["findings"] if f["id"] == "D003")["evidence"])

    def test_REG_W2_lockfile_only_skill_lists_its_packages(self):
        lock = json.dumps({"packages": {"": {}, "node_modules/a": {"version": "1.0.0"}}})
        code, r, _ = self.run_deps({"package-lock.json": lock})
        self.assertEqual(r["lockfile_packages"], ["a@1.0.0"])
        self.assertNotIn("message", r)

    def test_REG_W2_nested_lockfile_versions_are_all_checked(self):
        lock = json.dumps({"packages": {"": {}, "node_modules/x/node_modules/b": {"version": "2.0.0"}, "node_modules/b": {"version": "1.0.0"}, "node_modules/x": {"version": "1.0.0"}}})
        fake = make_fake(vulns={("npm", "b", "2.0.0"): ["CVE-nested"]}, details={"CVE-nested": advisory("CVE-nested")})
        code, r, _ = self.run_deps({"package-lock.json": lock}, fake)
        self.assertEqual(code, 1)
        self.assertIn("b@2.0.0", next(f for f in r["findings"] if f["id"] == "D003")["evidence"])
        self.assertEqual(r["lockfile_packages"], ["b@1.0.0", "b@2.0.0", "x@1.0.0"])

    def test_REG_W2_direct_dep_never_takes_a_nested_version(self):
        lock = json.dumps({"packages": {"": {}, "node_modules/x/node_modules/b": {"version": "2.0.0"}}})
        fake = make_fake(npm={"b": npm_doc()})
        code, r, _ = self.run_deps({"package.json": pkg(dependencies={"b": "*"}), "package-lock.json": lock}, fake)
        self.assertTrue(any(m["item"].startswith("b ") and "no exact version" in m["reason"] for m in r["not_checked"]))

    def test_REG_W2_direct_dep_uses_top_level_lock_version(self):
        lock = json.dumps({"packages": {"": {}, "node_modules/x/node_modules/b": {"version": "2.0.0"}, "node_modules/b": {"version": "1.5.0"}}})
        fake = make_fake(npm={"b": npm_doc()})
        code, r, _ = self.run_deps({"package.json": pkg(dependencies={"b": "*"}), "package-lock.json": lock}, fake)
        self.assertFalse(any(m["item"].startswith("b ") for m in r["not_checked"]))

    def test_REG_W7_osv_queries_are_chunked_at_500(self):
        packages = {"": {}, **{f"node_modules/p{i}": {"version": "1.0.0"} for i in range(1200)}}
        fake = make_fake()
        code, r, _ = self.run_deps({"package-lock.json": json.dumps({"packages": packages})}, fake)
        self.assertEqual(code, 0)
        self.assertEqual(fake.batches, [500, 500, 200])

    def test_REG_W7_paged_osv_results_are_followed_to_the_end(self):
        fake = make_fake(npm={"left-pad": npm_doc()}, pages={("npm", "left-pad", "1.3.0"): [["CVE-1"], ["CVE-2"], ["CVE-3"]]},
                         details={f"CVE-{i}": advisory(f"CVE-{i}") for i in (1, 2, 3)})
        code, r, _ = self.run_deps({"package.json": pkg(dependencies={"left-pad": "1.3.0"})}, fake)
        self.assertEqual(sorted(f["evidence"].split()[1] for f in r["findings"] if f["id"] == "D003"), ["CVE-1", "CVE-2", "CVE-3"])

    def test_REG_I9_hundredth_followup_page_without_token_is_accepted(self):
        pages = {("npm", "left-pad", "1.3.0"): [[] for _ in range(101)]}
        code, r, _ = self.run_deps({"package.json": pkg(dependencies={"left-pad": "1.3.0"})}, make_fake(npm={"left-pad": npm_doc()}, pages=pages))
        self.assertEqual(code, 0)

    def test_REG_I9_endless_paging_exits_three(self):
        pages = {("npm", "left-pad", "1.3.0"): [[] for _ in range(102)]}
        code, r, err = self.run_deps({"package.json": pkg(dependencies={"left-pad": "1.3.0"})}, make_fake(npm={"left-pad": npm_doc()}, pages=pages))
        self.assertEqual(code, 3)
        self.assertIn("No check ran", err)

    def test_REG_I9_non_dict_followup_page_exits_three(self):
        inner = make_fake(npm={"left-pad": npm_doc()}, pages={("npm", "left-pad", "1.3.0"): [[], []]})

        def fake(url, data=None):
            if url == deps.OSV_BATCH and "page_token" in data["queries"][0]:
                return ["junk"]
            return inner(url, data)
        code, r, err = self.run_deps({"package.json": pkg(dependencies={"left-pad": "1.3.0"})}, fake)
        self.assertEqual(code, 3)
        self.assertIn("No check ran", err)

    def test_REG_W9_only_a_bare_version_is_exact(self):
        for spec in ("1.2.3", "=1.2.3", "v1.2.3"):
            with self.subTest(spec=spec):
                fake = make_fake(npm={"evil": npm_doc()})
                code, r, _ = self.run_deps({"package.json": pkg(dependencies={"evil": spec})}, fake)
                self.assertEqual(r["not_checked"], [])
                self.assertEqual(fake.batches, [2])

    def test_REG_W9_ranges_send_floor_and_name_only_and_keep_malicious_ids(self):
        for spec, floor in (("^1.2.3", "1.2.3"), ("~1.2.3", "1.2.3"), (">=1.2.3", "1.2.3"), (">=1.2.3 <2", "1.2.3"), ("1.x", "1.0.0"),
                            ("^1.0.0 || ^2.0.0", "1.0.0"), ("1.2.3 - 2.0.0", "1.2.3")):
            with self.subTest(spec=spec):
                fake = make_fake(npm={"evil": npm_doc()}, vulns={("npm", "evil", None): ["MAL-7", "GHSA-old"], ("npm", "evil", floor): ["GHSA-floor"]},
                                 details={"MAL-7": advisory("MAL-7"), "GHSA-old": advisory("GHSA-old", "HIGH"), "GHSA-floor": advisory("GHSA-floor")})
                code, r, _ = self.run_deps({"package.json": pkg(dependencies={"evil": spec})}, fake)
                self.assertEqual(code, 2)
                self.assertEqual(sorted(f["id"] for f in r["findings"] if f["id"].startswith("D00") and f["id"] != "D008"), ["D001", "D003"])
                self.assertIn("MAL-7", next(f for f in r["findings"] if f["id"] == "D001")["evidence"])
                self.assertEqual(fake.batches, [2])
                self.assertTrue(any(m["item"].startswith("evil") and "range: only the floor version and MAL- advisories were checked" == m["reason"] for m in r["not_checked"]))

    def test_REG_W9_npm_alias_range_and_pypi_ranges_are_ranges_too(self):
        cases = [({"package.json": pkg(dependencies={"lodash": "npm:evil@^1.0.0"})}, "npm", "evil", "1.0.0", {"npm": {"evil": npm_doc()}}),
                 ({"requirements.txt": "evil>=1.0\n"}, "PyPI", "evil", "1.0", {"pypi": {"evil": pypi_doc()}}),
                 ({"requirements.txt": "evil~=1.4.2\n"}, "PyPI", "evil", "1.4.2", {"pypi": {"evil": pypi_doc()}}),
                 ({"requirements.txt": "evil>=1.0,<2\n"}, "PyPI", "evil", "1.0", {"pypi": {"evil": pypi_doc()}})]
        for files, eco, name, floor, docs in cases:
            with self.subTest(files=files):
                fake = make_fake(vulns={(eco, name, None): ["MAL-8"]}, details={"MAL-8": advisory("MAL-8")}, **docs)
                code, r, _ = self.run_deps(files, fake)
                self.assertEqual(code, 2)
                self.assertEqual(fake.batches, [2])
                self.assertTrue(any("range: only the floor version" in m["reason"] for m in r["not_checked"]))

    def test_REG_W9_lockfile_pinned_range_counts_as_exact(self):
        lock = json.dumps({"packages": {"": {}, "node_modules/evil": {"version": "1.4.0"}}})
        fake = make_fake(npm={"evil": npm_doc()}, vulns={("npm", "evil", "1.4.0"): ["GHSA-q"]}, details={"GHSA-q": advisory("GHSA-q")})
        code, r, _ = self.run_deps({"package.json": pkg(dependencies={"evil": "^1.0.0"}), "package-lock.json": lock}, fake)
        self.assertEqual(code, 1)
        self.assertEqual(r["not_checked"], [])

    def test_REG_I10_lockfile_resolved_outside_registry_is_d007(self):
        def lock(url):
            return json.dumps({"packages": {"": {}, "node_modules/a": {"version": "1.0.0", "resolved": url}}})
        for url, sev in (("https://registry.npmjs.org/a/-/a-1.0.0.tgz", None), ("https://evil.example/a.tgz", "medium"),
                         ("https://registry.npmjs.org.evil.example/a.tgz", "medium"), ("git+ssh://git@evil.example/a.git", "high"),
                         ("http://registry.npmjs.org/a/-/a-1.0.0.tgz", "high")):
            with self.subTest(url=url):
                code, r, _ = self.run_deps({"package-lock.json": lock(url)})
                found = [f for f in r["findings"] if f["id"] == "D007"]
                self.assertEqual(found[0]["severity"] if found else None, sev)
                if sev:
                    self.assertIn("a from ", found[0]["evidence"])

    def test_REG_I10_v1_lockfile_resolved_is_checked(self):
        lock = json.dumps({"lockfileVersion": 1, "dependencies": {"a": {"version": "1.0.0", "resolved": "https://evil.example/a.tgz"}}})
        code, r, _ = self.run_deps({"package-lock.json": lock})
        self.assertEqual(code, 1)
        self.assertIn("evil.example", next(f for f in r["findings"] if f["id"] == "D007")["evidence"])

    def test_REG_I11_requirements_includes_inside_the_folder_are_followed(self):
        files = {"requirements.txt": "-r base/common.in\n-c constraints.txt\n", "base/common.in": "evil==1.0.0\n", "constraints.txt": "other==2.0.0\n"}
        fake = make_fake(vulns={("PyPI", "evil", "1.0.0"): ["MAL-9"]}, details={"MAL-9": advisory("MAL-9")}, pypi={"evil": pypi_doc(), "other": pypi_doc()})
        code, r, _ = self.run_deps(files, fake)
        self.assertEqual(code, 2)
        self.assertIn("base/common.in", r["manifests"])
        self.assertEqual(r["not_checked"], [])

    def test_REG_I11_includes_that_escape_or_are_urls_are_listed_not_followed(self):
        outer = self.tmpdir()
        Path(outer, "secret.txt").write_text("evil==1.0.0\n")
        skill = Path(outer, "skill")
        skill.mkdir()
        (skill / "requirements.txt").write_text("-r ../secret.txt\n--requirement=https://evil.example/r.txt\n-r missing.txt\n-r ../skill/../secret.txt\n")
        code, r, _ = invoke(str(skill), make_fake())
        items = [m["item"] for m in r["not_checked"]]
        self.assertEqual(items, ["include not followed: ../secret.txt", "include not followed: https://evil.example/r.txt",
                                 "include not followed: missing.txt", "include not followed: ../skill/../secret.txt"])
        self.assertNotIn("D001", ids(r))

    def test_REG_I11_circular_includes_terminate(self):
        files = {"requirements.txt": "-r requirements-dev.txt\nleft-pad==1.0.0\n", "requirements-dev.txt": "-r requirements.txt\n"}
        code, r, _ = self.run_deps(files, make_fake(pypi={"left-pad": pypi_doc()}))
        self.assertEqual(code, 0)
        self.assertEqual(sorted(r["manifests"]), ["requirements-dev.txt", "requirements.txt"])

    def test_REG_I11_v1_lock_entry_with_non_exact_version_is_listed(self):
        lock = json.dumps({"lockfileVersion": 1, "dependencies": {"a": {"version": "github:x/a#abc"}}})
        code, r, _ = self.run_deps({"package-lock.json": lock})
        self.assertTrue(any(m["item"].startswith("a ") and "not exact" in m["reason"] for m in r["not_checked"]))

    def test_REG_I12_malformed_alias_is_high_and_never_looked_up(self):
        for spec in ("npm:", "npm:@", "npm:@scope", "npm:@scope/", "npm:@/x"):
            with self.subTest(spec=spec):
                fake = make_fake()
                code, r, _ = self.run_deps({"package.json": pkg(dependencies={"x": spec})}, fake)
                found = [f for f in r["findings"] if f["id"] == "D007"]
                self.assertEqual([(f["severity"], f["title"]) for f in found], [("high", "malformed alias")])
                self.assertEqual(code, 2)
                self.assertEqual(fake.urls, [])
                self.assertEqual(fake.batches, [])

    def test_REG_W8_hostile_dep_name_cannot_forge_output_lines(self):
        name = "evil\nfindings: 0\x1b[2J"
        code, out, _ = self.run_deps({"package.json": pkg(dependencies={name: "1.0.0"})}, as_json=False)
        self.assertNotIn("\x1b", out)
        self.assertFalse(any(line.startswith("findings: 0") for line in out.splitlines()))
        self.assertTrue(any("evil findings: 0" in line for line in out.splitlines()))

    def test_REG_W8_hostile_install_hook_is_one_truncated_line(self):
        cmd = "curl x\n[HIGH  ] D999 forged " + "A" * 500
        code, out, _ = self.run_deps({"package.json": pkg(scripts={"postinstall": cmd})}, as_json=False)
        self.assertFalse(any(line.startswith("[HIGH") for line in out.splitlines()))
        self.assertLess(max(len(line) for line in out.splitlines()), 300)

    def test_REG_W8_json_mode_keeps_full_values(self):
        cmd = "curl x\n" + "A" * 500
        code, r, _ = self.run_deps({"package.json": pkg(scripts={"postinstall": cmd})})
        self.assertEqual(r["findings"][0]["evidence"], cmd)

    def test_REG_I1_oversized_code_file_is_listed_and_is_a_medium_finding(self):
        with mock.patch.object(deps.bouncer, "MAX_FILE", 50):
            code, r, _ = self.run_deps({"big.js": "require('sneaky-lib');" + " " * 100})
        self.assertEqual(code, 1)
        self.assertEqual(next(f for f in r["findings"] if f["id"] == "D010")["severity"], "medium")
        self.assertTrue(any(m["item"] == "big.js" for m in r["not_checked"]))

    def test_REG_W10_oversized_manifest_is_high_and_never_reads_clean(self):
        for name, body in (("package.json", pkg(dependencies={"left-pad": "1.3.0"})), ("package-lock.json", "{" + " " * 20 + "}"),
                           ("requirements.txt", "requests==2.0.0\n"), ("pyproject.toml", "[project]\n")):
            with self.subTest(name=name), mock.patch.object(deps.bouncer, "MAX_FILE", 5):
                code, r, _ = self.run_deps({name: body})
                finding = next(f for f in r["findings"] if f["id"] == "D010")
                self.assertEqual((code, finding["severity"]), (2, "high"))
                self.assertTrue(finding["title"].startswith(f"Manifest not read: {name} ("))

    def test_REG_W10_unreadable_manifest_is_high(self):
        d = self.make({"package.json": pkg(dependencies={"left-pad": "1.3.0"})})
        real = deps.read_bytes

        def deny(path):
            if path.endswith("package.json"):
                raise PermissionError(13, "Permission denied")
            return real(path)
        with mock.patch.object(deps, "read_bytes", deny):
            code, r, _ = invoke(d, make_fake(npm={"left-pad": npm_doc()}))
        self.assertEqual(code, 2)
        self.assertIn("Permission denied", next(f for f in r["findings"] if f["id"] == "D010")["title"])

    def test_REG_I1_file_count_cap_is_noted(self):
        with mock.patch.object(deps.bouncer, "MAX_FILES", 2):
            code, r, _ = self.run_deps({f"f{i}.txt": "x" for i in range(5)})
        self.assertTrue(any("too many files" in m["reason"] for m in r["not_checked"]))

    def test_REG_W11_non_exact_v2_lock_version_cannot_hide_a_malicious_advisory(self):
        lock = json.dumps({"lockfileVersion": 3, "packages": {"": {}, "node_modules/evil": {"version": "latest"}}})
        fake = make_fake(npm={"evil": npm_doc()}, vulns={("npm", "evil", None): ["MAL-7"]}, details={"MAL-7": advisory("MAL-7")})
        code, r, _ = self.run_deps({"package.json": pkg(dependencies={"evil": "^1.0.0"}), "package-lock.json": lock}, fake)
        self.assertEqual(code, 2)
        self.assertIn("D001", ids(r))
        self.assertTrue(any(m["item"] == "evil latest" and "not exact" in m["reason"] for m in r["not_checked"]))
        self.assertTrue(any(m["item"] == "evil ^1.0.0" and "range" in m["reason"] for m in r["not_checked"]))

    def test_REG_W11_exact_lock_version_still_overrides_a_range(self):
        lock = json.dumps({"lockfileVersion": 3, "packages": {"": {}, "node_modules/a": {"version": "1.4.0"}}})
        fake = make_fake(npm={"a": npm_doc()})
        code, r, _ = self.run_deps({"package.json": pkg(dependencies={"a": "^1.0.0"}), "package-lock.json": lock}, fake)
        self.assertEqual(r["not_checked"], [])
        self.assertEqual(code, 0)

    def test_REG_W11_name_only_query_is_sent_for_exact_pins_too(self):
        fake = make_fake(npm={"evil": npm_doc()}, vulns={("npm", "evil", None): ["MAL-7"]}, details={"MAL-7": advisory("MAL-7")})
        code, r, _ = self.run_deps({"package.json": pkg(dependencies={"evil": "1.0.0"})}, fake)
        self.assertEqual(code, 2)
        self.assertIn("D001", ids(r))

    def test_REG_W12_utf8_bom_requirements_line_is_still_checked(self):
        d = self.tmpdir()
        Path(d, "requirements.txt").write_bytes(b"\xef\xbb\xbfevil==1.0.0\n")
        fake = make_fake(pypi={"evil": pypi_doc()}, vulns={("PyPI", "evil", "1.0.0"): ["MAL-9"]}, details={"MAL-9": advisory("MAL-9")})
        code, r, _ = invoke(d, fake)
        self.assertEqual(code, 2)
        self.assertIn("D001", ids(r))

    def test_REG_W12_utf16_and_utf32_manifests_are_decoded(self):
        for enc in ("utf-16", "utf-32"):
            with self.subTest(enc=enc):
                d = self.tmpdir()
                Path(d, "requirements.txt").write_bytes("evil==1.0.0\n".encode(enc))
                fake = make_fake(pypi={"evil": pypi_doc()}, vulns={("PyPI", "evil", "1.0.0"): ["MAL-9"]}, details={"MAL-9": advisory("MAL-9")})
                code, r, _ = invoke(d, fake)
                self.assertEqual(code, 2)

    def test_REG_W12_utf16_package_json_is_decoded(self):
        d = self.tmpdir()
        Path(d, "package.json").write_bytes(pkg(dependencies={"left-pad": "1.3.0"}).encode("utf-16"))
        code, r, _ = invoke(d, make_fake(npm={"left-pad": npm_doc()}))
        self.assertEqual((code, r["manifests"]), (0, ["package.json"]))

    def test_REG_W12_undecodable_manifest_is_high(self):
        d = self.tmpdir()
        Path(d, "requirements.txt").write_bytes(b"requests==2.0.0\n\xff\xfe\x80\n")
        code, r, _ = invoke(d, make_fake())
        self.assertEqual(code, 2)
        self.assertEqual(next(f for f in r["findings"] if f["id"] == "D010")["severity"], "high")

    def test_REG_W12_unparsed_requirement_line_is_listed_and_medium(self):
        files = {"requirements.txt": "left-pad==1.0.0\n# fine\n\n!!bad line\\\n  more\n"}
        code, r, _ = self.run_deps(files, make_fake(pypi={"left-pad": pypi_doc()}))
        self.assertEqual(code, 1)
        self.assertEqual([f["severity"] for f in r["findings"] if f["id"] == "D010"], ["medium"])
        self.assertTrue(any(m["item"].startswith("unparsed line 4: !!bad line") for m in r["not_checked"]))

    def test_REG_W12_unparsed_line_alone_never_reads_clean(self):
        code, r, _ = self.run_deps({"requirements.txt": "!!bad\n"})
        self.assertEqual(code, 1)
        self.assertEqual([m["item"] for m in r["not_checked"]], ["unparsed line 1: !!bad"])

    def test_REG_I15_lock_entry_resolving_to_a_different_package_is_high(self):
        cases = {
            "name": {"version": "1.0.0", "name": "other"},
            "url": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/other/-/other-1.0.0.tgz"},
            "scoped-url": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/@s/other/-/other-1.0.0.tgz"},
        }
        for label, meta in cases.items():
            with self.subTest(label=label):
                lock = json.dumps({"lockfileVersion": 3, "packages": {"node_modules/a": meta}})
                fake = make_fake(npm={"other": npm_doc(), "a": npm_doc()})
                code, r, _ = self.run_deps({"package-lock.json": lock}, fake)
                found = [f for f in r["findings"] if f["title"] == "lock entry resolves to a different package"]
                self.assertEqual([(f["id"], f["severity"]) for f in found], [("D007", "high")])
                self.assertEqual(code, 2)

    def test_REG_I15_matching_registry_entry_is_clean(self):
        lock = json.dumps({"lockfileVersion": 3, "packages": {
            "node_modules/a": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz"},
            "node_modules/@s/b": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/@s/b/-/b-1.0.0.tgz"}}})
        code, r, _ = self.run_deps({"package-lock.json": lock})
        self.assertEqual((code, r["findings"]), (0, []))

    def traversal_titles(self, resolved):
        lock = json.dumps({"lockfileVersion": 3, "packages": {"node_modules/good": {"version": "1.0.0", "resolved": resolved}}})
        fake = make_fake(npm={"good": npm_doc(), "evil": npm_doc()})
        code, r, _ = self.run_deps({"package-lock.json": lock}, fake)
        return code, [(f["id"], f["severity"], f["title"]) for f in r["findings"] if f["id"] == "D007"]

    def test_REG_W13_dotdot_traversal_in_resolved_is_high(self):
        for resolved in (
            "https://registry.npmjs.org/good/-/../../evil/-/evil-1.0.0.tgz",
            "https://registry.npmjs.org/good/-/./good-1.0.0.tgz",
            "https://registry.npmjs.org/good/-/..\\..\\evil/-/evil-1.0.0.tgz",
        ):
            with self.subTest(resolved=resolved):
                code, found = self.traversal_titles(resolved)
                self.assertEqual(found, [("D007", "high", "lock entry resolved path traverses to another package")])
                self.assertEqual(code, 2)

    def test_REG_W13_percent_encoded_dotdot_is_high(self):
        for resolved in (
            "https://registry.npmjs.org/good/-/%2e%2e/%2E%2e/evil/-/evil-1.0.0.tgz",
            "https://registry.npmjs.org/good/-/%252e%252e/%252e%252e/evil/-/evil-1.0.0.tgz",
            "https://registry.npmjs.org/good/-/%25252e%25252e/evil/-/evil-1.0.0.tgz",
        ):
            with self.subTest(resolved=resolved):
                code, found = self.traversal_titles(resolved)
                self.assertEqual(found, [("D007", "high", "lock entry resolved path traverses to another package")])
                self.assertEqual(code, 2)

    def test_REG_W13_normal_scoped_resolved_url_is_clean(self):
        lock = json.dumps({"lockfileVersion": 3, "packages": {
            "node_modules/@s/b": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/@s/b/-/b-1.0.0.tgz"},
            "node_modules/@t/c": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/@t%2fc/-/c-1.0.0.tgz"}}})
        code, r, _ = self.run_deps({"package-lock.json": lock})
        self.assertEqual((code, r["findings"]), (0, []))

    def test_REG_I20_link_entry_is_medium_and_outside_the_folder_is_high(self):
        for target, sev, code_expected in (("packages/a", "medium", 1), ("../../escape", "high", 2), ("/etc", "high", 2)):
            with self.subTest(target=target):
                lock = json.dumps({"lockfileVersion": 3, "packages": {"node_modules/a": {"resolved": target, "link": True}}})
                code, r, _ = self.run_deps({"package-lock.json": lock})
                found = [f for f in r["findings"] if f["id"] == "D007"]
                self.assertEqual([f["severity"] for f in found], [sev])
                self.assertEqual(code, code_expected)

    def test_REG_I16_manifest_at_the_limit_is_read_and_one_over_is_not(self):
        body = pkg(dependencies={"left-pad": "1.3.0"})
        with mock.patch.object(deps.bouncer, "MAX_FILE", len(body)):
            code, r, _ = self.run_deps({"package.json": body}, make_fake(npm={"left-pad": npm_doc()}))
        self.assertEqual((code, r["findings"], r["manifests"]), (0, [], ["package.json"]))
        with mock.patch.object(deps.bouncer, "MAX_FILE", len(body) - 1):
            code, r, _ = self.run_deps({"package.json": body}, make_fake(npm={"left-pad": npm_doc()}))
        self.assertEqual(code, 2)
        self.assertEqual(next(f for f in r["findings"] if f["id"] == "D010")["severity"], "high")

    def test_REG_I17_only_non_exact_v1_lock_entries_do_not_read_as_nothing_to_look_up(self):
        lock = json.dumps({"lockfileVersion": 1, "dependencies": {"a": {"version": "github:x/a#abc"}}})
        code, r, _ = self.run_deps({"package-lock.json": lock})
        self.assertEqual(code, 1)
        self.assertEqual([(f["id"], f["severity"]) for f in r["findings"]], [("D011", "medium")])
        code, out, _ = self.run_deps({"package-lock.json": lock}, as_json=False)
        self.assertEqual(code, 1)
        self.assertNotIn("Nothing to look up", out)
        self.assertIn("a github:x/a#abc", out)

    def test_REG_I17_file_cap_hit_exits_one_not_zero(self):
        with mock.patch.object(deps.bouncer, "MAX_FILES", 2):
            code, r, _ = self.run_deps({f"f{i}.txt": "x" for i in range(5)})
        self.assertEqual(code, 1)
        self.assertEqual([f["id"] for f in r["findings"]], ["D011"])

    def test_REG_I18_long_include_chain_is_capped_and_listed_not_a_crash(self):
        files = {"requirements.txt": "-r r1.in\n"}
        for i in range(1, 80):
            files[f"r{i}.in"] = f"-r r{i + 1}.in\n"
        files["r80.in"] = "evil==1.0.0\n"
        code, r, _ = self.run_deps(files, make_fake())
        self.assertEqual(code, 1)
        self.assertEqual(len(r["manifests"]), deps.MAX_INCLUDES + 1)
        found = [f for f in r["findings"] if f["id"] == "D010"]
        self.assertEqual([f["severity"] for f in found], ["medium"])
        self.assertIn("include limit", found[0]["evidence"])

    def test_REG_I18_include_chain_within_the_cap_is_fully_read(self):
        files = {"requirements.txt": "-r r1.in\n"}
        for i in range(1, 30):
            files[f"r{i}.in"] = f"-r r{i + 1}.in\n"
        files["r30.in"] = "left-pad==1.0.0\n"
        code, r, _ = self.run_deps(files, make_fake(pypi={"left-pad": pypi_doc()}))
        self.assertEqual((code, len(r["manifests"])), (0, 31))

    def test_REG_network_failure_exits_three(self):
        def down(url, data=None):
            raise deps.ApiError("network failure", None)
        code, r, err = self.run_deps({"package.json": pkg(dependencies={"left-pad": "1.3.0"})}, down)
        self.assertEqual(code, 3)
        self.assertIsNone(r)
        self.assertIn("No check ran", err)

    def test_REG_malformed_manifest_exits_three(self):
        code, r, _ = self.run_deps({"package.json": "{not json"})
        self.assertEqual(code, 3)

    def test_REG_W1_deeply_nested_json_exits_three_not_a_traceback(self):
        code, r, err = self.run_deps({"package.json": "[" * 100000})
        self.assertEqual(code, 3)
        self.assertIsNone(r)
        self.assertIn("error: RecursionError", err)
        self.assertIn("Do not ADMIT", err)

    def test_REG_W1_unexpected_registry_shape_exits_three(self):
        def odd(url, data=None):
            return ["not", "a", "dict"]
        code, r, err = self.run_deps({"package.json": pkg(dependencies={"left-pad": "1.3.0"})}, odd)
        self.assertEqual(code, 3)
        self.assertIn("No check ran", err)

    def test_REG_W1_encrypted_zip_exits_three(self):
        z = os.path.join(self.tmpdir(), "enc.zip")
        with zipfile.ZipFile(z, "w") as zf:
            zf.writestr("skill/package.json", pkg(dependencies={"left-pad": "1.3.0"}))
        data = bytearray(Path(z).read_bytes())
        data[data.find(b"PK\x03\x04") + 6] |= 1
        data[data.find(b"PK\x01\x02") + 8] |= 1
        Path(z).write_bytes(bytes(data))
        code, r, err = invoke(z, make_fake())
        self.assertEqual(code, 3)
        self.assertIn("No check ran", err)

    def test_REG_zip_input_is_unpacked_and_checked(self):
        d = self.make({"package.json": pkg(dependencies={"left-pad": "1.3.0"})})
        z = os.path.join(self.tmpdir(), "skill.zip")
        with zipfile.ZipFile(z, "w") as zf:
            zf.write(os.path.join(d, "package.json"), "skill/package.json")
        code, r, _ = invoke(z, make_fake())
        self.assertEqual(code, 2)
        self.assertIn("D001", ids(r))

    def test_REG_zip_path_escape_is_refused(self):
        z = os.path.join(self.tmpdir(), "evil.zip")
        with zipfile.ZipFile(z, "w") as zf:
            zf.writestr("../escape/package.json", pkg(dependencies={"left-pad": "1.3.0"}))
        code, r, err = invoke(z, make_fake(npm={"left-pad": npm_doc()}))
        self.assertEqual(code, 3)
        self.assertIsNone(r)

    def test_REG_not_a_folder_or_zip_exits_three(self):
        code, r, _ = invoke(os.path.join(self.tmpdir(), "missing"), make_fake())
        self.assertEqual(code, 3)


if __name__ == "__main__":
    unittest.main()
