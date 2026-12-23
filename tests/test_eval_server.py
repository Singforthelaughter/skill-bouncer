import csv
import http.client
import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "eval"))
import gitsync  # noqa: E402
import server  # noqa: E402
import store  # noqa: E402

INDEX = ROOT / "eval" / "static" / "index.html"


class ServerCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.data = Path(self.tmp.name) / "data"
        sync = gitsync.GitSync(ROOT, push=False)
        self.app = server.App(self.data, sync, "tester")
        self.httpd = server.create_server(self.app, 0)
        self.port = self.httpd.server_address[1]
        thread = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        thread.start()
        self.addCleanup(self.stop)

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    def call(self, method, path, body=None, headers=None, host=None, client=True):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        hdrs = {"Host": host or "127.0.0.1:%d" % self.port}
        if client and method in ("POST", "DELETE"):
            hdrs["X-Eval-Client"] = "1"
        hdrs.update(headers or {})
        if isinstance(body, (dict, list)):
            body = json.dumps(body)
        if isinstance(body, str):
            body = body.encode("utf-8")
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, dict(resp.getheaders()), data

    def json(self, *args, **kw):
        status, headers, data = self.call(*args, **kw)
        return status, json.loads(data.decode("utf-8")), headers

    def add(self, n, label=None, **extra):
        body = {"name": "skill %d" % n, "source_url": "https://github.com/o/r%d" % n, "label": label}
        body.update(extra)
        return self.json("POST", "/api/labels", body)

    def label_files(self):
        return sorted((self.data / "labels").glob("*.json"))


class Crud(ServerCase):
    def test_add_label_list_delete_roundtrip(self):
        status, res, _ = self.add(1)
        self.assertEqual(status, 200)
        self.assertTrue(res["created"])
        label_id = res["label"]["id"]
        status, res, _ = self.json("POST", "/api/labels", {
            "name": "skill 1", "source_url": "https://github.com/o/r1", "label": "safe", "edit": True})
        self.assertEqual((status, res["label"]["label"], res["label"]["labeled_by"]), (200, "safe", "tester"))
        status, snap, _ = self.json("GET", "/api/labels")
        self.assertEqual(status, 200)
        self.assertEqual([r["id"] for r in snap["labels"]], [label_id])
        self.assertEqual((snap["stats"]["safe"], snap["stats"]["total"]), (1, 1))
        self.assertEqual(snap["push_enabled"], False)
        self.assertEqual(snap["sync"]["state"], "off")
        self.assertRegex(snap["data_dir_id"], r"^[0-9a-f]{12}$")
        status, res, _ = self.json("DELETE", "/api/labels/" + label_id)
        self.assertEqual((status, res["deleted"]), (200, True))
        self.assertEqual(self.json("GET", "/api/labels")[1]["labels"], [])
        self.assertEqual(self.json("DELETE", "/api/labels/" + label_id)[1]["deleted"], False)

    def test_adding_an_existing_url_is_flagged_duplicate_and_does_not_add_a_file(self):
        self.add(1)
        status, res, _ = self.add(1, "unsafe")
        self.assertEqual((status, res["duplicate"], res["created"]), (200, True, False))
        self.assertEqual(res["label"]["label"], None)
        self.assertEqual(len(self.label_files()), 1)

    def test_REG_duplicate_add_form_never_overwrites_an_existing_record(self):
        self.add(1, "unsafe", notes="why", evidence_url="https://e.example/x")
        before = self.label_files()[0].read_bytes()
        status, res, _ = self.add(1, None, name="blank form", notes="", evidence_url="", edit=False)
        self.assertEqual((status, res["duplicate"]), (200, True))
        self.assertEqual((res["label"]["label"], res["label"]["notes"], res["label"]["name"]), ("unsafe", "why", "skill 1"))
        self.assertEqual(self.label_files()[0].read_bytes(), before)
        status, res, _ = self.add(1, "safe", edit=True)
        self.assertEqual((res["duplicate"], res["label"]["label"]), (False, "safe"))

    def test_REG_listing_carries_the_delete_tombstones(self):
        _, res, _ = self.add(1, "safe")
        label_id = res["label"]["id"]
        self.assertEqual(self.json("GET", "/api/labels")[1]["deleted"], [])
        self.json("DELETE", "/api/labels/" + label_id)
        self.assertEqual(self.json("GET", "/api/labels")[1]["deleted"], [label_id])
        self.add(1, "safe")
        self.assertEqual(self.json("GET", "/api/labels")[1]["deleted"], [])

    def test_validation_error_is_json_with_field(self):
        status, res, _ = self.json("POST", "/api/labels", {"name": "x", "source_url": "ftp://x.example/a"})
        self.assertEqual(status, 400)
        self.assertEqual(res["field"], "source_url")
        self.assertIn("http", res["error"])

    def test_import_endpoint(self):
        status, res, _ = self.json("POST", "/api/import", "a | https://a.example/1 | safe\nbroken\n",
                                   headers={"Content-Type": "text/plain"})
        self.assertEqual((status, res["added"], len(res["errors"])), (200, 1, 1))
        self.assertEqual(len(self.label_files()), 1)

    def test_REG_write_before_success(self):
        seen = {}
        original = self.app.save_one

        def spy(body):
            result = original(body)
            seen["files"] = len(self.label_files())
            return result

        self.app.save_one = spy
        status, res, _ = self.add(1, "safe")
        self.assertEqual(status, 200)
        self.assertEqual(seen["files"], 1)
        path = self.data / "labels" / (res["label"]["id"] + ".json")
        self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["label"], "safe")
        self.assertIn("saved_at", res)

    def test_corrupt_files_are_reported_in_the_listing(self):
        self.add(1)
        (self.data / "labels" / "ffffffffffff.json").write_text("{oops", encoding="utf-8")
        status, snap, _ = self.json("GET", "/api/labels")
        self.assertEqual(status, 200)
        self.assertEqual(len(snap["labels"]), 1)
        self.assertEqual(snap["corrupt"][0]["file"], "ffffffffffff.json")

    def test_responses_are_not_cached_and_json_errors_for_unknown_routes(self):
        _, headers, _ = self.call("GET", "/api/labels")
        self.assertEqual(headers["Cache-Control"], "no-store")
        status, body, headers = self.json("GET", "/nope")
        self.assertEqual((status, headers["Cache-Control"]), (404, "no-store"))
        self.assertIn("error", body)
        self.assertEqual(self.json("PUT", "/api/labels", {}, client=False)[0], 405)

    def test_sync_endpoints(self):
        status, res, _ = self.json("GET", "/api/sync")
        self.assertEqual((status, res["state"]), (200, "off"))
        status, res, _ = self.json("POST", "/api/sync/now", "")
        self.assertEqual((status, res["state"]), (200, "off"))


class Security(ServerCase):
    def test_REG_host_header_rebinding_is_rejected_everywhere(self):
        for host in ("evil.example", "evil.example:%d" % self.port, "127.0.0.1", "127.0.0.1:1", "localhost"):
            for method, path in (("GET", "/"), ("GET", "/api/labels"), ("GET", "/api/export.csv")):
                status, _, _ = self.call(method, path, host=host)
                self.assertEqual(status, 403, (host, path))
        self.assertEqual(self.call("GET", "/api/labels", host="localhost:%d" % self.port)[0], 200)
        self.assertEqual(self.call("GET", "/api/labels")[0], 200)

    def test_REG_csrf_posts_and_deletes_need_the_client_header(self):
        body = {"name": "x", "source_url": "https://a.example/x"}
        self.assertEqual(self.call("POST", "/api/labels", body, client=False)[0], 403)
        self.assertEqual(self.call("POST", "/api/import", "a | https://a.example/x |", client=False)[0], 403)
        self.assertEqual(self.call("POST", "/api/sync/now", "", client=False)[0], 403)
        self.assertEqual(self.call("DELETE", "/api/labels/abcdefabcdef", client=False)[0], 403)
        self.assertEqual(self.label_files(), [])

    def test_REG_cross_origin_post_is_rejected_even_with_the_header(self):
        status, _, _ = self.call("POST", "/api/labels", {"name": "x", "source_url": "https://a.example/x"},
                                 headers={"Origin": "http://evil.example"})
        self.assertEqual(status, 403)
        self.assertEqual(self.label_files(), [])

    def test_body_limit(self):
        big = "a | https://a.example/%s | safe" % ("x" * (server.MAX_BODY + 10))
        status, res, _ = self.json("POST", "/api/import", big)
        self.assertEqual(status, 413)
        self.assertIn("error", res)
        self.assertEqual(self.label_files(), [])

    def test_REG_refused_requests_drain_the_body_and_close(self):
        big = "a | https://a.example/%s | safe" % ("x" * (server.MAX_BODY + 10))
        for i in range(30):
            status, res, headers = self.json("POST", "/api/import", big)
            self.assertEqual(status, 413, i)
            self.assertEqual(headers.get("Connection"), "close")
        payload = "x" * 200000
        for kw in ({"host": "evil.example"}, {"client": False}, {"headers": {"Origin": "http://evil.example"}}):
            status, _, headers = self.json("POST", "/api/import", payload, **kw)
            self.assertEqual(status, 403, kw)
            self.assertEqual(headers.get("Connection"), "close")
        status, _, headers = self.json("POST", "/api/nope", payload)
        self.assertEqual(status, 404)
        self.assertEqual(headers.get("Connection"), "close")
        self.assertEqual(self.label_files(), [])

    def test_body_just_under_limit_is_read(self):
        status, _, _ = self.json("POST", "/api/import", "# " + "x" * (server.MAX_BODY - 100))
        self.assertEqual(status, 200)

    def test_missing_content_length_is_refused(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.putrequest("POST", "/api/labels", skip_host=True)
        conn.putheader("Host", "127.0.0.1:%d" % self.port)
        conn.putheader("X-Eval-Client", "1")
        conn.endheaders()
        self.assertEqual(conn.getresponse().status, 411)
        conn.close()

    def test_strict_json(self):
        for raw in ("{bad", "[1]", '"s"', '{"name": NaN}', "\xff", ""):
            status, res, _ = self.json("POST", "/api/labels", raw)
            self.assertEqual(status, 400, raw)
            self.assertIn("error", res)

    def test_REG_traversal_ids_are_rejected_and_nothing_outside_is_deleted(self):
        victim = Path(self.tmp.name) / "victim.json"
        victim.write_text("keep", encoding="utf-8")
        for bad in ("..%2F..%2Fvictim", "../../victim", "ABCDEFABCDEF", "abcdefabcde", "abcdefabcdefa", "abcdefabcdeg", "%2e%2e"):
            status, res, _ = self.json("DELETE", "/api/labels/" + bad)
            self.assertIn(status, (400, 404), bad)
            self.assertIn("error", res)
        self.assertEqual(victim.read_text(encoding="utf-8"), "keep")

    def test_server_binds_loopback_only(self):
        self.assertEqual(self.httpd.server_address[0], "127.0.0.1")


class Exports(ServerCase):
    def test_REG_csv_escapes_and_neutralises_formulas(self):
        nasty = 'He said "hi", ok\nsecond line'
        self.add(1, "safe", name="=HYPERLINK(\"http://x\")", notes=nasty)
        self.add(2, "unsafe", name="+cmd", notes="-1+1")
        self.add(3, None, name="@SUM(A1)", notes="plain")
        status, headers, data = self.call("GET", "/api/export.csv")
        self.assertEqual(status, 200)
        self.assertTrue(headers["Content-Type"].startswith("text/csv"))
        rows = list(csv.reader(io.StringIO(data.decode("utf-8"), newline="")))
        self.assertEqual(rows[0][:3], ["id", "name", "source_url"])
        by_url = {r[2]: r for r in rows[1:]}
        first = by_url["https://github.com/o/r1"]
        self.assertEqual(first[1], "'=HYPERLINK(\"http://x\")")
        self.assertEqual(first[5], nasty)
        self.assertEqual(by_url["https://github.com/o/r2"][1], "'+cmd")
        self.assertEqual(by_url["https://github.com/o/r2"][5], "'-1+1")
        self.assertEqual(by_url["https://github.com/o/r3"][1], "'@SUM(A1)")
        for row in rows[1:]:
            for cell in row:
                self.assertNotRegex(cell, r"^[=+\-@]")

    def test_json_export_roundtrips_the_records(self):
        self.add(1, "safe")
        status, _, data = self.call("GET", "/api/export.json")
        self.assertEqual(status, 200)
        labels = json.loads(data.decode("utf-8"))["labels"]
        self.assertEqual([r["source_url"] for r in labels], ["https://github.com/o/r1"])


def script_of(html):
    return re.search(r"<script>(.*)</script>", html, re.S).group(1)


class Page(ServerCase):
    def html(self):
        status, headers, data = self.call("GET", "/")
        self.assertEqual(status, 200)
        self.assertTrue(headers["Content-Type"].startswith("text/html"))
        self.served = data
        return data.decode("utf-8")

    def test_served_page_is_the_index_file(self):
        self.html()
        self.assertEqual(self.served, INDEX.read_bytes())

    def test_page_makes_no_external_references(self):
        html = self.html()
        self.assertNotIn("http://", html)
        self.assertNotIn("https://", html)
        self.assertNotRegex(html, r"""(?i)(src|href|action)\s*=\s*["']?\s*(//|[a-z]+:)""")
        self.assertNotRegex(html, r"(?i)@import|url\(\s*[\"']?(https?:)?//")
        self.assertNotRegex(html, r"(?i)<(link|img|iframe|object|embed)\b")
        self.assertNotRegex(html, r"(?i)<script[^>]*\bsrc=")

    def test_REG_xss_script_never_writes_user_text_as_markup(self):
        js = script_of(self.html())
        for banned in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "srcdoc"):
            self.assertNotIn(banned, js, banned)

    def test_REG_xss_hostile_names_round_trip_as_plain_data(self):
        payload = '<img src=x onerror=alert(1)>"\'`'
        status, res, _ = self.add(1, "safe", name=payload, notes="<script>1</script>")
        self.assertEqual(status, 200)
        snap = self.json("GET", "/api/labels")[1]
        self.assertEqual(snap["labels"][0]["name"], payload)

    def test_script_has_valid_syntax(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "ui.js"
            target.write_text(script_of(self.html()), encoding="utf-8")
            proc = subprocess.run([node, "--check", str(target)], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def run_js(self, call, data):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        js = script_of(self.html())
        parts = []
        for name in ("stamp", "payloadOf", "dropFromMirror", "planRecovery"):
            match = re.search(r"^  function %s\(.*?^  \}\r?\n" % name, js, re.S | re.M)
            self.assertIsNotNone(match, name)
            parts.append(match.group(0))
        program = "\n".join(parts) + "\nconst d = JSON.parse(process.argv[1]);\nconsole.log(JSON.stringify(%s));" % call
        proc = subprocess.run([node, "-e", program, json.dumps(data)], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout)

    @staticmethod
    def rec(rid, url, **kw):
        base = {"id": rid, "source_url": url, "name": "n", "label": None, "notes": "", "evidence_url": "",
                "added_at": "2030-01-01T00:00:00Z", "labeled_at": None, "updated_at": "2030-01-01T00:00:00Z"}
        base.update(kw)
        return base

    def test_REG_js_delete_clears_pending_and_mirror_entries(self):
        r = self.rec("aaaaaaaaaaaa", "https://a.example/1")
        mirror = {"labels": {r["id"]: r}, "pending": {r["id"]: dict(r, base=""), "new:https://a.example/1": dict(r, base=""),
                                                      "keep": dict(r, source_url="https://b.example/2")}}
        out = self.run_js("(dropFromMirror(d.m, d.r), d.m)", {"m": mirror, "r": r})
        self.assertEqual(out["labels"], {})
        self.assertEqual(list(out["pending"]), ["keep"])

    def test_REG_js_recovery_skips_tombstoned_and_does_not_resurrect_deleted_rows(self):
        r = self.rec("aaaaaaaaaaaa", "https://a.example/1", label="safe", labeled_at="2030-01-02T00:00:00Z")
        mirror = {"labels": {r["id"]: r}, "pending": {r["id"]: dict(r, base="")}}
        jobs = self.run_js("planRecovery([], d.deleted, d.m)", {"deleted": [r["id"]], "m": mirror})
        self.assertEqual(jobs, [])
        jobs = self.run_js("planRecovery([], [], d.m)", {"m": mirror})
        self.assertEqual([j["key"] for j in jobs], [r["id"]])

    def test_REG_js_stale_mirror_never_undoes_a_newer_server_record(self):
        old = self.rec("aaaaaaaaaaaa", "https://a.example/1", label="safe", labeled_at="2030-01-02T00:00:00Z",
                       updated_at="2030-01-02T00:00:00Z")
        cleared = dict(old, label=None, labeled_at=None, updated_at="2030-01-03T00:00:00Z")
        mirror = {"labels": {old["id"]: old}, "pending": {}}
        self.assertEqual(self.run_js("planRecovery(d.s, [], d.m)", {"s": [cleared], "m": mirror}), [])
        mirror = {"labels": {}, "pending": {old["id"]: dict(old, base="2030-01-02T00:00:00Z")}}
        self.assertEqual(self.run_js("planRecovery(d.s, [], d.m)", {"s": [cleared], "m": mirror}), [])
        mirror["pending"][old["id"]]["base"] = "2030-01-03T00:00:00Z"
        jobs = self.run_js("planRecovery(d.s, [], d.m)", {"s": [cleared], "m": mirror})
        self.assertEqual([j["key"] for j in jobs], [old["id"]])
        self.assertEqual(self.run_js("stamp(d)", dict(old, updated_at="2030-02-01T00:00:00Z")), "2030-02-01T00:00:00Z")

    def test_security_headers(self):
        _, headers, _ = self.call("GET", "/")
        self.assertIn("default-src 'none'", headers["Content-Security-Policy"])
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")


class Cli(unittest.TestCase):
    def test_help_exits_zero(self):
        proc = subprocess.run([sys.executable, str(ROOT / "eval" / "server.py"), "--help"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        for flag in ("--port", "--open", "--no-push", "--push-branch", "--data"):
            self.assertIn(flag, proc.stdout)

    def test_pushing_to_main_is_refused(self):
        proc = subprocess.run([sys.executable, str(ROOT / "eval" / "server.py"), "--push-branch", "main"],
                              capture_output=True, text=True)
        self.assertNotEqual(proc.returncode, 0)

    def test_cloud_synced_data_dir_shows_a_banner_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "OneDrive" / "data"
            app = server.App(data, gitsync.GitSync(ROOT, push=False))
            self.assertIn("OneDrive".lower(), app.cloud_warning.lower())
            self.assertEqual(app.snapshot()["cloud_warning"], app.cloud_warning)


if __name__ == "__main__":
    unittest.main()
