import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "eval"))
import store as S  # noqa: E402


class StoreCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.store = S.Store(self.root)

    def add(self, n, label=None, **kw):
        return self.store.upsert("skill %d" % n, "https://github.com/o/r%d" % n, label, **kw)[0]

    def files(self):
        return sorted(p.name for p in (self.root / "labels").iterdir())


class Urls(unittest.TestCase):
    def test_variants_of_one_url_share_an_id(self):
        variants = [
            "https://github.com/Owner/repo",
            "HTTPS://GitHub.com/Owner/repo/",
            "https://www.github.com/Owner/repo.git",
            "https://github.com/Owner/repo#readme",
            "  https://github.com/Owner/repo.git/  ",
        ]
        self.assertEqual(len({S.make_id(v) for v in variants}), 1)

    def test_different_paths_or_queries_stay_distinct(self):
        self.assertNotEqual(S.make_id("https://github.com/a/b"), S.make_id("https://github.com/a/c"))
        self.assertNotEqual(S.make_id("https://x.example/p?v=1"), S.make_id("https://x.example/p?v=2"))
        self.assertNotEqual(S.make_id("https://github.com/A/b"), S.make_id("https://github.com/a/b"))

    def test_id_matches_the_documented_pattern(self):
        self.assertRegex(S.make_id("https://github.com/a/b"), S.ID_RE.pattern)

    def test_non_http_schemes_are_rejected_with_a_clear_message(self):
        for bad in ("ftp://x.example/a", "javascript:alert(1)", "file:///etc/passwd", "git@github.com:a/b.git", "github.com/a/b", ""):
            with self.assertRaises(S.ValidationError) as ctx:
                S.normalise_url(bad)
            self.assertTrue(str(ctx.exception))

    def test_credentials_in_urls_are_rejected(self):
        with self.assertRaises(S.ValidationError):
            S.normalise_url("https://user:pw@github.com/a/b")


class Upsert(StoreCase):
    def test_url_variants_collapse_into_one_file(self):
        self.store.upsert("a", "https://github.com/o/r", None)
        _, created = self.store.upsert("a2", "https://www.GitHub.com/o/r.git/", "safe")
        self.assertFalse(created)
        records, _ = self.store.read_all()
        self.assertEqual(len(records), 1)
        self.assertEqual((records[0]["name"], records[0]["label"]), ("a", None))
        self.assertEqual(self.store.duplicates_blocked, 1)
        rec, _ = self.store.upsert("a2", "https://www.GitHub.com/o/r.git/", "safe", edit=True)
        self.assertEqual((rec["name"], rec["label"]), ("a2", "safe"))
        self.assertEqual(len(self.store.read_all()[0]), 1)

    def test_REG_duplicate_add_keeps_label_notes_and_evidence_and_writes_nothing(self):
        first = self.add(1, "unsafe", notes="keep me", evidence_url="https://e.example/x", labeled_by="boon")
        path = self.root / "labels" / (first["id"] + ".json")
        before = path.read_bytes()
        rec, created = self.store.upsert("other name", "https://www.github.com/o/r1/", None)
        self.assertFalse(created)
        self.assertEqual(rec, first)
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(self.store.duplicates_blocked, 1)

    def test_record_has_the_documented_fields(self):
        rec = self.add(1, "unsafe", evidence_url="https://e.example/x", notes="n", labeled_by="boon")
        self.assertEqual(
            sorted(rec), ["added_at", "evidence_url", "id", "label", "labeled_at", "labeled_by", "name", "notes", "source_url", "updated_at", "version"])
        self.assertEqual((rec["version"], rec["labeled_by"]), (1, "boon"))
        self.assertRegex(rec["labeled_at"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")

    def test_REG_updated_at_is_server_set_on_every_write_including_clear(self):
        times = iter(["2030-01-01T00:00:01Z", "2030-01-01T00:00:02Z", "2030-01-01T00:00:03Z", "2030-01-01T00:00:04Z"])
        original = S.now_iso
        S.now_iso = lambda: next(times)
        try:
            first = self.add(1, "safe")
            noted, _ = self.store.upsert("skill 1", "https://github.com/o/r1", "safe", notes="n", edit=True)
            cleared, _ = self.store.upsert("skill 1", "https://github.com/o/r1", None, notes="n", edit=True)
        finally:
            S.now_iso = original
        self.assertEqual(first["updated_at"], "2030-01-01T00:00:01Z")
        self.assertEqual(noted["updated_at"], "2030-01-01T00:00:02Z")
        self.assertEqual((cleared["label"], cleared["labeled_at"], cleared["updated_at"]), (None, None, "2030-01-01T00:00:03Z"))
        self.assertEqual(self.store.read_all()[0][0]["updated_at"], "2030-01-01T00:00:03Z")

    def test_REG_record_without_updated_at_is_read_with_added_at(self):
        rec = self.add(1, "safe")
        legacy = {k: v for k, v in rec.items() if k != "updated_at"}
        (self.root / "labels" / (rec["id"] + ".json")).write_bytes(S.serialise(legacy))
        records, corrupt = self.store.read_all()
        self.assertEqual(corrupt, [])
        self.assertEqual(records[0]["updated_at"], rec["added_at"])

    def test_REG_deleted_ids_are_tombstoned_persisted_and_cleared_by_re_adding(self):
        rec = self.add(1, "safe")
        self.assertEqual(self.store.deleted_ids(), [])
        self.store.delete(rec["id"])
        self.assertEqual(self.store.deleted_ids(), [rec["id"]])
        self.assertEqual(json.loads((self.root / "deleted.json").read_text(encoding="utf-8")), [rec["id"]])
        self.assertEqual(S.Store(self.root).deleted_ids(), [rec["id"]])
        self.assertEqual([n for n in self.root.iterdir() if n.name.startswith(S.TMP_PREFIX)], [])
        self.add(1, "safe")
        self.assertEqual(self.store.deleted_ids(), [])
        self.assertEqual(json.loads((self.root / "deleted.json").read_text(encoding="utf-8")), [])

    def test_REG_import_of_a_deleted_url_clears_its_tombstone(self):
        rec = self.add(1, "safe")
        self.store.delete(rec["id"])
        self.store.import_lines("skill 1 | https://github.com/o/r1 | safe")
        self.assertEqual(self.store.deleted_ids(), [])

    def test_unlabeled_has_null_label_and_labeled_at(self):
        rec = self.add(1)
        self.assertEqual((rec["label"], rec["labeled_at"]), (None, None))

    def test_resaving_identical_input_is_byte_stable(self):
        self.add(1, "safe", notes="x")
        before = (self.root / "labels" / (S.make_id("https://github.com/o/r1") + ".json")).read_bytes()
        self.store.upsert("skill 1", "https://github.com/o/r1", "safe", notes="x", edit=True)
        after = (self.root / "labels" / (S.make_id("https://github.com/o/r1") + ".json")).read_bytes()
        self.assertEqual(before, after)

    def test_file_format_sorted_keys_indent_2_trailing_newline(self):
        rec = self.add(1, "safe")
        raw = (self.root / "labels" / (rec["id"] + ".json")).read_text(encoding="utf-8")
        self.assertTrue(raw.endswith("}\n"))
        self.assertEqual(raw, json.dumps(json.loads(raw), sort_keys=True, indent=2, ensure_ascii=False) + "\n")

    def test_changing_label_updates_labeled_at_and_clearing_nulls_it(self):
        self.add(1, "safe")
        rec, _ = self.store.upsert("skill 1", "https://github.com/o/r1", None, edit=True)
        self.assertEqual((rec["label"], rec["labeled_at"]), (None, None))

    def test_added_at_survives_updates(self):
        first = self.add(1)
        again, _ = self.store.upsert("renamed", "https://github.com/o/r1", "safe", edit=True)
        self.assertEqual(first["added_at"], again["added_at"])

    def test_validation_errors(self):
        cases = [
            dict(name="", source_url="https://a.example/x"),
            dict(name="x" * 121, source_url="https://a.example/x"),
            dict(name="ok", source_url="not a url"),
            dict(name="ok", source_url="https://a.example/x", label="maybe"),
            dict(name="ok", source_url="https://a.example/x", notes="n" * 2001),
            dict(name="ok", source_url="https://a.example/x", evidence_url="javascript:1"),
            dict(name=5, source_url="https://a.example/x"),
        ]
        for case in cases:
            with self.assertRaises(S.ValidationError, msg=str(case)):
                self.store.upsert(**case)
        self.assertEqual(self.store.read_all()[0], [])

    def test_boundary_lengths_are_accepted(self):
        self.store.upsert("n" * 120, "https://a.example/x", None, notes="n" * 2000)
        self.assertEqual(len(self.store.read_all()[0]), 1)

    def test_REG_atomic_write_leaves_no_temp_file_and_cleans_stale_ones(self):
        self.add(1, "safe")
        self.assertTrue(all(not n.startswith(".tmp") for n in self.files()))
        stale = self.root / "labels" / (S.TMP_PREFIX + "crashed")
        stale.write_bytes(b"{partial")
        S.Store(self.root)
        self.assertFalse(stale.exists())

    def test_REG_failed_write_keeps_the_previous_file_intact(self):
        rec = self.add(1, "safe")
        path = self.root / "labels" / (rec["id"] + ".json")
        before = path.read_bytes()
        original = S.os.replace

        def boom(*a):
            raise OSError("disk full")

        S.os.replace = boom
        try:
            with self.assertRaises(OSError):
                self.store.upsert("skill 1", "https://github.com/o/r1", "unsafe", edit=True)
        finally:
            S.os.replace = original
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual([n for n in self.files() if n.startswith(".tmp")], [])

    def test_delete_is_idempotent_and_validates_the_id(self):
        rec = self.add(1)
        self.assertTrue(self.store.delete(rec["id"]))
        self.assertFalse(self.store.delete(rec["id"]))
        with self.assertRaises(S.ValidationError):
            self.store.delete("../../etc/passwd")

    def test_on_write_fires_for_each_mutation(self):
        calls = []
        store = S.Store(self.root / "other", on_write=lambda: calls.append(1))
        rec = store.upsert("a", "https://a.example/x", None)[0]
        store.import_lines("b | https://b.example/x | safe")
        store.delete(rec["id"])
        self.assertEqual(len(calls), 3)


class Import(StoreCase):
    def test_pipes_tabs_and_commas(self):
        result = self.store.import_lines(
            "a | https://a.example/1 | safe\n"
            "b\thttps://a.example/2\tunsafe\n"
            "c, with comma,https://a.example/3,safe\n"
            "d | https://a.example/4 |\n"
        )
        self.assertEqual((result["added"], result["updated"], result["errors"]), (4, 0, []))
        by_name = {r["name"]: r for r in self.store.read_all()[0]}
        self.assertEqual(by_name["a"]["label"], "safe")
        self.assertEqual(by_name["b"]["label"], "unsafe")
        self.assertEqual(by_name["c, with comma"]["label"], "safe")
        self.assertIsNone(by_name["d"]["label"])

    def test_bad_lines_are_reported_with_line_numbers_and_good_lines_still_import(self):
        result = self.store.import_lines(
            "good | https://a.example/1 | safe\n"
            "no url here\n"
            "bad | ftp://a.example/2 | safe\n"
            "bad label | https://a.example/3 | dangerous\n"
            " | https://a.example/4 | safe\n"
            "\n# comment\n"
        )
        self.assertEqual(result["added"], 1)
        self.assertEqual(result["skipped"], 2)
        self.assertEqual([e[0] for e in result["errors"]], [2, 3, 4, 5])
        self.assertTrue(all(e[1] for e in result["errors"]))

    def test_reimport_updates_instead_of_duplicating_and_blank_label_keeps_existing(self):
        self.store.import_lines("a | https://a.example/1 | safe")
        result = self.store.import_lines("a renamed | https://www.a.example/1/ |")
        self.assertEqual((result["added"], result["updated"]), (0, 1))
        records = self.store.read_all()[0]
        self.assertEqual((len(records), records[0]["name"], records[0]["label"]), (1, "a renamed", "safe"))

    def test_import_keeps_existing_notes(self):
        self.store.upsert("a", "https://a.example/1", "safe", notes="keep me")
        self.store.import_lines("a | https://a.example/1 | unsafe")
        rec = self.store.read_all()[0][0]
        self.assertEqual((rec["notes"], rec["label"]), ("keep me", "unsafe"))


class Corrupt(StoreCase):
    def plant(self, name, content):
        (self.root / "labels" / name).write_bytes(content)

    def test_REG_corrupt_files_are_skipped_copied_once_and_reported(self):
        good = self.add(1, "safe")
        self.plant("aaaaaaaaaaaa.json", b"{not json")
        self.plant("bbbbbbbbbbbb.json", json.dumps({"id": "bbbbbbbbbbbb"}).encode())
        self.plant("cccccccccccc.json", b"\xff\xfe\x00bad")
        records, corrupt = self.store.read_all()
        self.assertEqual([r["id"] for r in records], [good["id"]])
        self.assertEqual(sorted(c["file"] for c in corrupt), ["aaaaaaaaaaaa.json", "bbbbbbbbbbbb.json", "cccccccccccc.json"])
        copies = sorted(p.name for p in (self.root / "corrupt").iterdir())
        self.assertEqual(len(copies), 3)
        self.store.read_all()
        self.assertEqual(len(list((self.root / "corrupt").iterdir())), 3)
        self.assertTrue((self.root / "labels" / "aaaaaaaaaaaa.json").exists())

    def test_REG_valid_json_with_wrong_id_is_corrupt(self):
        rec = self.add(1, "safe")
        src = self.root / "labels" / (rec["id"] + ".json")
        self.plant("123456789abc.json", src.read_bytes())
        records, corrupt = self.store.read_all()
        self.assertEqual(len(records), 1)
        self.assertEqual([c["file"] for c in corrupt], ["123456789abc.json"])

    def test_REG_inconsistent_label_and_timestamp_is_corrupt(self):
        rec = self.add(1, "safe")
        bad = dict(rec, labeled_at=None)
        self.plant(rec["id"] + ".json", S.serialise(bad))
        self.assertEqual(self.store.read_all()[0], [])
        self.assertEqual(len(self.store.read_all()[1]), 1)

    def test_reader_never_raises_on_deep_or_odd_json(self):
        self.plant("dddddddddddd.json", b"[" * 100000)
        self.plant("eeeeeeeeeeee.json", b"")
        self.assertEqual(len(self.store.read_all()[1]), 2)


class Stats(StoreCase):
    def seed(self, safe, unsafe, unlabeled=0):
        n = 0
        for label, count in (("safe", safe), ("unsafe", unsafe), (None, unlabeled)):
            for _ in range(count):
                n += 1
                self.add(n, label)

    def test_counts_and_remaining(self):
        self.seed(3, 2, 4)
        s = self.store.stats()
        self.assertEqual((s["total"], s["labeled"], s["unlabeled"], s["safe"], s["unsafe"]), (9, 5, 4, 3, 2))
        self.assertEqual((s["target"], s["remaining_to_target"]), (100, 95))

    def test_remaining_never_negative(self):
        self.seed(60, 50)
        self.assertEqual(self.store.stats()["remaining_to_target"], 0)

    def test_balance_warning_needs_20_labels_and_a_class_under_30_percent(self):
        self.seed(19, 0)
        self.assertFalse(self.store.stats()["balance_warning"])

    def test_balance_warning_fires_when_skewed(self):
        self.seed(15, 5)
        self.assertTrue(self.store.stats()["balance_warning"])

    def test_balance_ok_at_exactly_30_percent(self):
        self.seed(14, 6)
        self.assertFalse(self.store.stats()["balance_warning"])

    def test_balance_ok_when_even(self):
        self.seed(12, 12)
        self.assertFalse(self.store.stats()["balance_warning"])

    def test_duplicates_blocked_counts_repeat_adds_not_edits(self):
        self.add(1)
        self.store.upsert("x", "https://github.com/o/r1", None)
        self.store.upsert("x", "https://github.com/o/r1", "safe", edit=True)
        self.assertEqual(self.store.stats()["duplicates_blocked"], 1)


class CloudWarning(unittest.TestCase):
    def test_sync_client_paths_warn_case_insensitively(self):
        for path in ("C:/Users/b/OneDrive/code", "/Users/b/iCloud Drive/x", "D:/dropbox/x", "G:/My Drive/Google Drive/x"):
            self.assertTrue(S.cloud_sync_warning(path), path)

    def test_plain_paths_do_not(self):
        self.assertIsNone(S.cloud_sync_warning("C:/Users/b/code/skill-bouncer"))


if __name__ == "__main__":
    unittest.main()
