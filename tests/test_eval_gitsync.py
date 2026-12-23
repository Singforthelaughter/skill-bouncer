import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "eval"))
import gitsync  # noqa: E402
import store as S  # noqa: E402

BRANCH = "eval-labels"
FORBIDDEN = {"--force", "-f", "--force-with-lease", "--mirror", "-A", "--all", "."}


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def run(cwd, *args, check=True):
    proc = subprocess.run(["git"] + list(args), cwd=str(cwd), capture_output=True, text=True)
    if check and proc.returncode != 0:
        raise AssertionError("git %s failed: %s" % (" ".join(args), proc.stderr))
    return proc.stdout.strip()


class GitCase(unittest.TestCase):
    template = None

    @classmethod
    def setUpClass(cls):
        cls.template_tmp = tempfile.TemporaryDirectory()
        base = Path(cls.template_tmp.name)
        empty = base / "empty-gitconfig"
        empty.write_text("", encoding="utf-8")
        with mock.patch.dict(os.environ, cls.git_env(base, empty)):
            remote = base / "remote.git"
            run(base, "init", "--bare", str(remote))
            run(remote, "symbolic-ref", "HEAD", "refs/heads/main")
            clone = base / "clone"
            run(base, "clone", str(remote), str(clone))
            run(clone, "checkout", "-B", "main")
            run(clone, "config", "user.name", "Tester")
            run(clone, "config", "user.email", "tester@example.invalid")
            (clone / "eval" / "data" / "labels").mkdir(parents=True)
            (clone / "eval" / "data" / "labels" / ".gitkeep").write_text("", encoding="utf-8")
            (clone / "README.md").write_text("hello\n", encoding="utf-8")
            run(clone, "add", "-A")
            run(clone, "commit", "-m", "init")
            run(clone, "push", "origin", "main")
        cls.template = base

    @classmethod
    def tearDownClass(cls):
        cls.template_tmp.cleanup()

    @staticmethod
    def git_env(base, empty):
        return {
            "GIT_CONFIG_GLOBAL": str(empty), "GIT_CONFIG_NOSYSTEM": "1", "HOME": str(base),
            "USERPROFILE": str(base), "GIT_TERMINAL_PROMPT": "0",
        }

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        empty = self.base / "empty-gitconfig"
        empty.write_text("", encoding="utf-8")
        patcher = mock.patch.dict(os.environ, self.git_env(self.base, empty))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.remote = self.base / "remote.git"
        self.clone = self.base / "clone"
        shutil.copytree(self.template / "remote.git", self.remote)
        shutil.copytree(self.template / "clone", self.clone)
        run(self.clone, "remote", "set-url", "origin", str(self.remote))
        self.clock = Clock()
        self.syncs = []

    def make_clone(self, name, identity=True):
        path = self.base / name
        run(self.base, "clone", str(self.remote), str(path))
        run(path, "checkout", "-B", "main")
        if identity:
            run(path, "config", "user.name", "Tester")
            run(path, "config", "user.email", "tester@example.invalid")
        return path

    def make_sync(self, repo=None, runner=None, **kw):
        sync = gitsync.GitSync(repo or self.clone, BRANCH, "eval/data/labels", clock=self.clock,
                               runner=runner or gitsync.subprocess_runner, **kw)
        self.syncs.append(sync)
        return sync

    def make_store(self, sync, repo=None):
        store = S.Store((repo or self.clone) / "eval" / "data", on_write=sync.notify)
        sync.counts = lambda: (store.stats()["labeled"], store.stats()["total"])
        sync.worktree_lock = store.lock
        return store

    def ready(self, **kw):
        sync = self.make_sync(**kw)
        self.assertTrue(sync.prepare(), sync.message)
        return sync, self.make_store(sync)

    def commits_ahead(self, repo=None):
        return int(run(repo or self.clone, "rev-list", "--count", "main..HEAD"))

    def tearDown(self):
        for sync in self.syncs:
            for argv in sync.history:
                self.assertFalse(FORBIDDEN & set(argv), argv)
                self.assertNotEqual(argv[1:3], ["add", "-A"])


class BranchPolicy(GitCase):
    def test_clean_tree_on_main_switches_to_the_push_branch(self):
        sync, _ = self.ready()
        self.assertEqual(run(self.clone, "rev-parse", "--abbrev-ref", "HEAD"), BRANCH)
        self.assertEqual(sync.status()["state"], "idle")

    def test_REG_refuses_main_and_master_as_push_branch(self):
        for name in ("main", "master"):
            with self.assertRaises(ValueError):
                gitsync.GitSync(self.clone, name)

    def test_REG_dirty_tree_disables_push_with_the_fix_command_and_saving_still_works(self):
        (self.clone / "README.md").write_text("dirty\n", encoding="utf-8")
        sync = self.make_sync()
        self.assertFalse(sync.prepare())
        status = sync.status()
        self.assertEqual(status["state"], "off")
        self.assertIn("working tree not clean", status["message"])
        self.assertIn("git checkout " + BRANCH, status["message"])
        self.assertEqual(run(self.clone, "rev-parse", "--abbrev-ref", "HEAD"), "main")
        store = self.make_store(sync)
        store.upsert("a", "https://a.example/1", "safe")
        self.clock.advance(60)
        sync.tick()
        self.assertEqual(self.commits_ahead(), 0)
        self.assertEqual(len(store.read_all()[0]), 1)
        self.assertEqual(sync.status()["state"], "off")

    def test_failed_switch_leaves_push_off_and_main_untouched(self):
        def runner(argv, cwd, env, timeout):
            if argv[1] == "checkout":
                return 1, "", "error: cannot switch"
            return gitsync.subprocess_runner(argv, cwd, env, timeout)

        sync = self.make_sync(runner=runner)
        self.assertFalse(sync.prepare())
        self.assertEqual(sync.status()["state"], "off")
        self.assertIn("could not switch", sync.status()["message"])

    def test_no_push_mode_never_runs_git(self):
        sync = self.make_sync(push=False)
        self.assertFalse(sync.prepare())
        sync.notify()
        self.clock.advance(100)
        sync.tick()
        self.assertEqual(sync.history, [])
        self.assertEqual(sync.status()["state"], "off")

    def test_existing_remote_branch_is_checked_out_not_recreated(self):
        other = self.make_clone("other")
        run(other, "checkout", "-B", BRANCH)
        (other / "eval" / "data" / "labels" / "x.txt").write_text("x", encoding="utf-8")
        run(other, "add", "-A")
        run(other, "commit", "-m", "labels")
        run(other, "push", "origin", BRANCH)
        sync = self.make_sync()
        self.assertTrue(sync.prepare(), sync.message)
        self.assertNotIn("-B", [a for argv in sync.history for a in argv])
        self.assertTrue((self.clone / "eval" / "data" / "labels" / "x.txt").exists())

    def test_REG_new_branch_starts_from_origin_main_not_a_stale_head(self):
        other = self.make_clone("other")
        (other / "newer.txt").write_text("x", encoding="utf-8")
        run(other, "add", "newer.txt")
        run(other, "commit", "-m", "newer")
        run(other, "push", "origin", "main")
        run(self.clone, "fetch", "origin")
        stale = run(self.clone, "rev-parse", "HEAD")
        sync = self.make_sync()
        self.assertTrue(sync.prepare(), sync.message)
        self.assertEqual(run(self.clone, "rev-parse", BRANCH), run(self.clone, "rev-parse", "origin/main"))
        self.assertNotEqual(run(self.clone, "rev-parse", BRANCH), stale)
        self.assertEqual(sync.status()["warning"], "")

    def test_REG_local_unpushed_commits_are_not_dropped_and_a_warning_is_shown(self):
        run(self.clone, "checkout", "-b", "feature")
        (self.clone / "wip.txt").write_text("wip", encoding="utf-8")
        run(self.clone, "add", "wip.txt")
        run(self.clone, "commit", "-m", "wip")
        head = run(self.clone, "rev-parse", "HEAD")
        sync = self.make_sync()
        self.assertTrue(sync.prepare(), sync.message)
        self.assertEqual(run(self.clone, "rev-parse", BRANCH), head)
        self.assertIn("origin/main", sync.status()["warning"])

    def test_REG_starting_on_the_push_branch_with_a_dirty_tree_disables_push(self):
        run(self.clone, "checkout", "-B", BRANCH)
        (self.clone / "README.md").write_text("dirty-tree", encoding="utf-8")
        sync = self.make_sync()
        self.assertFalse(sync.prepare())
        self.assertEqual(sync.status()["state"], "off")
        self.assertIn("working tree not clean", sync.status()["message"])

    def test_dirty_label_files_alone_do_not_disable_push_on_the_push_branch(self):
        run(self.clone, "checkout", "-B", BRANCH)
        (self.clone / "eval" / "data" / "labels" / ".gitkeep").write_text("changed", encoding="utf-8")
        sync = self.make_sync()
        self.assertTrue(sync.prepare(), sync.message)

    def test_REG_temp_files_are_gitignored(self):
        lines = (Path(__file__).resolve().parent.parent / ".gitignore").read_text(encoding="utf-8").split()
        self.assertIn("eval/data/labels/.tmp-*", lines)

    def test_repo_without_origin_disables_push(self):
        run(self.clone, "remote", "remove", "origin")
        sync = self.make_sync()
        self.assertFalse(sync.prepare())
        self.assertIn("origin", sync.status()["message"])

    def test_REG_sync_refuses_when_the_user_moved_back_to_main(self):
        sync, store = self.ready()
        run(self.clone, "checkout", "main")
        store.upsert("a", "https://a.example/1", "safe")
        self.clock.advance(8)
        sync.tick()
        self.assertEqual(sync.status()["state"], "push_failed")
        self.assertEqual(int(run(self.clone, "rev-list", "--count", "main")), 1)
        self.assertEqual(run(self.remote, "rev-list", "--count", "main"), "1")


class Push(GitCase):
    def test_debounce_collapses_many_writes_into_one_commit(self):
        sync, store = self.ready()
        for n in range(5):
            store.upsert("s%d" % n, "https://a.example/%d" % n, "safe" if n < 3 else None)
            self.clock.advance(2)
            sync.tick()
        self.assertEqual(self.commits_ahead(), 0)
        self.assertEqual(sync.status()["state"], "pending")
        self.clock.advance(5)
        sync.tick()
        self.assertEqual(sync.status()["state"], "pending")
        self.clock.advance(1)
        sync.tick()
        self.assertEqual(self.commits_ahead(), 1)
        self.assertEqual(run(self.clone, "log", "-1", "--format=%s"), "eval: update labels (3/5 labeled)")
        self.assertEqual(run(self.remote, "rev-parse", BRANCH), run(self.clone, "rev-parse", "HEAD"))
        status = sync.status()
        self.assertEqual(status["state"], "pushed")
        self.assertEqual(status["sha"], run(self.clone, "rev-parse", "--short", "HEAD"))

    def test_pending_status_counts_down(self):
        sync, store = self.ready()
        store.upsert("a", "https://a.example/1", "safe")
        self.assertEqual(sync.status()["seconds_left"], 8)
        self.clock.advance(3)
        self.assertEqual(sync.status()["seconds_left"], 5)

    def test_each_batch_commits_only_label_files_and_deletions_are_pushed(self):
        sync, store = self.ready()
        rec = store.upsert("a", "https://a.example/1", "safe")[0]
        self.clock.advance(8)
        sync.tick()
        store.delete(rec["id"])
        self.clock.advance(8)
        sync.tick()
        self.assertEqual(self.commits_ahead(), 2)
        self.assertEqual(run(self.clone, "ls-tree", "-r", "--name-only", "HEAD", "eval/data/labels"), "eval/data/labels/.gitkeep")
        self.assertEqual(run(self.remote, "rev-parse", BRANCH), run(self.clone, "rev-parse", "HEAD"))

    def test_REG_only_label_files_are_staged_and_committed(self):
        sync, store = self.ready()
        (self.clone / "README.md").write_text("stray edit\n", encoding="utf-8")
        (self.clone / "stray.txt").write_text("untracked\n", encoding="utf-8")
        run(self.clone, "add", "README.md")
        rec = store.upsert("a", "https://a.example/1", "safe")[0]
        self.clock.advance(8)
        sync.tick()
        self.assertEqual(sync.status()["state"], "pushed")
        committed = run(self.clone, "show", "--name-only", "--format=", "HEAD").split()
        self.assertEqual(committed, ["eval/data/labels/%s.json" % rec["id"]])
        self.assertIn("README.md", run(self.clone, "status", "--porcelain"))
        self.assertIn("stray.txt", run(self.clone, "status", "--porcelain"))
        remote_files = run(self.remote, "ls-tree", "-r", "--name-only", BRANCH).split()
        self.assertNotIn("stray.txt", remote_files)

    def test_nothing_to_commit_makes_no_commit_and_is_idempotent(self):
        sync, store = self.ready()
        store.upsert("a", "https://a.example/1", "safe")
        self.clock.advance(8)
        sync.tick()
        head = run(self.clone, "rev-parse", "HEAD")
        sync.sync_now()
        sync.tick()
        sync.sync_now()
        sync.tick()
        self.assertEqual(run(self.clone, "rev-parse", "HEAD"), head)
        self.assertEqual(sync.status()["state"], "pushed")

    def test_REG_non_fast_forward_pulls_with_rebase_then_pushes(self):
        sync, store = self.ready()
        store.upsert("a", "https://a.example/1", "safe")
        self.clock.advance(8)
        sync.tick()
        other = self.make_clone("other")
        run(other, "fetch", "origin")
        run(other, "checkout", "-B", BRANCH, "origin/" + BRANCH)
        other_store = S.Store(other / "eval" / "data")
        other_store.upsert("theirs", "https://a.example/2", "unsafe")
        run(other, "add", "eval/data/labels")
        run(other, "commit", "-m", "theirs")
        run(other, "push", "origin", BRANCH)
        store.upsert("mine", "https://a.example/3", "safe")
        self.clock.advance(8)
        sync.tick()
        self.assertEqual(sync.status()["state"], "pushed", sync.status())
        verbs = [argv[1] for argv in sync.history]
        self.assertIn("pull", verbs)
        pull = next(argv for argv in sync.history if argv[1] == "pull")
        self.assertEqual(pull[1:], ["pull", "--rebase", "origin", BRANCH])
        self.assertEqual(run(self.remote, "rev-parse", BRANCH), run(self.clone, "rev-parse", "HEAD"))
        names = run(self.remote, "ls-tree", "-r", "--name-only", BRANCH).split()
        self.assertEqual(len([n for n in names if n.endswith(".json")]), 3)

    def diverge(self, sync, store):
        store.upsert("a", "https://a.example/1", "safe")
        self.clock.advance(8)
        sync.tick()
        other = self.make_clone("other")
        run(other, "fetch", "origin")
        run(other, "checkout", "-B", BRANCH, "origin/" + BRANCH)
        S.Store(other / "eval" / "data").upsert("theirs", "https://a.example/2", "unsafe")
        run(other, "add", "eval/data/labels")
        run(other, "commit", "-m", "theirs")
        run(other, "push", "origin", BRANCH)
        store.upsert("mine", "https://a.example/3", "safe")
        self.clock.advance(8)

    def test_REG_worktree_git_commands_hold_the_store_lock(self):
        held = {}
        holder = {}

        def runner(argv, cwd, env, timeout):
            if argv[1] in ("add", "commit", "pull", "rebase"):
                held.setdefault(argv[1], []).append(holder["store"].lock.locked())
            return gitsync.subprocess_runner(argv, cwd, env, timeout)

        sync = self.make_sync(runner=runner)
        self.assertTrue(sync.prepare(), sync.message)
        store = holder["store"] = self.make_store(sync)
        self.diverge(sync, store)
        sync.tick()
        self.assertEqual(sync.status()["state"], "pushed", sync.status())
        for verb in ("add", "commit", "pull"):
            self.assertTrue(held.get(verb) and all(held[verb]), (verb, held))
        self.assertFalse(holder["store"].lock.locked())

    def test_REG_pull_timeout_still_aborts_the_rebase_and_releases_the_lock(self):
        holder = {}

        def runner(argv, cwd, env, timeout):
            if argv[1] == "pull":
                raise subprocess.TimeoutExpired(argv, timeout)
            return gitsync.subprocess_runner(argv, cwd, env, timeout)

        sync = self.make_sync(runner=runner)
        self.assertTrue(sync.prepare(), sync.message)
        store = self.make_store(sync)
        self.diverge(sync, store)
        sync.tick()
        self.assertEqual(sync.status()["state"], "push_failed")
        self.assertIn("timed out", sync.status()["message"])
        self.assertIn(["git", "rebase", "--abort"], sync.history)
        self.assertFalse(store.lock.locked())

    def test_REG_history_is_capped(self):
        sync = self.make_sync(runner=lambda argv, cwd, env, timeout: (0, "", ""))
        for n in range(250):
            sync._git("status", str(n))
        self.assertEqual(len(sync.history), gitsync.HISTORY_MAX)
        self.assertEqual(sync.history[-1][-1], "249")

    def test_REG_failing_push_reports_sanitised_error_then_recovers_with_backoff(self):
        failing = {"on": True}

        def runner(argv, cwd, env, timeout):
            if argv[1] == "push" and failing["on"]:
                return 1, "", ("fatal: Authentication failed for "
                               "'https://octo:ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789@github.com/o/r.git/'\n"
                               "Authorization: Bearer abcdef0123456789secret\n")
            return gitsync.subprocess_runner(argv, cwd, env, timeout)

        sync, store = self.ready(runner=runner)
        store.upsert("a", "https://a.example/1", "safe")
        self.clock.advance(8)
        sync.tick()
        status = sync.status()
        self.assertEqual(status["state"], "push_failed")
        for secret in ("ghp_", "ABCDEFGHIJ", "octo", "abcdef0123456789secret"):
            self.assertNotIn(secret, status["message"])
        self.assertIn("Authentication failed", status["message"])
        self.assertEqual(status["seconds_left"], 30)
        self.assertEqual(self.commits_ahead(), 1)
        self.clock.advance(29)
        sync.tick()
        self.assertEqual(sync.status()["state"], "push_failed")
        self.clock.advance(1)
        sync.tick()
        self.assertEqual(sync.status()["seconds_left"], 60)
        self.assertEqual(self.commits_ahead(), 1)
        failing["on"] = False
        self.clock.advance(60)
        sync.tick()
        self.assertEqual(sync.status()["state"], "pushed")
        self.assertEqual(self.commits_ahead(), 1)
        self.assertEqual(run(self.remote, "rev-parse", BRANCH), run(self.clone, "rev-parse", "HEAD"))
        self.assertEqual(len(list((self.clone / "eval" / "data" / "labels").glob("*.json"))), 1)

    def test_backoff_is_capped_at_five_minutes(self):
        def runner(argv, cwd, env, timeout):
            if argv[1] == "push":
                return 1, "", "fatal: unable to access remote"
            return gitsync.subprocess_runner(argv, cwd, env, timeout)

        sync, store = self.ready(runner=runner)
        store.upsert("a", "https://a.example/1", "safe")
        waits = []
        self.clock.advance(8)
        for _ in range(8):
            sync.tick()
            waits.append(sync.status()["seconds_left"])
            self.clock.advance(waits[-1])
        self.assertEqual(waits[:4], [30, 60, 120, 240])
        self.assertEqual(max(waits), 300)

    def test_REG_missing_git_identity_is_reported_not_invented(self):
        clone = self.make_clone("noid", identity=False)
        run(clone, "checkout", "-B", BRANCH)
        sync = self.make_sync(repo=clone)
        self.assertTrue(sync.prepare(), sync.message)
        store = self.make_store(sync, clone)
        store.upsert("a", "https://a.example/1", "safe")
        self.clock.advance(8)
        sync.tick()
        status = sync.status()
        self.assertEqual(status["state"], "push_failed")
        self.assertIn("git identity missing", status["message"])
        self.assertEqual(int(run(clone, "rev-list", "--count", "HEAD")), 1)

    def test_timeout_and_missing_git_surface_as_push_failed(self):
        def runner(argv, cwd, env, timeout):
            if argv[1] == "push":
                raise subprocess.TimeoutExpired(argv, timeout)
            return gitsync.subprocess_runner(argv, cwd, env, timeout)

        sync, store = self.ready(runner=runner)
        store.upsert("a", "https://a.example/1", "safe")
        self.clock.advance(8)
        sync.tick()
        self.assertEqual(sync.status()["state"], "push_failed")
        self.assertIn("timed out", sync.status()["message"])

    def test_commands_run_with_argument_lists_in_the_repo_with_prompts_disabled(self):
        seen = []

        def runner(argv, cwd, env, timeout):
            seen.append((argv, cwd, env.get("GIT_TERMINAL_PROMPT"), timeout))
            return gitsync.subprocess_runner(argv, cwd, env, timeout)

        sync, store = self.ready(runner=runner)
        store.upsert("a", "https://a.example/1", "safe")
        self.clock.advance(8)
        sync.tick()
        self.assertTrue(seen)
        for argv, cwd, prompt, timeout in seen:
            self.assertIsInstance(argv, list)
            self.assertEqual((Path(cwd), prompt, timeout), (self.clone, "0", 60))
        adds = [a for a, *_ in seen if a[1] == "add"]
        self.assertEqual(adds, [["git", "add", "--", "eval/data/labels"]])


class Redaction(unittest.TestCase):
    def test_tokens_credentials_and_control_chars_are_removed(self):
        text = "https://u:p@host/x ghp_aaaaaaaaaaaaaaaaaaaaaaaa github_pat_bbbbbbbbbbbbbbbbbbbbbbbb \x1b[31mred\x1b[0m"
        out = gitsync.redact(text)
        for leak in ("u:p", "ghp_", "github_pat_", "\x1b"):
            self.assertNotIn(leak, out)
        self.assertIn("red", out)


if __name__ == "__main__":
    unittest.main()
