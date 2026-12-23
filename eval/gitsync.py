import math
import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
from _net import sanitize  # noqa: E402

PROTECTED = ("main", "master")
HISTORY_MAX = 100
BASE_REF = "origin/main"
GIT_TIMEOUT = 60
BACKOFF_FIRST = 30.0
BACKOFF_MAX = 300.0
TICK = 0.5
SECRET_PATTERNS = (
    re.compile(r"(?i)(https?://)[^/\s@]*@"),
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    re.compile(r"(?i)\bauthorization\b\s*[:=]?\s*(?:(?:bearer|basic|token)\s+)?\S+"),
    re.compile(r"(?i)\b(?:bearer|basic)\b\s+\S+"),
    re.compile(r"(?i)\b(?:token|password|passwd|secret)\b\s*[:=]\s*\S+"),
    re.compile(r"(?i)\bx-access-token\S*"),
)


class GitError(Exception):
    pass


def redact(text):
    out = str(text)
    out = SECRET_PATTERNS[0].sub(r"\1***@", out)
    for pattern in SECRET_PATTERNS[1:]:
        out = pattern.sub("***", out)
    return sanitize(out, 300)


def subprocess_runner(argv, cwd, env, timeout):
    proc = subprocess.run(
        argv, cwd=str(cwd), env=env, capture_output=True, timeout=timeout,
        stdin=subprocess.DEVNULL,
    )
    return (
        proc.returncode,
        proc.stdout.decode("utf-8", "replace"),
        proc.stderr.decode("utf-8", "replace"),
    )


def git_user_name(repo, runner=subprocess_runner):
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
    try:
        rc, out, _ = runner(["git", "config", "user.name"], repo, env, GIT_TIMEOUT)
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    return out.strip() or "unknown" if rc == 0 else "unknown"


class GitSync:
    def __init__(self, repo, branch="eval-labels", pathspec="eval/data/labels", counts=None,
                 debounce=8.0, clock=time.monotonic, sleep=time.sleep, wall=time.time,
                 runner=subprocess_runner, push=True):
        if branch in PROTECTED:
            raise ValueError("refusing to push labels to %s" % branch)
        self.repo = Path(repo)
        self.branch = branch
        self.pathspec = pathspec
        self.counts = counts or (lambda: (0, 0))
        self.debounce = debounce
        self.clock, self.sleep, self.wall, self.runner = clock, sleep, wall, runner
        self.history = []
        self.lock = threading.Lock()
        self.worktree_lock = threading.Lock()
        self.warning = ""
        self.enabled = False
        self.message = "auto-push has not been prepared"
        self._want_push = push
        self._state = "idle"
        self._deadline = None
        self._backoff = None
        self._sha = ""
        self._pushed_at = None
        self._error = ""
        self._stop = threading.Event()
        self._thread = None
        if not push:
            self.message = "auto-push off: started with --no-push"

    def _git(self, *args):
        argv = ["git"] + list(args)
        self.history.append(argv)
        del self.history[:-HISTORY_MAX]
        env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
        try:
            return self.runner(argv, self.repo, env, GIT_TIMEOUT)
        except subprocess.TimeoutExpired:
            raise GitError("git %s timed out after %ds" % (args[0], GIT_TIMEOUT))
        except OSError as exc:
            raise GitError("could not run git: %s" % redact(exc))

    def _off(self, message):
        self.enabled = False
        self.message = message
        self._state = "idle"
        return False

    def prepare(self):
        if not self._want_push:
            return self._off("auto-push off: started with --no-push")
        try:
            return self._prepare()
        except GitError as exc:
            return self._off("auto-push off: %s" % exc)

    def _prepare(self):
        rc, _, _ = self._git("rev-parse", "--show-toplevel")
        if rc != 0:
            return self._off("auto-push off: not inside a git repository")
        rc, _, _ = self._git("remote", "get-url", "origin")
        if rc != 0:
            return self._off("auto-push off: no remote named origin (git remote add origin <url>)")
        rc, current, _ = self._git("rev-parse", "--abbrev-ref", "HEAD")
        current = current.strip() if rc == 0 else ""
        if current != self.branch:
            fix = (
                "commit or stash your changes, then run: git checkout %s "
                "(or git checkout -B %s if it does not exist yet), then restart this server"
                % (self.branch, self.branch)
            )
            rc, dirty, _ = self._git("status", "--porcelain")
            if rc != 0 or dirty.strip():
                return self._off("auto-push off: working tree not clean / not on %s. Fix: %s" % (self.branch, fix))
            if not self._switch():
                return self._off("auto-push off: could not switch to %s. Fix: %s" % (self.branch, fix))
        else:
            rc, dirty, _ = self._git("status", "--porcelain", "--untracked-files=no", "--", ":(exclude)" + self.pathspec)
            if rc != 0 or dirty.strip():
                return self._off(
                    "auto-push off: working tree not clean outside %s. Fix: commit or stash your changes, "
                    "then restart this server" % self.pathspec
                )
        self.enabled = True
        self.message = ""
        return True

    def _switch(self):
        rc, _, _ = self._git("rev-parse", "--verify", "--quiet", "refs/heads/" + self.branch)
        local = rc == 0
        rc, _, _ = self._git("ls-remote", "--exit-code", "--heads", "origin", self.branch)
        if rc == 0:
            remote = True
        elif rc == 2:
            remote = False
        else:
            rc, _, _ = self._git("rev-parse", "--verify", "--quiet", "refs/remotes/origin/" + self.branch)
            remote = rc == 0
        if local:
            rc, _, _ = self._git("checkout", self.branch)
        elif remote:
            self._git("fetch", "origin", self.branch)
            rc, _, _ = self._git("checkout", self.branch)
        else:
            rc = self._create_branch()
        return rc == 0

    def _create_branch(self):
        rc, _, _ = self._git("rev-parse", "--verify", "--quiet", "refs/remotes/" + BASE_REF)
        if rc != 0:
            self.warning = "%s not found: the new %s branch starts from the current HEAD" % (BASE_REF, self.branch)
        else:
            rc, out, _ = self._git("rev-list", "--count", BASE_REF + "..HEAD")
            if rc == 0 and out.strip() == "0":
                rc, _, _ = self._git("checkout", "-B", self.branch, "--no-track", BASE_REF)
                return rc
            self.warning = (
                "%s was created from the current HEAD, which has commits that are not in %s; "
                "they will be pushed to %s" % (self.branch, BASE_REF, self.branch)
            )
        rc, _, _ = self._git("checkout", "-B", self.branch)
        return rc

    def notify(self):
        with self.lock:
            if self.enabled:
                self._deadline = self.clock() + self.debounce

    def sync_now(self):
        with self.lock:
            if self.enabled:
                self._deadline = self.clock()
        return self.status()

    def status(self):
        with self.lock:
            now = self.clock()
            base = {"branch": self.branch, "message": "", "seconds_left": 0, "sha": self._sha,
                    "pushed_at": self._pushed_at, "warning": self.warning}
            if not self.enabled:
                base.update(state="off", message=self.message)
            elif self._state == "pushing":
                base.update(state="pushing")
            elif self._state == "push_failed":
                left = max(int(round(self._deadline - now)), 0) if self._deadline is not None else 0
                base.update(state="push_failed", message=self._error, seconds_left=left)
            elif self._deadline is not None:
                base.update(state="pending", seconds_left=int(math.ceil(max(self._deadline - now, 0))))
            else:
                base.update(state=self._state)
            return base

    def tick(self):
        with self.lock:
            due = (
                self.enabled and self._state != "pushing" and self._deadline is not None
                and self.clock() >= self._deadline
            )
            if due:
                self._state = "pushing"
                self._deadline = None
        if due:
            self._run()
        return due

    def _run(self):
        try:
            sha = self._sync_once()
        except GitError as exc:
            with self.lock:
                self._state = "push_failed"
                self._error = redact(exc)
                self._backoff = BACKOFF_FIRST if self._backoff is None else min(self._backoff * 2, BACKOFF_MAX)
                retry = self.clock() + self._backoff
                self._deadline = retry if self._deadline is None else min(self._deadline, retry)
            return
        with self.lock:
            self._state = "pushed"
            self._sha = sha
            self._pushed_at = self.wall()
            self._backoff = None
            self._error = ""

    def _need(self, *args):
        rc, out, err = self._git(*args)
        if rc != 0:
            raise GitError("git %s failed: %s" % (args[0], redact(err or out)))
        return out

    def _sync_once(self):
        current = self._need("rev-parse", "--abbrev-ref", "HEAD").strip()
        if current != self.branch or current in PROTECTED:
            raise GitError("current branch is %s, not %s; refusing to commit or push" % (current, self.branch))
        labeled, total = self.counts()
        with self.worktree_lock:
            self._need("add", "--", self.pathspec)
            rc, _, _ = self._git("diff", "--cached", "--quiet", "--", self.pathspec)
            if rc == 1:
                self._check_identity()
                self._need("commit", "-m", "eval: update labels (%d/%d labeled)" % (labeled, total), "--", self.pathspec)
            elif rc != 0:
                raise GitError("git diff failed with exit code %d" % rc)
        rc, out, err = self._git("push", "origin", self.branch)
        if rc != 0:
            low = (out + err).lower()
            if "rejected" in low and ("non-fast-forward" in low or "fetch first" in low):
                with self.worktree_lock:
                    rc = 1
                    try:
                        rc, out, err = self._git("pull", "--rebase", "origin", self.branch)
                    finally:
                        if rc != 0:
                            try:
                                self._git("rebase", "--abort")
                            except GitError:
                                pass
                if rc != 0:
                    raise GitError("git pull --rebase failed: %s" % redact(err or out))
                rc, out, err = self._git("push", "origin", self.branch)
            if rc != 0:
                raise GitError("git push failed: %s" % redact(err or out))
        return self._need("rev-parse", "--short", "HEAD").strip()

    def _check_identity(self):
        for key in ("user.name", "user.email"):
            rc, out, _ = self._git("config", key)
            if rc != 0 or not out.strip():
                raise GitError(
                    "git identity missing: run git config user.name \"Your Name\" and "
                    "git config user.email you@example.com"
                )

    def start(self):
        if self._thread is not None or not self.enabled:
            return
        self._thread = threading.Thread(target=self._loop, name="gitsync", daemon=True)
        self._thread.start()

    def _loop(self):
        while not self._stop.is_set():
            try:
                self.tick()
            except Exception as exc:
                with self.lock:
                    self._state = "push_failed"
                    self._error = redact(exc)
            self.sleep(TICK)

    def stop(self, flush=True):
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=GIT_TIMEOUT + 5)
        if flush and self.enabled:
            with self.lock:
                pending = self._deadline is not None
                if pending:
                    self._state = "pushing"
                    self._deadline = None
            if pending:
                self._run()
