#!/usr/bin/env python3
"""skill-bouncer dependency check: are a skill's libraries real and free of known vulnerabilities? Standard library only.

Usage:  python scripts/deps.py <skill-folder-or-zip> [--json]
Exit:   0 = no medium or high findings (or no declared dependencies and no third-party imports)
        1 = medium findings: review each one
        2 = high findings: REJECT unless a human clears each finding
        3 = bad usage, unreadable target or manifest, a network failure, or any unexpected error
            (no check ran; never ADMIT on exit 3)

Reads manifests as text. It NEVER executes, imports or installs anything from the candidate.
Queries OSV.dev, the npm registry and PyPI. Every declared library goes to OSV by name, so MAL- ids surface
even without an exact version. The "Not checked against OSV" section lists what was skipped and why.
A silent OSV is not proof: search the web for each library too.
"""
import argparse, json, os, re, shutil, sys, tempfile, urllib.parse, zipfile
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _net  # noqa: E402
import bouncer  # noqa: E402
from _net import ApiError, sanitize  # noqa: E402,F401

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"
OSV_CHUNK = 500
OSV_MAX_PAGES = 100
SEV = {"low": 0, "medium": 1, "high": 2}
SKIP_DIRS = {"node_modules", ".git", "__pycache__"}
CODE_EXT = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".py"}
INSTALL_HOOKS = ("preinstall", "install", "postinstall")
POPULAR = {
    "npm": ("react", "lodash", "express", "axios", "chalk", "request", "typescript", "webpack", "vite", "zod", "commander", "moment", "debug"),
    "PyPI": ("requests", "numpy", "pandas", "urllib3", "flask", "django", "pyyaml", "colorama", "setuptools", "boto3", "pillow"),
}
NODE_BUILTINS = set("""assert async_hooks buffer child_process cluster console constants crypto dgram diagnostics_channel dns domain events
fs http http2 https inspector module net os path perf_hooks process punycode querystring readline repl stream string_decoder sys
timers tls trace_events tty url util v8 vm wasi worker_threads zlib""".split())
PY_ALIASES = {"yaml": "pyyaml", "pil": "pillow", "cv2": "opencv-python", "bs4": "beautifulsoup4", "sklearn": "scikit-learn", "dateutil": "python-dateutil"}
FALLBACK_STDLIB = set("""__future__ _thread abc aifc argparse array ast asynchat asyncio asyncore atexit audioop base64 bdb binascii binhex bisect
builtins bz2 cProfile calendar cgi cgitb chunk cmath cmd code codecs codeop collections colorsys compileall concurrent configparser
contextlib contextvars copy copyreg crypt csv ctypes curses dataclasses datetime dbm decimal difflib dis distutils doctest email
encodings ensurepip enum errno faulthandler fcntl filecmp fileinput fnmatch formatter fractions ftplib functools gc genericpath getopt
getpass gettext glob graphlib grp gzip hashlib heapq hmac html http idlelib imaplib imghdr imp importlib inspect io ipaddress itertools
json keyword lib2to3 linecache locale logging lzma mailbox mailcap marshal math mimetypes mmap modulefinder msilib msvcrt
multiprocessing netrc nis nntplib nt ntpath nturl2path numbers opcode operator optparse os ossaudiodev parser pathlib pdb pickle
pickletools pipes pkgutil platform plistlib poplib posix posixpath pprint profile pstats pty pwd py_compile pyclbr pydoc pydoc_data
pyexpat queue quopri random re readline reprlib resource rlcompleter runpy sched secrets select selectors shelve shlex shutil signal
site smtpd smtplib sndhdr socket socketserver spwd sqlite3 sre_compile sre_constants sre_parse ssl stat statistics string stringprep
struct subprocess sunau symbol symtable sys sysconfig syslog tabnanny tarfile telnetlib tempfile termios textwrap this threading time
timeit tkinter token tokenize trace traceback tracemalloc tty turtle turtledemo types typing unicodedata unittest urllib uu uuid venv
warnings wave weakref webbrowser winreg winsound wsgiref xdrlib xml xmlrpc zipapp zipfile zipimport zlib zoneinfo""".split())
STDLIB = set(getattr(sys, "stdlib_module_names", FALLBACK_STDLIB))


def fetch_json(url, data=None):
    return _net.fetch_json(url, data)


def norm_py(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def edit_distance_one(a, b):
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        return sum(x != y for x, y in zip(a, b)) == 1
    short, long_ = (a, b) if len(a) < len(b) else (b, a)
    return any(long_[:i] + long_[i + 1:] == short for i in range(len(long_)))


def add_dep(deps, eco, name, spec, file, kind="dependencies"):
    deps.append({"eco": eco, "name": name, "spec": spec, "file": file, "kind": kind})


def parse_package_json(text, file, deps, hooks):
    try:
        data = json.loads(text)
    except ValueError as e:
        raise ValueError(f"{file} is not valid JSON: {e}")
    if not isinstance(data, dict):
        raise ValueError(f"{file} is not a JSON object")
    for kind in ("dependencies", "devDependencies", "optionalDependencies"):
        section = data.get(kind) or {}
        if not isinstance(section, dict):
            raise ValueError(f"{file}: {kind} is not an object")
        for name, spec in section.items():
            add_dep(deps, "npm", name, str(spec), file, kind)
    scripts = data.get("scripts") or {}
    if isinstance(scripts, dict):
        for h in INSTALL_HOOKS:
            if h in scripts:
                hooks.append({"file": file, "hook": h, "command": str(scripts[h])})


NPM_EXACT = re.compile(r"^[\^~=v]*(\d+\.\d+\.\d+[\w.+-]*)$")
PY_EXACT = re.compile(r"^===?(\d[\w.+!-]*)$")
NPM_BYPASS = re.compile(
    r"^(git\+|git://|git@|ssh://|github:|gitlab:|bitbucket:|gist:|link:|workspace:|file:|https?:|\.{0,2}/|~/|github\.com/)"
    r"|\.(tgz|tar\.gz)$|^[\w.-]+/[\w.-]+(#.*)?$")
PY_BYPASS = re.compile(r"^(git\+|git://|git@|ssh://|github:|https?:|file:|\.{0,2}/)")


def new_lock():
    return {"all": set(), "top": {}}


def lock_version(meta):
    version = str(meta.get("version") or "")
    if version.startswith("npm:"):
        rest = version[4:]
        i = rest.rfind("@")
        return (rest[:i], rest[i + 1:]) if i > 0 else (rest, "")
    return None, version


def parse_lock(text, file, lock):
    try:
        data = json.loads(text)
    except ValueError as e:
        raise ValueError(f"{file} is not valid JSON: {e}")
    if not isinstance(data, dict):
        return
    packages = data.get("packages")
    if isinstance(packages, dict):
        for key, meta in packages.items():
            if not key or not isinstance(meta, dict) or "node_modules/" not in key or not meta.get("version"):
                continue
            path_name = key.rsplit("node_modules/", 1)[1]
            version = str(meta["version"])
            lock["all"].add((str(meta.get("name") or path_name), version))
            if key == "node_modules/" + path_name:
                lock["top"][path_name] = version
        return
    stack = [(data.get("dependencies"), True)]
    while stack:
        tree, top = stack.pop()
        if not isinstance(tree, dict):
            continue
        for name, meta in tree.items():
            if not isinstance(meta, dict):
                continue
            real, version = lock_version(meta)
            if NPM_EXACT.match(version):
                lock["all"].add((real or name, version))
                if top:
                    lock["top"][name] = version
            stack.append((meta.get("dependencies"), False))


OPTION_LINE = re.compile(r"^(--(index-url|extra-index-url|find-links|trusted-host)\b|-[if])")
PER_REQ_OPTION = re.compile(r"\s+--[A-Za-z][\w-]*(?:[=\s]\S+)?")


def logical_lines(text):
    buf = ""
    for raw in text.splitlines():
        if raw.rstrip().endswith("\\"):
            buf += raw.rstrip()[:-1] + " "
            continue
        yield buf + raw
        buf = ""
    if buf.strip():
        yield buf


def parse_requirement(line, file, deps):
    line = line.split(" #")[0].strip()
    if not line or line.startswith("#"):
        return
    if OPTION_LINE.match(line):
        add_dep(deps, "PyPI", line, line, file, "index-option")
        return
    if line.startswith(("-e ", "--editable ")):
        line = line.split(None, 1)[1]
    elif line.startswith("-"):
        return
    if PY_BYPASS.match(line) or line.startswith("."):
        add_dep(deps, "PyPI", line, line, file)
        return
    line = line.split(";")[0].strip()
    line = PER_REQ_OPTION.sub("", line).strip()
    m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(.*)$", line)
    if not m:
        return
    name, rest = m.group(1), m.group(2).strip()
    if rest.startswith("@"):
        add_dep(deps, "PyPI", name, rest[1:].strip(), file)
        return
    add_dep(deps, "PyPI", name, rest.replace(" ", ""), file)


def parse_pyproject(text, file, deps):
    entries = []
    if sys.version_info >= (3, 11):
        import tomllib
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError as e:
            raise ValueError(f"{file} is not valid TOML: {e}")
        project = data.get("project") or {}
        entries += project.get("dependencies") or []
        for group in (project.get("optional-dependencies") or {}).values():
            entries += group
    else:
        for block in re.findall(r"dependencies\s*=\s*\[(.*?)\]", text, re.S):
            entries += re.findall(r"""["']([^"']+)["']""", block)
    for e in entries:
        parse_requirement(str(e), file, deps)


def list_files(root):
    files, over = [], False
    for dp, dns, fns in os.walk(root):
        dns[:] = sorted(d for d in dns if d not in SKIP_DIRS)
        for fn in sorted(fns):
            full = os.path.join(dp, fn)
            if os.path.islink(full):
                continue
            if len(files) >= bouncer.MAX_FILES:
                return files, True
            files.append((full, os.path.relpath(full, root).replace(os.sep, "/")))
    return files, over


def read_text(path):
    with open(path, "rb") as f:
        return f.read().decode("utf-8", "replace")


JS_IMPORT = [
    re.compile(r"""require\(\s*['"]([^'"]+)['"]\s*\)"""),
    re.compile(r"""(?:^|[;\s])import\s+(?:[^'"\n;]*?\sfrom\s+)?['"]([^'"]+)['"]"""),
    re.compile(r"""import\(\s*['"]([^'"]+)['"]\s*\)"""),
    re.compile(r"""export\s+[^'"\n;]*?\sfrom\s+['"]([^'"]+)['"]"""),
]
PY_FROM = re.compile(r"^\s*from\s+([A-Za-z_][\w.]*)\s+import\b", re.M)
PY_IMPORT = re.compile(r"^\s*import\s+(.+)$", re.M)
PY_ITEM = re.compile(r"^([A-Za-z_][\w.]*)(?:\s+as\s+\w+)?$")


def js_package(spec):
    if spec.startswith((".", "/", "node:")):
        return None
    parts = spec.split("/")
    name = "/".join(parts[:2]) if spec.startswith("@") else parts[0]
    return None if name in NODE_BUILTINS else name


def code_imports(text, ext):
    found = set()
    if ext == ".py":
        for m in PY_FROM.finditer(text):
            found.add(m.group(1).split(".")[0])
        for m in PY_IMPORT.finditer(text):
            for item in m.group(1).split(","):
                pm = PY_ITEM.match(item.strip())
                if pm:
                    found.add(pm.group(1).split(".")[0])
        return {("PyPI", n) for n in found if n not in STDLIB}
    for rx in JS_IMPORT:
        for m in rx.finditer(text):
            pkg = js_package(m.group(1))
            if pkg:
                found.add(pkg)
    return {("npm", n) for n in found}


def declared_key(eco, name):
    return norm_py(name) if eco == "PyPI" else name.lower()


def collect_local(files):
    local = set()
    for _, rel in files:
        parts = rel.split("/")
        local.add(os.path.splitext(parts[-1])[0])
        local.update(parts[:-1])
    return local


def resolve(d, lock):
    r = {**d, "bypass": False, "target": None, "version": None, "unpinned": False}
    spec, name = d["spec"].strip(), d["name"]
    if d["kind"] == "index-option":
        r["bypass"] = True
    elif d["eco"] == "npm":
        if spec.startswith("npm:"):
            tname, tver = lock_version({"version": spec})
            m = NPM_EXACT.match(tver)
            r.update(bypass=True, target=tname, version=m.group(1) if m else None)
        elif NPM_BYPASS.search(spec):
            r["bypass"] = True
        else:
            m = NPM_EXACT.match(spec)
            r.update(target=name, version=lock["top"].get(name) or (m.group(1) if m else None),
                     unpinned=spec in ("", "*", "latest") or (spec.startswith(">=") and "<" not in spec))
    elif PY_BYPASS.match(spec) or PY_BYPASS.match(name) or name.startswith("."):
        r["bypass"] = True
    else:
        m = PY_EXACT.match(spec)
        r.update(target=name, version=m.group(1) if m else None,
                 unpinned=spec == "" or (spec.startswith(">=") and "," not in spec and "<" not in spec))
    return r


def gather(root):
    deps, hooks, lock, manifests, used, skipped = [], [], new_lock(), [], {}, []
    files, over = list_files(root)
    if over:
        skipped.append({"item": f"files beyond the first {bouncer.MAX_FILES}", "reason": "too many files: not read"})
    for full, rel in files:
        base = os.path.basename(rel)
        ext = os.path.splitext(base)[1].lower()
        is_manifest = base in ("package.json", "package-lock.json", "pyproject.toml") or re.match(r"^requirements.*\.txt$", base)
        if not is_manifest and ext not in CODE_EXT:
            continue
        size = os.path.getsize(full)
        if size > bouncer.MAX_FILE:
            skipped.append({"item": rel, "reason": f"{size} bytes is over the {bouncer.MAX_FILE} byte read limit: not read"})
            continue
        text = read_text(full)
        if base == "package.json":
            manifests.append(rel)
            parse_package_json(text, rel, deps, hooks)
        elif base == "package-lock.json":
            manifests.append(rel)
            parse_lock(text, rel, lock)
        elif re.match(r"^requirements.*\.txt$", base):
            manifests.append(rel)
            for line in logical_lines(text):
                parse_requirement(line, rel, deps)
        elif base == "pyproject.toml":
            manifests.append(rel)
            parse_pyproject(text, rel, deps)
        if ext in CODE_EXT:
            for eco, name in code_imports(text, ext):
                used.setdefault((eco, name), rel)
    resolved = [resolve(d, lock) for d in deps]
    return {"deps": deps, "resolved": resolved, "hooks": hooks, "lock": lock, "manifests": manifests, "used": used,
            "local": collect_local(files), "skipped": skipped}


def registry_info(eco, name, now):
    if eco == "npm":
        url = "https://registry.npmjs.org/" + urllib.parse.quote(name, safe="@")
    else:
        url = f"https://pypi.org/pypi/{urllib.parse.quote(name)}/json"
    try:
        doc = fetch_json(url)
    except ApiError as e:
        if e.status == 404:
            return {"exists": False, "age_days": None}
        raise
    if not isinstance(doc, dict):
        raise ApiError(f"unexpected registry response for {url}")
    if eco == "npm":
        created = (doc.get("time") or {}).get("created")
        info = {"latest": (doc.get("dist-tags") or {}).get("latest"), "maintainers": len(doc.get("maintainers") or [])}
    else:
        stamps = [f.get("upload_time_iso_8601") for files in (doc.get("releases") or {}).values() for f in files if f.get("upload_time_iso_8601")]
        created = min(stamps) if stamps else None
        info = {"latest": (doc.get("info") or {}).get("version"), "maintainers": None}
    age = None
    if created:
        try:
            t = datetime.fromisoformat(created.replace("Z", "+00:00"))
            if t.tzinfo is None:
                t = t.replace(tzinfo=timezone.utc)
            age = (now - t).days
        except ValueError:
            age = None
    return {"exists": True, "age_days": age, **info}


def osv_query(pair):
    eco, name, version = pair
    q = {"package": {"name": name, "ecosystem": eco}}
    if version:
        q["version"] = version
    return q


def osv_ids(res):
    return [v["id"] for v in (res or {}).get("vulns") or []]


def osv_lookup(pairs):
    pairs = list(pairs)
    if not pairs:
        return {}
    queries = [osv_query(p) for p in pairs]
    results = []
    for i in range(0, len(queries), OSV_CHUNK):
        chunk = queries[i:i + OSV_CHUNK]
        resp = fetch_json(OSV_BATCH, {"queries": chunk})
        part = resp.get("results") if isinstance(resp, dict) else None
        if not isinstance(part, list) or len(part) != len(chunk):
            raise ApiError("OSV returned an unexpected batch response")
        results.extend(part)
    out, cache = {}, {}
    for pair, query, res in zip(pairs, queries, results):
        ids = osv_ids(res)
        token = (res or {}).get("next_page_token")
        for _ in range(OSV_MAX_PAGES):
            if not token:
                break
            resp = fetch_json(OSV_BATCH, {"queries": [{**query, "page_token": token}]})
            page = (resp.get("results") or [{}])[0] if isinstance(resp, dict) else None
            ids += osv_ids(page)
            token = (page or {}).get("next_page_token")
        else:
            raise ApiError("OSV paging did not finish")
        ids = list(dict.fromkeys(ids))
        if pair[2] is None:
            ids = [i for i in ids if i.startswith("MAL-")]
        vulns = []
        for vid in ids:
            if vid not in cache:
                cache[vid] = fetch_json(OSV_VULN + urllib.parse.quote(vid))
            doc = cache[vid] or {}
            vulns.append({"id": vid, "summary": doc.get("summary") or "", "severity": str((doc.get("database_specific") or {}).get("severity") or "").upper()})
        out[pair] = vulns
    return out


def evaluate(g, reg, osv, now):
    out = []

    def add(id_, sev, title, evidence, file):
        out.append({"id": id_, "severity": sev, "title": title, "evidence": evidence, "file": file})

    for h in g["hooks"]:
        add("D005", "medium", f"{h['hook']} script runs on install", h["command"], h["file"])
    seen = set()
    for d in g["resolved"]:
        label = f"{d['name']} {d['spec']}".strip()
        if d["kind"] == "index-option":
            add("D007", "medium", "Package index or download source overridden", d["spec"], d["file"])
            continue
        if d["bypass"]:
            add("D007", "medium", "Dependency not pinned to a registry version", label, d["file"])
        if d["target"] is None:
            continue
        if d["unpinned"]:
            add("D008", "low", "Unpinned or open-ended version", label, d["file"])
        key = (d["eco"], declared_key(d["eco"], d["target"]))
        if key in seen:
            continue
        seen.add(key)
        n = d["target"].lower() if d["eco"] == "npm" else norm_py(d["target"])
        for p in POPULAR[d["eco"]]:
            if edit_distance_one(n, p):
                add("D009", "medium", f"Name is one edit from popular package {p}", d["target"], d["file"])
        info = reg[key]
        if not info["exists"]:
            add("D001", "high", "Package does not exist on its registry", f"{d['eco']}:{d['target']}", d["file"])
        elif info["age_days"] is not None and info["age_days"] < 30:
            sev = "high" if info["age_days"] < 7 else "medium"
            add("D004", sev, "Package first published recently", f"{d['target']} first published {info['age_days']} days ago", d["file"])
    for (eco, name, version), vulns in osv.items():
        for v in vulns:
            text = f"{eco}:{name}{'@' + version if version else ''} {v['id']} {v['summary']}".strip()
            if v["id"].startswith("MAL-"):
                add("D001", "high", "Malicious-package advisory", text, "")
            elif v["severity"] in ("CRITICAL", "HIGH"):
                add("D002", "high", f"Known {v['severity'].lower()} vulnerability", text, "")
            else:
                add("D003", "medium", "Known vulnerability", text, "")
    declared = {(d["eco"], declared_key(d["eco"], d["name"])) for d in g["deps"]}
    declared |= {("npm", n.lower()) for n in g["lock"]["top"]}
    for (eco, name), file in sorted(g["used"].items()):
        if name in g["local"]:
            continue
        canon = norm_py(PY_ALIASES.get(name.lower(), name)) if eco == "PyPI" else name.lower()
        if (eco, canon) not in declared:
            add("D006", "medium", "Library imported but not declared in any manifest", f"{name} imported in {file}", file)
    out.sort(key=lambda f: (-SEV[f["severity"]], f["id"], f["evidence"]))
    return out


def run_checks(g, now):
    reg, pairs = {}, set()
    for d in g["resolved"]:
        if d["target"] is None:
            continue
        key = (d["eco"], declared_key(d["eco"], d["target"]))
        if key not in reg:
            reg[key] = registry_info(d["eco"], d["target"], now)
        pairs.add((d["eco"], d["target"], d["version"]))
    pairs |= {("npm", n, v) for n, v in g["lock"]["all"]}
    return reg, osv_lookup(sorted(pairs, key=lambda p: (p[0], p[1], p[2] or "")))


def not_checked(g):
    out = list(g["skipped"])
    for d in g["resolved"]:
        label = f"{d['name']} {d['spec']}".strip()
        if d["kind"] == "index-option":
            continue
        if d["target"] is None:
            out.append({"item": label, "reason": "not a registry dependency: no registry or OSV lookup is possible"})
        elif d["version"] is None:
            out.append({"item": label, "reason": "no exact version: only MAL- advisories were checked, not known vulnerabilities"})
    return out


def exit_code(findings):
    top = max((SEV[f["severity"]] for f in findings), default=-1)
    return {2: 2, 1: 1}.get(top, 0)


def resolve_root(target):
    tmp = None
    root = target
    if os.path.isfile(target) and zipfile.is_zipfile(target):
        tmp = tempfile.mkdtemp(prefix="deps-")
        try:
            bouncer.unpack_zip(target, tmp)
        except Exception:
            shutil.rmtree(tmp, ignore_errors=True)
            raise
        entries = os.listdir(tmp)
        root = os.path.join(tmp, entries[0]) if len(entries) == 1 and os.path.isdir(os.path.join(tmp, entries[0])) else tmp
    if not os.path.isdir(root):
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
        raise ValueError(f"not a directory or zip: {target}")
    return root, tmp


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        sys.exit(3)


NO_DEPS = "no declared dependencies"


def render(g, findings, missed):
    s = sanitize
    lock_n = len(g["lock"]["all"])
    lines = [f"manifests: {s(', '.join(g['manifests']) or 'none', 400)}  declared: {len(g['deps'])}  locked packages: {lock_n}  findings: {len(findings)}"]
    for f in findings:
        lines.append(f"[{f['severity'].upper():6}] {f['id']} {s(f['file'])}  {s(f['title'])}\n         {s(f['evidence'])}")
    lines.append("\nNot checked against OSV:")
    lines += [f"  - {s(m['item'])}: {s(m['reason'])}" for m in missed] or ["  none"]
    lines.append("\nA silent OSV is not proof. Search the web for each library and confirm it is the real one.")
    return "\n".join(lines)


def run(argv):
    ap = Parser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    tmp = None
    try:
        root, tmp = resolve_root(a.target)
        g = gather(root)
        third_party = sorted(f"{n} ({f})" for (e, n), f in g["used"].items() if n not in g["local"])
        if not g["deps"] and not g["lock"]["all"] and not g["hooks"] and not third_party:
            message = NO_DEPS if not g["skipped"] else f"{NO_DEPS} in the files that were read"
            if a.json:
                print(json.dumps({"message": message, "manifests": g["manifests"], "not_checked": g["skipped"], "findings": []}, indent=2))
            else:
                print(message + ". Nothing to look up.")
                for m in g["skipped"]:
                    print(f"Not checked: {sanitize(m['item'])}: {sanitize(m['reason'])}")
            return 0
        now = datetime.now(timezone.utc)
        reg, osv = run_checks(g, now)
        findings = evaluate(g, reg, osv, now)
        missed = not_checked(g)
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
    if a.json:
        locked = sorted(f"{n}@{v}" for n, v in g["lock"]["all"])
        print(json.dumps({"manifests": g["manifests"], "lockfile_packages": locked, "not_checked": missed, "findings": findings}, indent=2))
    else:
        print(render(g, findings, missed))
    return exit_code(findings)


def main(argv=None):
    return _net.guard(run, argv)


if __name__ == "__main__":
    sys.exit(main())
