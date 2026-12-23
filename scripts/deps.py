#!/usr/bin/env python3
"""skill-bouncer dependency check: are a skill's libraries real and free of known vulnerabilities? Standard library only.

Usage:  python scripts/deps.py <skill-folder-or-zip> [--json]
Exit:   0 = no medium or high findings (or no declared dependencies)
        1 = medium findings: review each one
        2 = high findings: REJECT unless a human clears each finding
        3 = bad usage, unreadable target or manifest, or a network failure (no check ran; never ADMIT on exit 3)

Reads manifests as text. It NEVER executes, imports or installs anything from the candidate.
Queries OSV.dev, the npm registry and PyPI. A silent OSV is not proof: search the web for each library too.
"""
import argparse, json, os, re, shutil, sys, tempfile, urllib.error, urllib.parse, urllib.request, zipfile
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bouncer  # noqa: E402

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"
SEV = {"low": 0, "medium": 1, "high": 2}
SKIP_DIRS = {"node_modules", ".git", "__pycache__"}
CODE_EXT = {".js", ".mjs", ".cjs", ".ts", ".py"}
INSTALL_HOOKS = ("preinstall", "install", "postinstall")
POPULAR = ("react", "lodash", "express", "axios", "chalk", "requests", "numpy", "pandas", "urllib3", "flask", "django",
           "pyyaml", "colorama", "setuptools", "typescript", "webpack", "vite", "zod", "commander")
NODE_BUILTINS = {"fs", "path", "os", "vm", "zlib", "child_process", "https", "http", "crypto", "util", "stream", "events",
                 "url", "buffer", "net", "tls", "dns", "readline", "worker_threads"}
PY_ALIASES = {"yaml": "pyyaml", "pil": "pillow", "cv2": "opencv-python", "bs4": "beautifulsoup4", "sklearn": "scikit-learn", "dateutil": "python-dateutil"}
FALLBACK_STDLIB = set("""abc argparse array ast asyncio base64 binascii bisect builtins bz2 calendar collections concurrent contextlib copy csv ctypes
dataclasses datetime decimal difflib email enum errno fnmatch fractions functools gc getpass glob gzip hashlib heapq hmac html http importlib
inspect io itertools json logging math mimetypes multiprocessing numbers operator os pathlib pickle platform pprint queue random re secrets select
shlex shutil signal socket sqlite3 ssl stat string struct subprocess sys tempfile textwrap threading time timeit tkinter traceback types typing
unittest urllib uuid warnings weakref xml zipfile zlib __future__""".split())
STDLIB = set(getattr(sys, "stdlib_module_names", FALLBACK_STDLIB))


class ApiError(Exception):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


def fetch_json(url, data=None):
    headers = {"Accept": "application/json", "User-Agent": "skill-bouncer"}
    body = None
    if data is not None:
        body = json.dumps(data).encode()
        headers["Content-Type"] = "application/json"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=body, headers=headers), timeout=20) as resp:
            raw = resp.read()
    except urllib.error.HTTPError as e:
        raise ApiError(f"HTTP {e.code} for {url}", e.code)
    except (urllib.error.URLError, OSError) as e:
        raise ApiError(f"network failure for {url}: {e}")
    try:
        return json.loads(raw)
    except ValueError:
        raise ApiError(f"non-JSON response for {url}")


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


def parse_lock(text, file, lock):
    try:
        data = json.loads(text)
    except ValueError as e:
        raise ValueError(f"{file} is not valid JSON: {e}")
    packages = data.get("packages") if isinstance(data, dict) else None
    for key, meta in (packages or {}).items():
        if not key or not isinstance(meta, dict) or "node_modules/" not in key or not meta.get("version"):
            continue
        lock[key.rsplit("node_modules/", 1)[1]] = str(meta["version"])


def parse_requirement(line, file, deps):
    line = line.split(" #")[0].strip()
    if not line or line.startswith(("-r", "--requirement", "-c", "--constraint", "#")):
        return
    if line.startswith(("-e ", "--editable ")):
        line = line.split(None, 1)[1]
    if re.match(r"^(git\+|https?:|file:|\.{0,2}/)", line):
        add_dep(deps, "PyPI", line, line, file)
        return
    line = line.split(";")[0].strip()
    m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(.*)$", line)
    if not m:
        return
    name, rest = m.group(1), m.group(2).strip()
    if rest.startswith("@"):
        rest = rest[1:].strip()
        add_dep(deps, "PyPI", name, rest, file)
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


def walk_files(root):
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        for fn in fns:
            full = os.path.join(dp, fn)
            if not os.path.islink(full):
                yield full, os.path.relpath(full, root).replace(os.sep, "/")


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
    if spec.startswith((".", "/")):
        return None
    spec = spec[5:] if spec.startswith("node:") else spec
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


def collect_local(root):
    local = set()
    for full, rel in walk_files(root):
        parts = rel.split("/")
        local.update(os.path.splitext(parts[-1])[0:1])
        local.update(parts[:-1])
    return local


def gather(root):
    deps, hooks, lock, manifests, used = [], [], {}, [], {}
    for full, rel in walk_files(root):
        base = os.path.basename(rel)
        ext = os.path.splitext(base)[1].lower()
        if base == "package.json":
            manifests.append(rel)
            parse_package_json(read_text(full), rel, deps, hooks)
        elif base == "package-lock.json":
            manifests.append(rel)
            parse_lock(read_text(full), rel, lock)
        elif re.match(r"^requirements.*\.txt$", base):
            manifests.append(rel)
            for line in read_text(full).splitlines():
                parse_requirement(line, rel, deps)
        elif base == "pyproject.toml":
            manifests.append(rel)
            parse_pyproject(read_text(full), rel, deps)
        if ext in CODE_EXT:
            for eco, name in code_imports(read_text(full), ext):
                used.setdefault((eco, name), rel)
    return {"deps": deps, "hooks": hooks, "lock": lock, "manifests": manifests, "used": used, "local": collect_local(root)}


NPM_EXACT = re.compile(r"^[\^~=v]*(\d+\.\d+\.\d+[\w.+-]*)$")
PY_EXACT = re.compile(r"^===?(\d[\w.+!-]*)$")
URL_SPEC = re.compile(r"^(git\+|git://|git@|github:|https?:|file:|\.{0,2}/|[\w.-]+/[\w.-]+(#.*)?$)")


def classify(dep):
    spec = dep["spec"].strip()
    if dep["eco"] == "npm":
        if URL_SPEC.match(spec) and not spec.startswith("@"):
            return "url", None
        if spec in ("", "*", "latest") or (spec.startswith(">=") and "<" not in spec):
            return "unpinned", None
        m = NPM_EXACT.match(spec)
        return "registry", m.group(1) if m else None
    if URL_SPEC.match(spec) or re.match(r"^(git\+|https?:|file:|\.{0,2}/)", dep["name"]):
        return "url", None
    m = PY_EXACT.match(spec)
    if m:
        return "registry", m.group(1)
    if spec == "" or (spec.startswith(">=") and "," not in spec and "<" not in spec):
        return "unpinned", None
    return "registry", None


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
    if eco == "npm":
        created = (doc.get("time") or {}).get("created")
        info = {"latest": (doc.get("dist-tags") or {}).get("latest"), "maintainers": len(doc.get("maintainers") or [])}
    else:
        stamps = [f.get("upload_time_iso_8601") for files in (doc.get("releases") or {}).values() for f in files if f.get("upload_time_iso_8601")]
        created = min(stamps) if stamps else None
        info = {"latest": (doc.get("info") or {}).get("version"), "maintainers": None}
    age = None
    if created:
        t = datetime.fromisoformat(created.replace("Z", "+00:00"))
        if t.tzinfo is None:
            t = t.replace(tzinfo=timezone.utc)
        age = (now - t).days
    return {"exists": True, "age_days": age, **info}


def osv_lookup(pairs):
    if not pairs:
        return {}
    queries = [{"package": {"name": n, "ecosystem": e}, "version": v} for e, n, v in pairs]
    resp = fetch_json(OSV_BATCH, {"queries": queries})
    results = resp.get("results")
    if not isinstance(results, list) or len(results) != len(pairs):
        raise ApiError("OSV returned an unexpected batch response")
    out, cache = {}, {}
    for pair, res in zip(pairs, results):
        vulns = []
        for v in (res or {}).get("vulns") or []:
            vid = v["id"]
            if vid not in cache:
                cache[vid] = fetch_json(OSV_VULN + urllib.parse.quote(vid))
            doc = cache[vid]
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
    for d in g["deps"]:
        key = (d["eco"], declared_key(d["eco"], d["name"]))
        kind, version = classify(d)
        label = f"{d['name']} {d['spec']}".strip()
        if kind == "url":
            add("D007", "medium", "Dependency not pinned to a registry version", label, d["file"])
            continue
        if kind == "unpinned":
            add("D008", "low", "Unpinned or open-ended version", label, d["file"])
        if key in seen:
            continue
        seen.add(key)
        n = d["name"].lower() if d["eco"] == "npm" else norm_py(d["name"])
        for p in POPULAR:
            if edit_distance_one(n, p):
                add("D009", "medium", f"Name is one edit from popular package {p}", d["name"], d["file"])
        info = reg[key]
        if not info["exists"]:
            add("D001", "high", "Package does not exist on its registry", f"{d['eco']}:{d['name']}", d["file"])
        elif info["age_days"] is not None and info["age_days"] < 30:
            sev = "high" if info["age_days"] < 7 else "medium"
            add("D004", sev, "Package first published recently", f"{d['name']} first published {info['age_days']} days ago", d["file"])
    for (eco, name, version), vulns in osv.items():
        for v in vulns:
            text = f"{eco}:{name}@{version} {v['id']} {v['summary']}".strip()
            if v["id"].startswith("MAL-"):
                add("D001", "high", "Malicious-package advisory", text, "")
            elif v["severity"] in ("CRITICAL", "HIGH"):
                add("D002", "high", f"Known {v['severity'].lower()} vulnerability", text, "")
            else:
                add("D003", "medium", "Known vulnerability", text, "")
    declared = {(d["eco"], declared_key(d["eco"], d["name"])) for d in g["deps"]}
    for (eco, name), file in sorted(g["used"].items()):
        if name in g["local"]:
            continue
        canon = norm_py(PY_ALIASES.get(name.lower(), name)) if eco == "PyPI" else name.lower()
        if (eco, canon) not in declared:
            add("D006", "medium", "Library imported but not declared in any manifest", f"{name} imported in {file}", file)
    out.sort(key=lambda f: (-SEV[f["severity"]], f["id"], f["evidence"]))
    return out


def run_checks(g, now):
    reg, pairs = {}, []
    for d in g["deps"]:
        kind, version = classify(d)
        if kind == "url":
            continue
        key = (d["eco"], declared_key(d["eco"], d["name"]))
        if key not in reg:
            reg[key] = registry_info(d["eco"], d["name"], now)
        if d["eco"] == "npm" and d["name"] in g["lock"]:
            version = g["lock"][d["name"]]
        if version and reg[key]["exists"]:
            pairs.append((d["eco"], d["name"], version))
    if g["lock"]:
        direct = {d["name"] for d in g["deps"]}
        pairs += [("npm", n, v) for n, v in g["lock"].items() if n not in direct]
    return reg, osv_lookup(sorted(set(pairs)))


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


def main(argv=None):
    ap = Parser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    tmp = None
    try:
        root, tmp = resolve_root(a.target)
        g = gather(root)
        if not g["deps"] and not g["lock"] and not g["hooks"]:
            third_party = sorted(f"{n} ({f})" for (e, n), f in g["used"].items() if n not in g["local"])
            if a.json:
                print(json.dumps({"message": NO_DEPS, "manifests": g["manifests"], "unverified_imports": third_party, "findings": []}, indent=2))
            else:
                print(NO_DEPS + ". Nothing to look up.")
                if third_party:
                    print("Imports with no manifest (verify by hand): " + ", ".join(third_party))
            return 0
        now = datetime.now(timezone.utc)
        reg, osv = run_checks(g, now)
        findings = evaluate(g, reg, osv, now)
    except (ValueError, zipfile.BadZipFile, OSError) as e:
        print(f"error: {e}\nNo dependency check ran. Do not ADMIT on this result.", file=sys.stderr)
        return 3
    except ApiError as e:
        print(f"error: {e}\nNo dependency check ran. Do not ADMIT on this result.", file=sys.stderr)
        return 3
    except (KeyError, TypeError, AttributeError) as e:
        print(f"error: unexpected registry or OSV response shape ({e!r}). No dependency check ran.", file=sys.stderr)
        return 3
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
    if a.json:
        print(json.dumps({"manifests": g["manifests"], "findings": findings}, indent=2))
    else:
        print(f"manifests: {', '.join(g['manifests']) or 'none'}  declared: {len(g['deps'])}  findings: {len(findings)}")
        for f in findings:
            print(f"[{f['severity'].upper():6}] {f['id']} {f['file']}  {f['title']}\n         {f['evidence']}")
        print("\nA silent OSV is not proof. Search the web for each library and confirm it is the real one.")
    return exit_code(findings)


if __name__ == "__main__":
    sys.exit(main())
