#!/usr/bin/env python3
"""skill-bouncer vet: one deterministic pass over every check, with the verdict computed by code.

Usage:  python scripts/vet.py <candidate-folder-or-zip> [--repo <github-url|owner/repo>] [--installed DIR ...]
                              [--clear clearances.json] [--out DIR] [--json]
Exit:   0 = ADMIT: no uncleared high or medium finding and no uncleared open item
        1 = REVIEW: an uncleared medium finding or open item
        2 = REJECT: an uncleared high finding (a check that did not run is a high finding, V000)
        3 = bad usage, or any unexpected error (no verdict; never ADMIT on exit 3)

Steps run in a fixed order: scan, discover, provenance, deps, crosschecks. Each yields findings in one schema.
What code cannot decide is listed as open items O001 to O003. A person clears a finding or an open item in a
clearances file: a list of {fingerprint, reason, cleared_by, date}. ADMIT WITH EDITS is never computed.
It NEVER executes, imports or installs anything from the candidate. Network use stays on the _net allowlist.
"""
import argparse, base64, hashlib, json, os, re, shutil, sys, urllib.parse, zipfile
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _net  # noqa: E402
import bouncer  # noqa: E402
import deps  # noqa: E402
import provenance  # noqa: E402
from _net import ApiError, sanitize  # noqa: E402

API = provenance.API
TEMPLATE = bouncer.HERE.parent / "references" / "verdict-template.md"
THRESHOLDS = {
    "young_repo_days": 14,
    "young_repo_stars": 50,
    "ratio_min_stars": 100,
    "star_fork_ratio": 200,
    "single_author_stars": 100,
    "owner_repos_min": 2,
    "owner_repos_span_days": 30,
    "high_clearance_reason_chars": 20,
}
SEV_RANK = {"high": 0, "medium": 1, "low": 2}
EXIT = {"ADMIT": 0, "REVIEW": 1, "REJECT": 2}
STEPS = ("scan", "discover", "provenance", "deps", "crosschecks")
REPO_URL = re.compile(r"https?://(?:www\.)?github\.com/([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+)")
NOT_OWNERS = {"sponsors", "orgs", "topics", "marketplace", "features", "settings", "apps", "about", "login", "join", "pricing",
              "security", "enterprise", "collections", "events", "explore", "notifications", "pulls", "issues"}
ABS_PATH = re.compile(r"""(?<![\w:/.>])/[^\s'"]+|(?<!\w)[A-Za-z]:[\\/][^\s'"]*""")
DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
LINK = re.compile(r"""https?://[^\s)>\]"'<]+""")
URL_IN_REASON = re.compile(r"https?://\S+")
NEXT_STEP = {
    "ADMIT": "Show this verdict to the user. Copy the skill into place only after the user says yes.",
    "REVIEW": "Do the open items and read each medium finding, write clearances.json, then run vet.py again. A step marked skipped or failed keeps the verdict at REVIEW or worse: pass --repo with the repository you were given and run again.",
    "REJECT": "Do not install. A person may clear a high finding by fingerprint with a reason of at least "
              + str(THRESHOLDS["high_clearance_reason_chars"]) + " characters, then run vet.py again.",
}


def normalise(evidence):
    return re.sub(r"\b\d+ days?\b", "N days", " ".join(str(evidence).split()))


def fingerprint(id_, severity, file, evidence):
    return hashlib.sha256(f"{id_}|{severity}|{file}|{normalise(evidence)}".encode("utf-8")).hexdigest()[:16]


def make(id_, severity, source, file, line, evidence):
    evidence = str(evidence)
    return {"id": id_, "severity": severity, "source": source, "file": file, "line": line,
            "evidence": evidence, "fingerprint": fingerprint(id_, severity, file, evidence)}


def sort_findings(findings):
    keyed = sorted(findings, key=lambda f: (SEV_RANK[f["severity"]], f["id"], f["file"], f["line"], f["fingerprint"]))
    seen, out = set(), []
    for f in keyed:
        key = (f["fingerprint"], f["line"])
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


def is_open_item(f):
    return f["id"].startswith("O")


def verdict(findings, cleared, steps):
    live = [f for f in findings if f["fingerprint"] not in cleared]
    if any(f["id"] == "V000" for f in findings) or any(f["severity"] == "high" for f in live):
        return "REJECT"
    if any(steps.get(s) != "ok" for s in STEPS) or any(f["severity"] == "medium" or is_open_item(f) for f in live):
        return "REVIEW"
    return "ADMIT"


def from_scan(f):
    return make(f["rule"], f["severity"], "scan", f["file"], f["line"], f"{f['title']}: {f['excerpt']}")


def from_provenance(f, repo_id):
    return make(f["id"], f["severity"], "provenance", repo_id, 0, f"{f['title']}: {f['evidence']}")


def from_deps(f):
    return make(f["id"], f["severity"], "deps", f.get("file", ""), 0, f"{f['title']}: {f['evidence']}")


def not_checked(evidence, file=""):
    return make("V020", "medium", "vet", file, 0, evidence)


def scan_not_read(f):
    return f["rule"] in ("B017", "B023") or (f["rule"] in ("B018", "B019") and f["severity"] == "medium")


def scrub(text, root=None):
    text = str(text)
    if root:
        text = text.replace(root, "<candidate>")
    return ABS_PATH.sub("<path>", text)


def step_failed(name, error, root=None):
    return make("V000", "high", "vet", "", 0, f"check did not run: {name}: {type(error).__name__}: {scrub(error, root)}")


def blob_shas(path):
    if os.path.islink(path):
        return set()
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return set()
    out = {git_blob(data)}
    if b"\x00" not in data[:8000] and b"\r\n" in data:
        out.add(git_blob(data.replace(b"\r\n", b"\n")))
    return out


def git_blob(data):
    return hashlib.sha1(b"blob %d\x00" % len(data) + data).hexdigest()


def candidate_blobs(root, files):
    return {os.path.relpath(f, root).replace("\\", "/"): blob_shas(f) for f in files}


def read_root(root, name):
    full = os.path.join(root, name)
    if os.path.islink(full) or not os.path.isfile(full):
        return ""
    with open(full, "rb") as fh:
        return fh.read(bouncer.MAX_FILE).decode("utf-8", "replace")


def root_file(root, pattern):
    for n in sorted(os.listdir(root)):
        if re.match(pattern, n, re.I) and os.path.isfile(os.path.join(root, n)):
            return n
    return None


def repo_ids(text):
    out = []
    for m in REPO_URL.finditer(text):
        owner, name = m.group(1), re.sub(r"\.git$", "", m.group(2)).rstrip(".")
        if owner.lower() not in NOT_OWNERS and name:
            out.append(f"{owner}/{name}")
    return out


def declared_package_repos(text):
    try:
        data = json.loads(text)
    except ValueError:
        return []
    repo = data.get("repository") if isinstance(data, dict) else None
    url = repo.get("url") if isinstance(repo, dict) else repo
    if not isinstance(url, str):
        return []
    short = re.match(r"^(?:github:)?([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+)$", url.strip())
    return [f"{short.group(1)}/{short.group(2)}"] if short else repo_ids(url)


def own_packages(root):
    out = []
    try:
        name = json.loads(read_root(root, "package.json") or "null")
    except ValueError:
        name = None
    if isinstance(name, dict) and isinstance(name.get("name"), str) and name["name"].strip():
        out.append(("npm", name["name"].strip()))
    py = read_root(root, "pyproject.toml")
    for section in ("project", r"tool\.poetry"):
        m = re.search(r"(?ms)^\[" + section + r"\]\s*$(.*?)(?=^\[|\Z)", py)
        n = re.search(r"""(?m)^\s*name\s*=\s*["']([^"']+)["']""", m.group(1)) if m else None
        if n:
            out.append(("PyPI", n.group(1).strip()))
    return out


def discover(root):
    skill_file = next((n for n in sorted(os.listdir(root)) if n.upper() == "SKILL.MD"), None)
    fm = bouncer.frontmatter(read_root(root, skill_file)) if skill_file else None
    name = ((fm or {}).get("name") or "").strip().strip("\"'")
    structured = [(r, "package.json") for r in declared_package_repos(read_root(root, "package.json"))]
    structured += [(r, "pyproject.toml") for r in repo_ids(read_root(root, "pyproject.toml"))]
    prose = []
    readme = root_file(root, r"^readme(\.[a-z]+)?$")
    for fname in (skill_file, readme):
        if fname:
            prose += [(r, fname) for r in repo_ids(read_root(root, fname))]
    found, seen = [], set()
    for r, f in structured + prose:
        if r.lower() not in seen:
            seen.add(r.lower())
            found.append({"repo": r, "file": f})
    return {"skill": name, "structured": structured, "prose": prose, "found": found, "packages": own_packages(root)}


def choose_repo(structured, prose):
    for group, from_text in ((structured, False), (prose, True)):
        first = {}
        for r, f in group:
            first.setdefault(r.lower(), (r, f))
        ids = sorted(first.values(), key=lambda p: p[0].lower())
        if len(ids) == 1:
            return ids[0][0], None, (ids[0][1] if from_text else None)
        if len(ids) > 1:
            return None, "several repository URLs found, none chosen: " + ", ".join(i[0] for i in ids) + ". Pass --repo.", None
    return None, "no source repository declared", None


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def manifest(root, files):
    rows = []
    for f in files:
        rel = os.path.relpath(f, root).replace("\\", "/")
        if os.path.islink(f):
            rows.append({"path": rel, "sha256": "symlink", "size": 0})
            continue
        try:
            rows.append({"path": rel, "sha256": sha256_file(f), "size": os.path.getsize(f)})
        except OSError:
            rows.append({"path": rel, "sha256": "unreadable", "size": 0})
    rows.sort(key=lambda r: r["path"])
    return rows


def files_sha256(rows):
    return hashlib.sha256("\n".join(sorted(f"{r['path']}:{r['sha256']}" for r in rows)).encode("utf-8")).hexdigest()


def decode_readme(doc):
    if not isinstance(doc, dict) or doc.get("encoding") != "base64":
        return ""
    try:
        return base64.b64decode(doc.get("content") or "").decode("utf-8", "replace")[:bouncer.MAX_FILE]
    except ValueError:
        return ""


def registry_doc(eco, name):
    try:
        doc = deps.fetch_json(deps.registry_url(eco, name))
    except ApiError as e:
        if e.status == 404:
            return None
        raise
    return doc if isinstance(doc, dict) else None


def registry_strings(eco, doc):
    people, owners = [], []
    if eco == "npm":
        for m in doc.get("maintainers") or []:
            people += [str(m.get("name") or ""), str(m.get("email") or "")] if isinstance(m, dict) else [str(m)]
        author = doc.get("author")
        people += [str(author.get("name") or ""), str(author.get("email") or "")] if isinstance(author, dict) else [str(author or "")]
        repo = doc.get("repository")
        owners += repo_ids(str(repo.get("url") if isinstance(repo, dict) else repo or ""))
    else:
        info = doc.get("info") or {}
        people += [str(info.get(k) or "") for k in ("author", "author_email", "maintainer", "maintainer_email")]
        owners += repo_ids(" ".join([str(info.get("home_page") or "")] + [str(v) for v in (info.get("project_urls") or {}).values()]))
    return sorted({p.strip().lower() for p in people if p.strip()}), sorted({o.split("/")[0].lower() for o in owners})


def owner_matches(identities, strings, owner_logins):
    if any(i in owner_logins for i in identities):
        return True
    for s in strings:
        for i in identities:
            if re.search(r"(?<![\w.-])" + re.escape(i) + r"(?![\w.-])", s):
                return True
    return False


def host_of(url):
    u = url.strip()
    host = (urllib.parse.urlparse(u if "://" in u else "https://" + u).hostname or "").lower()
    return host[4:] if host.startswith("www.") else host


def owner_links(readme, login, blog):
    login, hosts = login.lower(), set()
    blog_host = host_of(blog) if blog else ""
    owned, blog_linked = False, False
    for url in LINK.findall(readme):
        p = urllib.parse.urlparse(url)
        host = (p.hostname or "").lower()
        host = host[4:] if host.startswith("www.") else host
        segs = [s for s in p.path.split("/") if s]
        if host == login + ".github.io" or (host == "github.com" and len(segs) == 1 and segs[0].lower() == login):
            owned = True
        if blog_host and host == blog_host:
            owned = blog_linked = True
        hosts.add(host)
    return owned, blog_linked


def span_days(owner_repos):
    stamps = [provenance.parse_time(r.get("created_at")) for r in owner_repos if isinstance(r, dict)]
    stamps = [s for s in stamps if s is not None]
    return (max(stamps) - min(stamps)).days if stamps else None


def crosschecks(c, now):
    T = THRESHOLDS
    facts = c["facts"]
    r, o = facts["repo"], facts["owner"]
    login = o["login"]
    stars, forks = provenance.num(r.get("stars")), provenance.num(r.get("forks"))
    out = []

    def add(id_, sev, evidence):
        out.append((id_, sev, evidence))

    declared = [d for d in c["declared"]]
    if declared and r["full_name"].lower() not in {d.lower() for d in declared}:
        add("V010", "high", f"declared repository {', '.join(sorted(set(declared)))} but the repository checked is {r['full_name']}")
    blobs = c.get("blobs")
    if blobs:
        shas = c.get("tree_shas")
        if shas is None:
            add("V020", "medium", f"candidate files not verified against {r['full_name']}: repository tree unavailable")
        else:
            missing = sorted(p for p, s in blobs.items() if not s & shas)
            if missing and c.get("tree_truncated"):
                add("V020", "medium", f"candidate files not verified against {r['full_name']}: repository tree truncated, {len(missing)} files not found in the part listed")
            elif missing:
                if any(p.upper() == "SKILL.MD" for p in missing):
                    add("V019", "high", f"candidate SKILL.md does not exist in {r['full_name']}")
                other = [p for p in missing if p.upper() != "SKILL.MD"]
                if other:
                    add("V019", "medium", f"{len(other)} candidate files do not exist in {r['full_name']}: " + ", ".join(other[:10]) + (" ..." if len(other) > 10 else ""))
    name = c["skill"].lower()
    if name and c["tree_dirs"] is not None:
        segments = {s.lower() for d in c["tree_dirs"] for s in d}
        if name != r["full_name"].split("/")[1].lower() and name not in segments:
            add("V011", "medium", f"skill name {c['skill']} matches neither the repo name {r['full_name']} nor any folder holding a SKILL.md in it")
    la = facts.get("lookalike")
    if la and la["full_name"].split("/")[0].lower() != login.lower():
        add("V012", "high", f"{la['full_name']} has {la['stars']} stars under the same name; this repo ({r['full_name']}) has {stars}")
    profile = [o.get("blog"), o.get("twitter_username"), o.get("company"), o.get("email")]
    owned, blog_linked = owner_links(c["readme"], login, o.get("blog") or "")
    if not any((p or "").strip() for p in profile) and not owned:
        add("V013", "medium", f"owner {login} has no blog, twitter, company or email, and the README links to no page the owner controls")
    if (o.get("blog") or "").strip() and not blog_linked:
        add("V014", "low", f"owner profile blog {o['blog']} is not linked from the README")
    repos = c["owner_repos"]
    if repos is not None:
        span = span_days(repos)
        if len(repos) < T["owner_repos_min"]:
            add("V016", "medium", f"owner {login} has {len(repos)} public repo(s)")
        elif span is not None and span <= T["owner_repos_span_days"]:
            add("V016", "medium", f"all {len(repos)} public repos of {login} were created within {span} days of each other")
    age = provenance.age_days(r.get("created_at"), now)
    if age is not None and age < T["young_repo_days"] and stars >= T["young_repo_stars"]:
        add("V017", "high", f"created {age} days ago with {stars} stars")
    elif stars >= T["ratio_min_stars"] and stars / max(forks, 1) > T["star_fork_ratio"]:
        add("V017", "high", f"{stars} stars and {forks} forks: ratio over {T['star_fork_ratio']}")
    if facts.get("contributors") == 1 and stars > T["single_author_stars"]:
        add("V018", "medium", f"one contributor and {stars} stars")
    owner_ids = sorted({i.strip().lower() for i in (login, o.get("name"), o.get("email")) if i and i.strip()})
    for eco, pkg, doc in c["registry"]:
        strings, github_owners = registry_strings(eco, doc)
        if not owner_matches(owner_ids, strings, set(github_owners)):
            add("V015", "medium", f"{eco} package {pkg} lists {', '.join(strings) or 'no maintainer'} and repository owners {', '.join(github_owners) or 'none'}; GitHub owner is {login}")
    return out


def gather_extras(facts, packages, skill, dep_names):
    gaps = []
    full, login = facts["repo"]["full_name"], facts["owner"]["login"]
    readme = decode_readme(provenance.optional(f"{API}/repos/{full}/readme", "README lookup", gaps))
    branch = urllib.parse.quote(facts["repo"].get("default_branch") or "HEAD", safe="")
    tree = provenance.optional(f"{API}/repos/{full}/git/trees/{branch}?recursive=1", "repository tree", gaps)
    tree_dirs = tree_shas = None
    tree_truncated = False
    if isinstance(tree, dict):
        tree_dirs = [e["path"].split("/")[:-1] for e in tree.get("tree") or []
                     if isinstance(e, dict) and e.get("type") == "blob" and str(e.get("path", "")).split("/")[-1].lower() == "skill.md"]
        tree_shas = {str(e["sha"]).lower() for e in tree.get("tree") or []
                     if isinstance(e, dict) and e.get("type") == "blob" and isinstance(e.get("sha"), str)}
        tree_truncated = bool(tree.get("truncated"))
        if tree_truncated:
            gaps.append("repository tree truncated: skill location may be incomplete")
    owner_repos = provenance.optional(f"{API}/users/{login}/repos?per_page=100&sort=created", "owner repositories", gaps)
    discussions = provenance.optional(f"{API}/repos/{full}/discussions?per_page=30", "discussions", gaps)
    names = list(packages)
    if packages:
        names += [(eco, n) for eco, n in dep_names if skill and deps.declared_key(eco, n) == deps.declared_key(eco, skill) and (eco, n) not in names]
    registry = []
    for eco, pkg in names:
        doc = registry_doc(eco, pkg)
        if doc is not None:
            registry.append((eco, pkg, doc))
    titles = [str(d.get("title")) for d in discussions if isinstance(d, dict)] if isinstance(discussions, list) else None
    return {"readme": readme, "tree_dirs": tree_dirs, "owner_repos": owner_repos if isinstance(owner_repos, list) else None,
            "registry": registry, "discussions": titles, "gaps": gaps,
            "tree_shas": tree_shas, "tree_truncated": tree_truncated}


def queries(skill, owner, owner_name, repo_name):
    def q(s):
        return " ".join(str(s).replace('"', " ").split())
    skill = q(skill) or q(repo_name)
    out = []
    for who in (owner, owner_name):
        if q(who):
            out += [f'"{q(who)}" "{skill}" malware OR malicious OR scam', f'"{q(who)}" site:linkedin.com']
    if repo_name and q(repo_name) != skill:
        out.append(f'"{q(repo_name)}" "{skill}" malware OR malicious OR scam')
    out.append(f'"{skill}" security advisory')
    if not owner:
        out.append(f'"{skill}" malware OR malicious OR scam')
    return out


def open_items(skill, repo_id, owner, owner_name, repo_name, digest, count):
    qs = queries(skill, owner, owner_name, repo_name)
    target = repo_id or "no repository"
    return [
        make("O001", "medium", "vet", "", 0, "creator legitimacy by web search: run these queries, clear with a reason that holds a result URL: " + " | ".join(qs)),
        make("O002", "medium", "vet", "", 0, f"read every file listed: {count} files, files_sha256={digest}; the clearance reason must hold this files_sha256"),
        make("O003", "medium", "vet", "", 0, f"reviews and discussions of {target}: clear with a URL or the words none found"),
    ], qs


def reason_ok(f, reason, digest):
    if f["id"] == "O001":
        return bool(URL_IN_REASON.search(reason)), "reason must hold a URL"
    if f["id"] == "O002":
        return digest in reason, "reason must hold files_sha256"
    if f["id"] == "O003":
        return bool(URL_IN_REASON.search(reason)) or "none found" in reason.lower(), "reason must hold a URL or the words none found"
    return True, ""


def check_clearance(e, f, digest, today):
    if not isinstance(e.get("reason"), str) or not e["reason"].strip():
        return "reason is empty"
    if not isinstance(e.get("cleared_by"), str) or not e["cleared_by"].strip():
        return "cleared_by is empty"
    date = e.get("date")
    try:
        if not isinstance(date, str) or not DATE.fullmatch(date):
            raise ValueError(date)
        day = datetime.strptime(date, "%Y-%m-%d").date()
    except ValueError:
        return "date is not YYYY-MM-DD"
    if day > today:
        return "date is in the future"
    if f["id"] == "V000":
        return "a check that did not run cannot be cleared: run it again"
    if f["id"] == "V001":
        return "no source repository was found, so provenance did not run: pass --repo with the repository you were given and run again"
    if f["severity"] == "high" and len(e["reason"].strip()) < THRESHOLDS["high_clearance_reason_chars"]:
        return f"a high finding needs a reason of at least {THRESHOLDS['high_clearance_reason_chars']} characters"
    ok, why = reason_ok(f, e["reason"], digest)
    return None if ok else why


def apply_clearances(findings, entries, digest, today):
    by_fp = {f["fingerprint"]: f for f in findings}
    used, invalid, stale = {}, [], []
    for e in entries:
        fp = e.get("fingerprint") if isinstance(e, dict) else None
        if not isinstance(fp, str):
            invalid.append({"fingerprint": "", "why": "entry is not an object with a fingerprint"})
        elif fp not in by_fp:
            stale.append(fp)
        else:
            why = check_clearance(e, by_fp[fp], digest, today)
            if why:
                invalid.append({"fingerprint": fp, "why": why})
            elif fp not in used:
                used[fp] = {k: e[k] for k in ("fingerprint", "reason", "cleared_by", "date")}
    return used, sorted(set(stale)), sorted(invalid, key=lambda i: (i["fingerprint"], i["why"]))


def vet(target, repo, installed, clearances, now):
    findings, steps, ctx = [], {}, {"files": [], "rows": [], "blobs": {}, "declared": [], "prose": [], "found": [], "packages": [], "skill": "", "facts": None, "extras": None}
    tmp = root = None
    try:
        try:
            root, tmp = deps.resolve_root(target)
        except (ValueError, zipfile.BadZipFile) as e:
            reason = scrub(e)
            findings.append(make("B015", "high", "scan", target, 0, f"Archive rejected at boundary: {reason}"))
        except Exception as e:
            reason = f"{type(e).__name__}: {scrub(e)}"
        if root is not None:
            run_steps(root, repo, installed, now, findings, steps, ctx)
        else:
            for s in STEPS:
                steps[s] = "failed"
                findings.append(make("V000", "high", "vet", "", 0, f"check did not run: {s}: candidate refused: {reason}"))
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
    digest = files_sha256(ctx["rows"])
    facts = ctx["facts"]
    owner = facts["owner"]["login"] if facts else (repo[0] if repo else "")
    owner_name = (facts["owner"].get("name") or "") if facts else ""
    repo_name = facts["repo"]["full_name"].split("/")[1] if facts else (repo[1] if repo else "")
    repo_id = facts["repo"]["full_name"] if facts else (f"{repo[0]}/{repo[1]}" if repo else ctx.get("repo_id"))
    items, qs = open_items(ctx["skill"], repo_id, owner, owner_name, repo_name, digest, len(ctx["rows"]))
    findings = sort_findings(findings + items)
    used, stale, invalid = apply_clearances(findings, clearances, digest, now.date())
    v = verdict(findings, set(used), steps)
    extras = ctx["extras"]
    reviews = None
    if facts and extras:
        reviews = {"discussions": extras["discussions"], "issue_count": facts.get("issue_count", 0), "issue_comment_count": facts.get("issue_comment_count", 0)}
    return {
        "verdict": v, "exit_code": EXIT[v], "target": target, "skill": ctx["skill"], "repo": repo_id,
        "declared_repositories": ctx["found"], "steps": {s: steps[s] for s in STEPS},
        "files_sha256": digest, "file_count": len(ctx["rows"]), "files": ctx["rows"], "queries": qs, "reviews": reviews,
        "findings": findings, "cleared_fingerprints": sorted(used), "clearances_used": [used[k] for k in sorted(used)],
        "stale_clearances": stale, "invalid_clearances": invalid,
    }


def run_steps(root, repo, installed, now, findings, steps, ctx):
    def step(name, fn):
        try:
            steps[name] = fn() or "ok"
        except Exception as e:
            steps[name] = "failed"
            findings.append(step_failed(name, e, root))

    def do_scan():
        files, scan = bouncer.scan_tree(root, installed)
        ctx["rows"] = manifest(root, files)
        ctx["blobs"] = candidate_blobs(root, files)
        findings.extend(from_scan(f) for f in scan)
        findings.extend(not_checked(f"{f['rule']}: {f['title']}: {f['excerpt']}", f["file"]) for f in scan if scan_not_read(f))

    def do_discover():
        d = discover(root)
        ctx.update(skill=d["skill"], found=d["found"], packages=d["packages"], declared=[r for r, _ in d["structured"]],
                   prose=[r for r, _ in d["prose"]])
        if repo is None:
            chosen, why, from_file = choose_repo(d["structured"], d["prose"])
            ctx["repo_id"] = chosen
            if why:
                findings.append(make("V001", "medium", "vet", "", 0, why))
            if from_file:
                findings.append(make("V002", "medium", "vet", chosen, 0,
                                     f"repository {chosen} was taken from the candidate's own text ({from_file}: https://github.com/{chosen}), not from --repo or a manifest repository field: confirm it is the repository you were given, or pass --repo"))
        else:
            ctx["repo_id"] = f"{repo[0]}/{repo[1]}"

    def do_provenance():
        if ctx.get("repo_id") is None:
            return "skipped"
        owner, name = provenance.parse_repo(ctx["repo_id"])
        facts = provenance.collect(owner, name, ctx["skill"] or name)
        ctx["facts"] = facts
        full = facts["repo"]["full_name"]
        findings.extend(from_provenance(f, full) for f in provenance.evaluate(facts, now))
        findings.extend(not_checked(g, full) for g in facts["gaps"])

    def do_deps():
        result = deps.analyze(root, now)
        ctx["deps"] = result["g"]
        findings.extend(from_deps(f) for f in result["findings"])
        findings.extend(not_checked(f"{m['item']}: {m['reason']}") for m in result["missed"])

    def do_crosschecks():
        if ctx.get("repo_id") is None:
            return "skipped"
        if ctx["facts"] is None:
            raise RuntimeError("provenance facts unavailable")
        dep_names = [(d["eco"], d["target"]) for d in ctx["deps"]["resolved"] if d["target"]] if ctx.get("deps") else []
        extras = gather_extras(ctx["facts"], ctx["packages"], ctx["skill"], dep_names)
        ctx["extras"] = extras
        full = ctx["facts"]["repo"]["full_name"]
        c = {"facts": ctx["facts"], "declared": ctx["declared"] or ctx["prose"], "skill": ctx["skill"], "blobs": ctx["blobs"],
             **{k: extras[k] for k in ("readme", "tree_dirs", "owner_repos", "registry", "tree_shas", "tree_truncated")}}
        findings.extend(make(i, s, "vet", full, 0, e) for i, s, e in crosschecks(c, now))
        findings.extend(not_checked(g, full) for g in extras["gaps"])

    step("scan", do_scan)
    step("discover", do_discover)
    step("provenance", do_provenance)
    step("deps", do_deps)
    step("crosschecks", do_crosschecks)


def cell(text, limit=300):
    out = sanitize(text, limit).replace("|", "\\|").replace("`", "'")
    for ch in "[]()!<>":
        out = out.replace(ch, "\\" + ch)
    return out


def render(report, template, generated_at):
    s = sanitize
    findings = report["findings"]
    cleared = set(report["cleared_fingerprints"])
    rows = ["| Sev | Rule | Source | File:line | Evidence | Fingerprint | Cleared |", "|---|---|---|---|---|---|---|"]
    for f in findings:
        where = f"{f['file']}:{f['line']}" if f["file"] else "-"
        rows.append(f"| {f['severity']} | {f['id']} | {f['source']} | {cell(where)} | {cell(f['evidence'])} | {f['fingerprint']} | {'yes' if f['fingerprint'] in cleared else 'no'} |")
    open_lines = [f"- {f['id']} {'cleared' if f['fingerprint'] in cleared else 'OPEN'}: {cell(f['evidence'], 600)}" for f in findings if is_open_item(f)]
    reviews = report["reviews"]
    if reviews is None:
        review_line = "- reviews: not fetched (no repository checked)"
    else:
        titles = reviews["discussions"]
        review_line = (f"- reviews: {reviews['issue_count']} issues and pull requests, {reviews['issue_comment_count']} comments; discussions: "
                       + ("not available" if titles is None else ("none" if not titles else "; ".join(cell(t, 100) for t in titles[:20]))))
    use_rows = ["| Fingerprint | Cleared by | Date | Reason |", "|---|---|---|---|"]
    use_rows += [f"| {c['fingerprint']} | {cell(c['cleared_by'])} | {cell(c['date'])} | {cell(c['reason'], 600)} |" for c in report["clearances_used"]]
    values = {
        "skill": cell(report["skill"] or "unknown"),
        "source": cell(report["target"]),
        "repository": cell(report["repo"] or "none"),
        "declared": cell(", ".join(f"{d['repo']} ({d['file']})" for d in report["declared_repositories"]) or "none"),
        "steps": ", ".join(f"{k}: {v}" for k, v in report["steps"].items()),
        "file_count": str(report["file_count"]),
        "files_sha256": report["files_sha256"],
        "verdict": report["verdict"],
        "exit_code": str(report["exit_code"]),
        "finding_count": str(len(findings)),
        "findings_table": "\n".join(rows),
        "open_items": "\n".join(open_lines),
        "queries": "\n".join(f"- `{cell(q, 400)}`" for q in report["queries"]),
        "reviews": review_line,
        "file_list": "\n".join(f"- `{cell(r['path'])}` {r['size']} bytes sha256 {cell(r['sha256'])}" for r in report["files"]) or "- none",
        "clearances_table": "\n".join(use_rows),
        "stale_clearances": "\n".join(f"- {s(fp)}" for fp in report["stale_clearances"]) or "- none",
        "invalid_clearances": "\n".join(f"- {s(i['fingerprint'] or 'unknown')}: {s(i['why'])}" for i in report["invalid_clearances"]) or "- none",
        "next_step": NEXT_STEP[report["verdict"]],
        "generated_at": generated_at,
    }
    return re.sub(r"\{\{(\w+)\}\}", lambda m: values[m.group(1)], template)


def dump_json(report):
    return json.dumps(report, sort_keys=True, indent=2) + "\n"


def load_clearances(path):
    with open(path, "r", encoding="utf-8-sig") as fh:
        data = json.load(fh)
    if not isinstance(data, list):
        raise ValueError("clearances file must be a JSON list")
    return data


def run(argv, now=None):
    ap = deps.Parser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target")
    ap.add_argument("--repo")
    ap.add_argument("--installed", nargs="*", default=[])
    ap.add_argument("--clear")
    ap.add_argument("--out")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    now = now or datetime.now(timezone.utc)
    if not (os.path.isdir(a.target) or (os.path.isfile(a.target) and zipfile.is_zipfile(a.target))):
        print(f"not a directory or zip: {sanitize(a.target)}", file=sys.stderr)
        return 3
    try:
        repo = provenance.parse_repo(a.repo) if a.repo else None
        clearances = load_clearances(a.clear) if a.clear else []
    except (ValueError, OSError) as e:
        print(f"error: {sanitize(e)}", file=sys.stderr)
        return 3
    report = vet(a.target, repo, a.installed, clearances, now)
    template = TEMPLATE.read_text(encoding="utf-8")
    md = render(report, template, now.strftime("%Y-%m-%dT%H:%M:%SZ"))
    if a.out:
        os.makedirs(a.out, exist_ok=True)
        with open(os.path.join(a.out, "verdict.json"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(dump_json(report))
        with open(os.path.join(a.out, "verdict.md"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(md)
    print(dump_json(report) if a.json else md, end="" if a.json else "\n")
    return report["exit_code"]


def main(argv=None):
    return _net.guard(run, argv)


if __name__ == "__main__":
    sys.exit(main())
