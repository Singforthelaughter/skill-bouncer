#!/usr/bin/env python3
"""skill-bouncer provenance check: is this repo the original skill from a legitimate creator? Standard library only.

Usage:  python scripts/provenance.py <github-url-or-owner/repo> [--json] [--expect-name NAME]
Exit:   0 = no medium or high findings
        1 = medium findings: review each one
        2 = high findings: REJECT unless a human clears each finding
        3 = bad usage, a failed required GitHub call, or any unexpected error (no check ran; never ADMIT on exit 3)

Reads the GitHub REST API only. Honours GITHUB_TOKEN (sent as a header, never printed).
Optional lookups that GitHub refuses (for example a contributor list that is too large) are listed
as gaps in the output. Stars, installs and reviews can be faked. This is evidence, not proof: the
web-search creator check in SKILL.md is still required.
"""
import argparse, json, os, re, sys, urllib.parse
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _net  # noqa: E402
from _net import ApiError, sanitize  # noqa: E402,F401

API = "https://api.github.com"
SEV = {"low": 0, "medium": 1, "high": 2}

MALICIOUS_WORDS = ("malware", "malicious", "infostealer", "stealer", "backdoor", "trojan", "compromised", "exfiltrat")
OTHER_WORDS = ("credential", "token leak", "vulnerab", "cve-", "security", "phishing", "suspicious", "obfuscat", "supply chain")
KEYWORDS = MALICIOUS_WORDS + OTHER_WORDS
SECURITY_PATHS = ("SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md")
SEGMENT = re.compile(r"^[A-Za-z0-9._-]+$")


def fetch_json(url):
    token = os.environ.get("GITHUB_TOKEN")
    secret = {"Authorization": f"Bearer {token}"} if token else None
    try:
        return _net.fetch_json(url, headers={"Accept": "application/vnd.github+json"}, secret_headers=secret)
    except ApiError as e:
        if e.rate_limited:
            raise ApiError(f"GitHub rate limit hit ({e.status}) for {url}. Set GITHUB_TOKEN and retry.", e.status, True)
        raise


def parse_repo(text):
    t = text.strip()
    m = (re.match(r"^(?:https?://)?(?:www\.)?github\.com/([^/\s]+)/([^/\s#?]+)", t)
         or re.match(r"^git@github\.com:([^/\s]+)/([^/\s#?]+)", t)
         or re.match(r"^([^/\s]+)/([^/\s]+)$", t))
    if not m:
        raise ValueError(f"not a GitHub URL or owner/repo: {sanitize(text)}")
    owner, name = m.group(1), m.group(2)
    if name.endswith(".git"):
        name = name[:-4]
    for part in (owner, name):
        if not SEGMENT.match(part) or part in (".", ".."):
            raise ValueError(f"not a valid GitHub owner or repo name: {sanitize(part)}")
    return owner, name


def num(x):
    return x if isinstance(x, (int, float)) and not isinstance(x, bool) else 0


def parse_time(s):
    if not s:
        return None
    try:
        return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


def age_days(s, now):
    t = parse_time(s)
    return None if t is None else (now - t).days


def optional(url, label, gaps):
    try:
        return fetch_json(url)
    except ApiError as e:
        if e.status == 404:
            return None
        if e.status == 403 and not e.rate_limited:
            note = f"{label} unavailable (HTTP 403)"
            if note not in gaps:
                gaps.append(note)
            return None
        raise


def scan_issues(issues):
    hits = []
    for it in issues or []:
        if not isinstance(it, dict):
            continue
        title = it.get("title") or ""
        text = f"{title} {it.get('body') or ''}".lower()
        words = [k for k in KEYWORDS if k in text]
        if words:
            is_pr = "pull_request" in it
            hits.append({
                "title": title,
                "url": it.get("html_url") or "",
                "state": it.get("state") or "",
                "keywords": words,
                "malicious": not is_pr and any(w in title.lower() for w in MALICIOUS_WORDS),
            })
    hits.sort(key=lambda h: not h["malicious"])
    return hits


def fetch_issues(full, r, gaps):
    if r.get("has_issues") is False:
        return [], True
    try:
        return fetch_json(f"{API}/repos/{full}/issues?state=all&per_page=100") or [], False
    except ApiError as e:
        if e.status == 410:
            return [], True
        if e.status == 403 and not e.rate_limited:
            gaps.append("issues unavailable (HTTP 403)")
            return [], False
        raise


def collect(owner, repo, expect_name):
    gaps = []
    r = fetch_json(f"{API}/repos/{owner}/{repo}")
    full = r["full_name"]
    u = fetch_json(f"{API}/users/{r['owner']['login']}")
    contributors = optional(f"{API}/repos/{full}/contributors?per_page=100", "contributors list", gaps) or []
    releases = optional(f"{API}/repos/{full}/releases?per_page=1", "releases", gaps)
    release = releases[0] if isinstance(releases, list) and releases else None
    tags = [] if release else (optional(f"{API}/repos/{full}/tags?per_page=1", "tags", gaps) or [])
    issues, issues_disabled = fetch_issues(full, r, gaps)
    has_security_md = any(optional(f"{API}/repos/{full}/contents/{p}", "SECURITY.md lookup", gaps) is not None for p in SECURITY_PATHS)
    parent = r.get("parent") or {}
    facts = {
        "repo": {
            "full_name": full,
            "stars": r.get("stargazers_count"),
            "forks": r.get("forks_count"),
            "watchers": r.get("subscribers_count", r.get("watchers_count", 0)),
            "open_issues": r.get("open_issues_count"),
            "created_at": r.get("created_at"),
            "pushed_at": r.get("pushed_at"),
            "archived": bool(r.get("archived")),
            "fork": bool(r.get("fork")),
            "parent": parent.get("full_name"),
            "parent_stars": parent.get("stargazers_count"),
            "license": (r.get("license") or {}).get("spdx_id"),
            "default_branch": r.get("default_branch"),
            "description": r.get("description"),
        },
        "owner": {
            "login": u["login"],
            "type": u.get("type"),
            "created_at": u.get("created_at"),
            "followers": u.get("followers", 0),
            "public_repos": u.get("public_repos", 0),
            "name": u.get("name"),
            "blog": u.get("blog"),
            "company": u.get("company"),
            "twitter_username": u.get("twitter_username"),
            "email": u.get("email"),
        },
        "contributors": len(contributors) if isinstance(contributors, list) else 0,
        "latest_release": (release or {}).get("published_at") or (release or {}).get("created_at"),
        "has_release": bool(release or tags),
        "security_md": has_security_md,
        "issues_disabled": issues_disabled,
        "issue_hits": scan_issues(issues),
        "issue_count": len(issues),
        "issue_comment_count": sum(num(i.get("comments")) for i in issues if isinstance(i, dict)),
        "gaps": gaps,
        "lookalike": None,
    }
    if expect_name:
        q = urllib.parse.quote(f"{expect_name} in:name")
        found = fetch_json(f"{API}/search/repositories?q={q}&sort=stars") or {}
        for item in found.get("items", []):
            same = item.get("name", "").lower() == expect_name.lower() and item.get("full_name", "").lower() != full.lower()
            if same and num(item.get("stargazers_count")) >= 10 * max(num(facts["repo"]["stars"]), 1):
                facts["lookalike"] = {"full_name": item["full_name"], "stars": item["stargazers_count"]}
                break
    return facts


def evaluate(facts, now):
    r, o = facts["repo"], facts["owner"]
    out = []
    stars = num(r.get("stars"))

    def add(id_, sev, title, evidence):
        out.append({"id": id_, "severity": sev, "title": title, "evidence": evidence})

    repo_age = age_days(r.get("created_at"), now)
    owner_age = age_days(o.get("created_at"), now)
    if repo_age is not None and repo_age < 30 and stars >= 100:
        add("P001", "high", "New repo with inflated stars", f"created {repo_age} days ago, {stars} stars")
    if owner_age is not None and owner_age < 90 and stars >= 100:
        add("P002", "high", "New owner account with inflated stars", f"owner {o.get('login')} created {owner_age} days ago, repo has {stars} stars")
    if (repo_age is not None and repo_age < 30) or (owner_age is not None and owner_age < 30):
        add("P003", "medium", "Repo or owner is new, low trust", f"repo {repo_age} days old, owner {owner_age} days old")
    hits = facts.get("issue_hits") or []
    if hits:
        sev = "high" if any(h["malicious"] for h in hits) else "medium"
        shown = [f"{h['title']} {h['url']} [{h['state']}] ({', '.join(h['keywords'])})" for h in hits[:10]]
        add("P004", sev, f"{len(hits)} recent issue(s) mention security keywords", "; ".join(shown))
    if r.get("fork"):
        add("P005", "medium", "Repo is a fork, not the original", f"fork of {r.get('parent')} ({r.get('parent_stars')} stars)")
    if facts.get("lookalike"):
        la = facts["lookalike"]
        add("P006", "medium", f"Possible impersonation of {la['full_name']}", f"{la['full_name']} has {la['stars']} stars, this repo has {stars}")
    if not r.get("license"):
        add("P007", "low", "No license", "license field empty")
    push_age = age_days(r.get("pushed_at"), now)
    if r.get("archived") or (push_age is not None and push_age > 365):
        add("P008", "low", "Archived or no push in 365 days", f"archived={r.get('archived')}, last push {push_age} days ago")
    if stars < 10 and not facts.get("has_release"):
        add("P009", "low", "Few stars and no releases", f"{stars} stars, no release or tag")
    if num(o.get("followers")) == 0 and num(o.get("public_repos")) < 3:
        add("P010", "medium", "Owner has no followers and few repos", f"{o.get('login')}: {num(o.get('followers'))} followers, {num(o.get('public_repos'))} public repos")
    if facts.get("issues_disabled"):
        add("P011", "medium", "Issues are disabled: no public security reports can exist", "has_issues is false or the issues endpoint returned 410")
    out.sort(key=lambda f: (-SEV[f["severity"]], f["id"]))
    return out


def exit_code(findings):
    top = max((SEV[f["severity"]] for f in findings), default=-1)
    return {2: 2, 1: 1}.get(top, 0)


NOTICE = ("Stars, installs and reviews can be faked. This check is evidence, not proof. "
          "The web-search creator check in SKILL.md is still required.")


def render(facts, findings):
    s = sanitize
    r, o = facts["repo"], facts["owner"]
    lines = [
        f"repo: {s(r['full_name'])}  stars={s(r['stars'])} forks={s(r['forks'])} watchers={s(r['watchers'])} open_issues={s(r['open_issues'])}",
        f"      created={s(r['created_at'])} pushed={s(r['pushed_at'])} archived={r['archived']} fork={r['fork']}"
        + (f" parent={s(r['parent'])} ({s(r['parent_stars'])} stars)" if r["fork"] else ""),
        f"      license={s(r['license'])} default_branch={s(r['default_branch'])}",
        f"      description={s(r['description'])}",
        f"owner: {s(o['login'])} ({s(o['type'])}) created={s(o['created_at'])} followers={s(o['followers'])} public_repos={s(o['public_repos'])}",
        f"       name={s(o['name'])} blog={s(o['blog'])} company={s(o['company'])}",
        f"contributors (first page): {facts['contributors']}  latest release: {s(facts['latest_release'])}  SECURITY.md: {facts['security_md']}",
        f"security-keyword issues in last 100: {len(facts['issue_hits'])}",
    ]
    for h in facts["issue_hits"][:10]:
        lines.append(f"  - [{s(h['state'])}] {s(h['title'])} {s(h['url'])}")
    if facts["gaps"]:
        lines.append("not checked: " + "; ".join(s(g) for g in facts["gaps"]))
    lines.append(f"\nfindings: {len(findings)}")
    for f in findings:
        lines.append(f"[{f['severity'].upper():6}] {f['id']} {s(f['title'])}\n         {s(f['evidence'], 800)}")
    lines.append(f"\n{NOTICE}")
    return "\n".join(lines)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        sys.exit(3)


def run(argv):
    ap = Parser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("repo")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--expect-name")
    a = ap.parse_args(argv)
    owner, repo = parse_repo(a.repo)
    facts = collect(owner, repo, a.expect_name)
    findings = evaluate(facts, datetime.now(timezone.utc))
    if a.json:
        print(json.dumps({"facts": facts, "findings": findings, "notice": NOTICE}, indent=2))
    else:
        print(render(facts, findings))
    return exit_code(findings)


def main(argv=None):
    return _net.guard(run, argv)


if __name__ == "__main__":
    sys.exit(main())
