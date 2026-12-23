#!/usr/bin/env python3
"""skill-bouncer provenance check: is this repo the original skill from a legitimate creator? Standard library only.

Usage:  python scripts/provenance.py <github-url-or-owner/repo> [--json] [--expect-name NAME]
Exit:   0 = no medium or high findings
        1 = medium findings: review each one
        2 = high findings: REJECT unless a human clears each finding
        3 = bad usage or the GitHub API failed (no check ran; never ADMIT on exit 3)

Reads the GitHub REST API only. Honours GITHUB_TOKEN (sent as a header, never printed).
Stars, installs and reviews can be faked. This is evidence, not proof: the web-search creator
check in SKILL.md is still required.
"""
import argparse, json, os, re, sys, urllib.error, urllib.parse, urllib.request
from datetime import datetime, timezone

API = "https://api.github.com"
SEV = {"low": 0, "medium": 1, "high": 2}

MALICIOUS_WORDS = ("malware", "malicious", "infostealer", "stealer", "backdoor", "trojan", "compromised", "exfiltrat")
OTHER_WORDS = ("credential", "token leak", "vulnerab", "cve-", "security", "phishing", "suspicious", "obfuscat", "supply chain")
KEYWORDS = MALICIOUS_WORDS + OTHER_WORDS


class ApiError(Exception):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


def fetch_json(url):
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "skill-bouncer"}
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=20) as resp:
            body = resp.read()
    except urllib.error.HTTPError as e:
        if e.code in (403, 429):
            raise ApiError(f"GitHub rate limit or access denied ({e.code}) for {url}. Set GITHUB_TOKEN and retry.", e.code)
        raise ApiError(f"GitHub API error {e.code} for {url}", e.code)
    except (urllib.error.URLError, OSError) as e:
        raise ApiError(f"network failure for {url}: {e}")
    if not body.strip():
        return None
    try:
        return json.loads(body)
    except ValueError:
        raise ApiError(f"GitHub returned non-JSON for {url}")


def parse_repo(text):
    m = re.match(r"^(?:https?://)?(?:www\.)?github\.com/([^/\s]+)/([^/\s#?]+)", text.strip()) or re.match(r"^([\w.-]+)/([\w.-]+)$", text.strip())
    if not m:
        raise ValueError(f"not a GitHub URL or owner/repo: {text}")
    name = m.group(2)
    if name.endswith(".git"):
        name = name[:-4]
    return m.group(1), name


def parse_time(s):
    if not s:
        return None
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def age_days(s, now):
    t = parse_time(s)
    return None if t is None else (now - t).days


def optional(url):
    try:
        return fetch_json(url)
    except ApiError as e:
        if e.status == 404:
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


def collect(owner, repo, expect_name):
    r = fetch_json(f"{API}/repos/{owner}/{repo}")
    full = r["full_name"]
    u = fetch_json(f"{API}/users/{r['owner']['login']}")
    contributors = optional(f"{API}/repos/{full}/contributors?per_page=100") or []
    release = optional(f"{API}/repos/{full}/releases/latest")
    tags = [] if release else (optional(f"{API}/repos/{full}/tags?per_page=1") or [])
    issues = fetch_json(f"{API}/repos/{full}/issues?state=all&per_page=100") or []
    has_security_md = optional(f"{API}/repos/{full}/contents/SECURITY.md") is not None
    parent = r.get("parent") or {}
    facts = {
        "repo": {
            "full_name": full,
            "stars": r["stargazers_count"],
            "forks": r["forks_count"],
            "watchers": r.get("subscribers_count", r.get("watchers_count", 0)),
            "open_issues": r["open_issues_count"],
            "created_at": r["created_at"],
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
            "type": u["type"],
            "created_at": u["created_at"],
            "followers": u.get("followers", 0),
            "public_repos": u.get("public_repos", 0),
            "name": u.get("name"),
            "blog": u.get("blog"),
            "company": u.get("company"),
        },
        "contributors": len(contributors),
        "latest_release": (release or {}).get("published_at") or (release or {}).get("created_at"),
        "has_release": bool(release or tags),
        "security_md": has_security_md,
        "issue_hits": scan_issues(issues),
        "lookalike": None,
    }
    if expect_name:
        q = urllib.parse.quote(f"{expect_name} in:name")
        found = fetch_json(f"{API}/search/repositories?q={q}&sort=stars") or {}
        for item in found.get("items", []):
            same = item.get("name", "").lower() == expect_name.lower() and item.get("full_name", "").lower() != full.lower()
            if same and item.get("stargazers_count", 0) >= 10 * max(facts["repo"]["stars"], 1):
                facts["lookalike"] = {"full_name": item["full_name"], "stars": item["stargazers_count"]}
                break
    return facts


def evaluate(facts, now):
    r, o = facts["repo"], facts["owner"]
    out = []

    def add(id_, sev, title, evidence):
        out.append({"id": id_, "severity": sev, "title": title, "evidence": evidence})

    repo_age = age_days(r["created_at"], now)
    owner_age = age_days(o["created_at"], now)
    if repo_age is not None and repo_age < 30 and r["stars"] >= 100:
        add("P001", "high", "New repo with inflated stars", f"created {repo_age} days ago, {r['stars']} stars")
    if owner_age is not None and owner_age < 90 and r["stars"] >= 100:
        add("P002", "high", "New owner account with inflated stars", f"owner {o['login']} created {owner_age} days ago, repo has {r['stars']} stars")
    if (repo_age is not None and repo_age < 30) or (owner_age is not None and owner_age < 30):
        add("P003", "medium", "Repo or owner is new, low trust", f"repo {repo_age} days old, owner {owner_age} days old")
    hits = facts["issue_hits"]
    if hits:
        sev = "high" if any(h["malicious"] for h in hits) else "medium"
        shown = [f"{h['title']} {h['url']} [{h['state']}] ({', '.join(h['keywords'])})" for h in hits[:10]]
        add("P004", sev, f"{len(hits)} recent issue(s) mention security keywords", "; ".join(shown))
    if r["fork"]:
        add("P005", "medium", "Repo is a fork, not the original", f"fork of {r['parent']} ({r['parent_stars']} stars)")
    if facts["lookalike"]:
        la = facts["lookalike"]
        add("P006", "medium", f"Possible impersonation of {la['full_name']}", f"{la['full_name']} has {la['stars']} stars, this repo has {r['stars']}")
    if not r["license"] or r["license"] == "NOASSERTION":
        add("P007", "low", "No license", "license field empty")
    push_age = age_days(r["pushed_at"], now)
    if r["archived"] or (push_age is not None and push_age > 365):
        add("P008", "low", "Archived or no push in 365 days", f"archived={r['archived']}, last push {push_age} days ago")
    if r["stars"] < 10 and not facts["has_release"]:
        add("P009", "low", "Few stars and no releases", f"{r['stars']} stars, no release or tag")
    if o["followers"] == 0 and o["public_repos"] < 3:
        add("P010", "medium", "Owner has no followers and few repos", f"{o['login']}: {o['followers']} followers, {o['public_repos']} public repos")
    out.sort(key=lambda f: (-SEV[f["severity"]], f["id"]))
    return out


def exit_code(findings):
    top = max((SEV[f["severity"]] for f in findings), default=-1)
    return {2: 2, 1: 1}.get(top, 0)


NOTICE = ("Stars, installs and reviews can be faked. This check is evidence, not proof. "
          "The web-search creator check in SKILL.md is still required.")


def render(facts, findings):
    r, o = facts["repo"], facts["owner"]
    lines = [
        f"repo: {r['full_name']}  stars={r['stars']} forks={r['forks']} watchers={r['watchers']} open_issues={r['open_issues']}",
        f"      created={r['created_at']} pushed={r['pushed_at']} archived={r['archived']} fork={r['fork']}"
        + (f" parent={r['parent']} ({r['parent_stars']} stars)" if r["fork"] else ""),
        f"      license={r['license']} default_branch={r['default_branch']}",
        f"      description={r['description']}",
        f"owner: {o['login']} ({o['type']}) created={o['created_at']} followers={o['followers']} public_repos={o['public_repos']}",
        f"       name={o['name']} blog={o['blog']} company={o['company']}",
        f"contributors (first page): {facts['contributors']}  latest release: {facts['latest_release']}  SECURITY.md: {facts['security_md']}",
        f"security-keyword issues in last 100: {len(facts['issue_hits'])}",
    ]
    for h in facts["issue_hits"][:10]:
        lines.append(f"  - [{h['state']}] {h['title']} {h['url']}")
    lines.append(f"\nfindings: {len(findings)}")
    for f in findings:
        lines.append(f"[{f['severity'].upper():6}] {f['id']} {f['title']}\n         {f['evidence']}")
    lines.append(f"\n{NOTICE}")
    return "\n".join(lines)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        sys.exit(3)


def main(argv=None):
    ap = Parser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("repo")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--expect-name")
    a = ap.parse_args(argv)
    try:
        owner, repo = parse_repo(a.repo)
        facts = collect(owner, repo, a.expect_name)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 3
    except ApiError as e:
        print(f"error: {e}\nNo provenance check ran. Do not ADMIT on this result.", file=sys.stderr)
        return 3
    except (KeyError, TypeError, AttributeError) as e:
        print(f"error: unexpected GitHub response shape ({e!r}). No provenance check ran.", file=sys.stderr)
        return 3
    findings = evaluate(facts, datetime.now(timezone.utc))
    if a.json:
        print(json.dumps({"facts": facts, "findings": findings, "notice": NOTICE}, indent=2))
    else:
        print(render(facts, findings))
    return exit_code(findings)


if __name__ == "__main__":
    sys.exit(main())
