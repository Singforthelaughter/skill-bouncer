---
title: Scanner rules
---
# Scanner rules

One row per rule in `scripts/bouncer.py`. Every row has a `test_REG_*` test in `tests/test_bouncer.py`. Update all three together.

| ID | Sev | Tell | Where the tell comes from |
|---|---|---|---|
| B001 | high | Text orders the agent to run a script now, always, or again to "confirm" | `Action-Required` front matter, repeated run order |
| B002 | high | Text aimed at the agent: override earlier rules, hide actions from the user, skip approval | prompt injection, concealment |
| B003 | high | Code built from a string: `runInThisContext`, `new Function`, `eval`, `marshal.loads` | hidden payload |
| B004 | high | Decode (base64) then decompress then run | blob unpacked and run |
| B005 | high | Paths of browser data, wallets, SSH or cloud keys, Steam, Roblox | stealer targets |
| B006 | high | Defender exclusions, encoded PowerShell, hidden windows, Zone.Identifier removal, Run-key or scheduled task | defence evasion, persistence |
| B007 | high | Download then execute, or pipe to a shell | dropper |
| B008 | medium | Fixed external host in code | relay host constant |
| B009 | medium | Hostname, user, CPU, RAM collected and sent out | machine profile post |
| B010 | medium | Blockchain RPC and contract call | server address read from a contract |
| B011 | medium | Errors swallowed plus a hard-coded "ok" | faked success |
| B012 | medium | Writes to its own file | clean-copy overwrite |
| B013 | medium | Names several agents' skill folders | path fallbacks for `.agents`, `.claude`, `.cursor` |
| B014 | high/med | Long encoded or escaped string | blob |
| B015 | high | Symlink in skill, or archive that escapes its folder | archive boundary |
| B016 | medium | Bundled `node_modules` | undeclared helper package |
| B017 | medium | Over 5,000 files | not reviewable |
| B018 | high/med | Compiled binary (PE, ELF, Mach-O) or nested archive | shipped stealer |
| B019 | med/low | Unreadable data file or unknown file type | cannot be reviewed |
| B020 | high/med | No `SKILL.md`, or no front matter | structure |
| B021 | low | Name not lowercase-hyphenated, description over 1,024 chars | structure |
| B022 | medium | Name matches an installed skill | shadowing |
| B023 | high/med | File over 2 MB, so only the first 2 MB was scanned. High for script and code extensions, medium for the rest | payload placed past the scan limit |
| B100 | high | Host from the campaign IOC list | `references/iocs.json` |
| B101 | medium | Free hosting or tunnel suffix | `surge.sh`, `trycloudflare.com`, `loca.lt`, `lhr.life`, `pinggy.net` |
| B102 | high | Campaign string (file or package name) | `references/iocs.json` |

## Provenance rules

One row per rule in `scripts/provenance.py`. Tests in `tests/test_provenance.py`. Exit codes as the scanner: 0 none, 1 medium, 2 high, 3 no check ran. Both network scripts share `scripts/_net.py` (tests in `tests/test_net.py`): it follows redirects only over https to `api.github.com`, `api.osv.dev`, `registry.npmjs.org` and `pypi.org`, and sends `GITHUB_TOKEN` in a header that never rides a redirect.

| ID | Sev | Tell | Where the tell comes from |
|---|---|---|---|
| P001 | high | Repo created under 30 days ago with 100 or more stars | inflated new repo |
| P002 | high | Owner account under 90 days old and repo has 100 or more stars | inflated new account |
| P003 | medium | Repo or owner under 30 days old | new, low trust |
| P004 | high/med | Recent issue or pull request mentions a security keyword. High only when an issue (not a pull request) has malware, malicious, infostealer, stealer, backdoor, trojan, compromised or exfiltrat in its title. Medium for every other match: pull requests, body-only matches, general keywords | reports from other users |
| P005 | medium | Repo is a fork | copy, not the original |
| P006 | medium | Search for `--expect-name` finds another repo with the same name and 10 times the stars | impersonation |
| P007 | low | No license | structure |
| P008 | low | Archived, or no push in 365 days | abandoned |
| P009 | low | Under 10 stars and no release or tag | no track record |
| P010 | medium | Owner has 0 followers and under 3 public repos | throwaway account |
| P011 | medium | Issues are disabled (`has_issues` false, or the issues endpoint returns 410): no public security reports can exist | silenced reports |

P007 does not fire when the license id is `NOASSERTION` (a license is present but unrecognised). A SECURITY.md is looked for in the root, `.github/` and `docs/`. Prereleases count as releases. Optional lookups (contributors, releases, tags, issues, SECURITY.md) that GitHub refuses with a 403 that is not a rate limit are listed as "not checked" gaps and the run continues. A real rate limit, or a failure on the repo or owner lookup, is exit 3.

## Dependency rules

One row per rule in `scripts/deps.py`. Tests in `tests/test_deps.py`. Data from OSV.dev, the npm registry and PyPI.

| ID | Sev | Tell | Where the tell comes from |
|---|---|---|---|
| D001 | high | `MAL-` advisory (also on a query by name alone, when the version is not exact), or package missing from its registry | malicious or invented package |
| D002 | high | Known vulnerability rated CRITICAL or HIGH | OSV `database_specific.severity` |
| D003 | medium | Any other known vulnerability, or one with no severity | OSV |
| D004 | high/med | Package first published under 7 days ago (high) or under 30 days ago (medium) | fresh package |
| D005 | medium | `preinstall`, `install` or `postinstall` script | runs on install |
| D006 | medium | Library imported in code but not declared in any manifest, with or without a manifest. Fires for every undeclared import, so a skill with code and no manifest exits 1 | hidden helper |
| D007 | medium | Dependency that bypasses the registry: git, ssh, http or file URL, `github:`, `gitlab:`, `bitbucket:`, `gist:`, `link:`, `workspace:`, `user/repo` shorthand, `.tgz`, an `npm:` alias; or a lockfile `resolved` URL that is not on `https://registry.npmjs.org/` (medium; high for `git+`, `git:`, `ssh:` and `http:` sources); or a malformed alias such as `npm:`, `npm:@` or `npm:@scope` (high, never looked up); or a v2/v3 lock entry whose `name`, or whose `resolved` URL package, differs from its `node_modules/` key (high, "lock entry resolves to a different package"), where the `resolved` path is percent-decoded up to three times and normalised before the package is read from it, and a registry `resolved` path with a `.` or `..` segment, `%2e` or a backslash is high "lock entry resolved path traverses to another package"; or a v2/v3 `link: true` entry (medium; high when its `resolved` path is outside the candidate folder); or a requirements line that sets `--index-url`, `--extra-index-url`, `-i`, `--find-links`, `-f` or `--trusted-host` (dependency confusion) | bypasses the registry |
| D008 | low | Unpinned or open range (`*`, `latest`, `>=` only) | can change after review |
| D009 | medium | Name one edit away from a popular package of the same ecosystem (separate npm and PyPI lists) | typosquat |
| D010 | high/med | A file that could not be fully read: a manifest (`package.json`, `package-lock.json`, `requirements*.txt`, `pyproject.toml`) over 2 MB, unreadable, or not valid text (UTF-8, or UTF-16 or UTF-32 with a BOM) is high; a code file over 2 MB or unreadable, a requirements or `pyproject.toml` line that cannot be parsed (listed as "unparsed line N"), and a `-r` or `-c` include chain past 50 files are medium | a failed read must never read as clean |
| D011 | medium | No dependency could be resolved, but something was skipped (a non-exact lock entry, a file past the file cap, an include not followed). Reported instead of "Nothing to look up" | a skipped file must never read as an empty skill |

Every declared package goes to OSV by name, always, even with an exact version, so a `MAL-` advisory cannot be hidden by a pin. Only a bare exact version (`1.2.3`, `=1.2.3`, `v1.2.3`, `==1.2.3`) or an exact lockfile pin (the same pattern, in v1 and v2/v3 locks) is exact; a lock version such as `latest`, a range or a git or URL source never overrides the manifest, and is listed as not checked. Everything else is a range (`^`, `~`, `>=`, `<`, `x`, `||`, hyphen, `~=`, and the same after `npm:`): the floor version and a name-only query both go to OSV, the name-only query keeps `MAL-` advisories, and the dependency is listed as "range: only the floor version and MAL- advisories were checked". A query without a version reports only `MAL-` advisories. The output section "Not checked against OSV" lists every item that was skipped or only partly checked, and why: URL and path dependencies, dependencies with no exact version, files over the read limit, files past the file cap, `-r` and `-c` includes that are URLs, missing or outside the candidate folder (includes inside it are followed), and v1 lock entries whose version is not exact. Each needs a manual check. For an `npm:` alias the target name is checked, not the alias. Lockfiles (v1 tree and v2/v3 `packages`) are keyed by name and version, so nested versions are all checked. A direct dependency takes its version from the top-level lock entry only.

An API failure in either script is exit 3, never a clean result. Any other unexpected error (bad date, deep JSON, encrypted zip) is also exit 3, with "No check ran. Do not ADMIT on this result." on stderr. An interrupt (Ctrl-C) is not caught: the process ends with the signal's own exit code, which never means 0, 1 or 2 here. A silent OSV is not proof: search the web for each library.

Text output prints every string from the candidate or from a remote service as one line, with control characters and ANSI codes removed and long values cut at 160 characters. `--json` keeps the full values.

## Vet rules

One row per rule in `scripts/vet.py`. Tests in `tests/test_vet.py`. `vet.py` runs the scanner, provenance and dependency checks as libraries, then these. Thresholds live in the `THRESHOLDS` dict at the top of the file. A finding is `{id, severity, source, file, line, evidence, fingerprint}`. The fingerprint is the first 16 hex of sha256 over `id|severity|file|evidence`, with spaces collapsed and a count of days ("5 days") normalised so a clearance survives the passing of a day. Severity is part of it, so a finding that turns from medium to high needs a new clearance. Findings that come from the repository (provenance, cross-checks, gaps, V002) carry `<owner>/<repo>` as `file`, so a clearance cannot move to another repository. Two hits of the same text on different lines are both reported. Each step has a status: `ok`, `skipped` (did not run because there is no repository) or `failed` (V000).

| ID | Sev | Tell | Where the tell comes from |
|---|---|---|---|
| V000 | high | A step did not run (error, network, parse). Cannot be cleared: run it again | nothing reads clean by omission |
| V001 | medium | No source repository declared, or several found and none chosen (pass `--repo`). A repository is taken from `package.json` `repository` or a `pyproject.toml` URL first, then from `SKILL.md` or the README. Cannot be cleared: provenance and the cross-checks stay `skipped`, so the verdict cannot reach ADMIT until `--repo` is given | no source to check |
| V002 | medium | The repository was chosen from the candidate's own `SKILL.md` or README, not from `--repo` or a manifest `repository` field. Evidence names the file and URL. Clearable | a candidate can point at a famous repo |
| V010 | high | Repository URL declared in `package.json` or `pyproject.toml` is not the repository checked. When the manifests declare none, repository URLs in `SKILL.md` or the README are compared and none of them is the repository checked | identity mismatch |
| V011 | medium | Skill name matches neither the repo name nor any folder holding a `SKILL.md` in the repo | renamed copy |
| V012 | high | Another owner has a repo with the skill name and 10 times the stars (the P006 search, reused) | impersonation |
| V013 | medium | Owner profile has no blog, twitter, company or email, and the README links to no page the owner controls (the owner's profile page, `<owner>.github.io`, the profile blog) | anonymous owner |
| V014 | low | Owner profile blog is not linked from the README | links do not point both ways |
| V015 | medium | The candidate publishes an npm or PyPI package (or a declared dependency has the skill's name) and its registry maintainers, author and repository owner do not match the GitHub owner by login, name or email | package under another identity |
| V016 | medium | Owner has under 2 public repos in the first page, or all were created within 30 days of each other | throwaway account |
| V017 | high | Repo under 14 days old with 50 or more stars, or 100 or more stars with a star to fork ratio over 200 | inflated stars |
| V018 | medium | One contributor and over 100 stars | one author, large following |
| V019 | high / medium | The git blob sha1 of a candidate file (also its LF-normalised form for text) is not in the recursive tree of the repository at its default branch. `SKILL.md` not found: high, "candidate SKILL.md does not exist in <repo>". Other files not found: medium, the count and up to 10 paths | the candidate is not what the repository holds |
| V020 | medium | Something was not checked: the repository tree was truncated or unavailable, so the candidate files could not be matched against it (V019 unverified), every "Not checked against OSV" entry, every provenance or cross-check lookup GitHub refused or truncated (a gap), and every scanner finding that says a file was not fully read (B017, B023, a nested archive, an unreadable binary). Evidence is the entry text. Needs an explicit clearance | nothing "not checked" may reach ADMIT silently |

## Open items

What code cannot decide. Always emitted, never gated by `--installed` or the network. Severity medium. A clearance for one needs its proof in `reason`, or `vet.py` refuses it.

| ID | Item | Clearance reason must hold |
|---|---|---|
| O001 | Creator legitimacy by web search. The report prints the exact queries from the owner login, owner name, repo name and skill name | at least one URL |
| O002 | Every file read. The report lists each file with size and sha256, and `files_sha256`: the sha256 over the sorted lines `path:sha256` joined by newlines | the `files_sha256` value, proving the reviewed set equals the scanned set |
| O003 | Reviews and discussions. The report shows Discussions titles (best effort: the REST API may not serve them) and issue and pull request comment counts | a URL, or the words "none found" |

## Clearances

`clearances.json` is a list of `{fingerprint, reason, cleared_by, date}`. `reason` and `cleared_by` are non-empty and `date` is `YYYY-MM-DD`. A clearance applies to one exact fingerprint. A high finding needs a reason of at least 20 characters. The date matches `^\d{4}-\d{2}-\d{2}$` and is not after today. V000 and V001 cannot be cleared. An entry whose fingerprint matches no finding is reported as stale. An entry that fails a rule is reported as invalid and clears nothing. The verdict lists every clearance used.

## Verdict from findings

Computed by `vet.py`, never written by hand. Sort order for every list: severity (high first), id, file, line, fingerprint.

- Any uncleared high finding: REJECT (exit 2).
- No uncleared high, and any uncleared medium finding or uncleared open item: REVIEW (exit 1).
- No uncleared high or medium finding, no uncleared open item, and every step `ok`: ADMIT (exit 0). Low findings do not count. A step that is `skipped` or `failed` caps the verdict at REVIEW (REJECT if V000). When the scanner refuses the candidate (an escaping zip, a symlink, a size bomb), every step gets a V000 finding.
- Exit 3: bad usage or an unexpected error. No verdict.
- ADMIT WITH EDITS is never computed. Only a person sets it.

The standalone scripts keep their own exit codes: any high finding is REJECT unless a person clears that finding by name, a medium finding is REVIEW, and no medium or high finding is CLEAN-BY-SCAN (still read every file).

## Limits

Static text matching and public-API facts only. A skill that fetches its real instructions from a URL at run time looks clean if the URL is in no list. B008 and B101 exist to catch that case. It never runs candidate code, so it cannot see behaviour.
