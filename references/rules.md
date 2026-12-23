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

## Verdict from findings

- Any high finding, from the scanner or a P or D rule: REJECT, unless a person clears that finding by name.
- Medium findings, no high: REVIEW. A person reads each one in context. A medium finding the person clears (names it and writes the reason in the verdict) no longer blocks ADMIT. See Verdicts in `SKILL.md`.
- No medium or high (low only, or none): CLEAN-BY-SCAN. Still read every file.

## Limits

Static text matching only. A skill that fetches its real instructions from a URL at run time looks clean if the URL is in no list. B008 and B101 exist to catch that case. It never runs candidate code, so it cannot see behaviour.
