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
| B100 | high | Host from the campaign IOC list | `references/iocs.json` |
| B101 | medium | Free hosting or tunnel suffix | `surge.sh`, `trycloudflare.com`, `loca.lt`, `lhr.life`, `pinggy.net` |
| B102 | high | Campaign string (file or package name) | `references/iocs.json` |

## Provenance rules

One row per rule in `scripts/provenance.py`. Tests in `tests/test_provenance.py`. Exit codes as the scanner: 0 none, 1 medium, 2 high, 3 no check ran.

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

## Dependency rules

One row per rule in `scripts/deps.py`. Tests in `tests/test_deps.py`. Data from OSV.dev, the npm registry and PyPI.

| ID | Sev | Tell | Where the tell comes from |
|---|---|---|---|
| D001 | high | `MAL-` advisory, or package missing from its registry | malicious or invented package |
| D002 | high | Known vulnerability rated CRITICAL or HIGH | OSV `database_specific.severity` |
| D003 | medium | Any other known vulnerability, or one with no severity | OSV |
| D004 | high/med | Package first published under 7 days ago (high) or under 30 days ago (medium) | fresh package |
| D005 | medium | `preinstall`, `install` or `postinstall` script | runs on install |
| D006 | medium | Library imported in code but not declared in any manifest | hidden helper |
| D007 | medium | Dependency from a git URL, http URL, `github:` or a file path | bypasses the registry |
| D008 | low | Unpinned or open range (`*`, `latest`, `>=` only) | can change after review |
| D009 | medium | Name one edit away from a popular package | typosquat |

An API failure in either script is exit 3, never a clean result. A silent OSV is not proof: search the web for each library.

## Verdict from findings

- Any high finding, from the scanner or a P or D rule: REJECT, unless a person clears that finding by name.
- Medium findings, no high: REVIEW. A person reads each one in context.
- No medium or high (low only, or none): CLEAN-BY-SCAN. Still read every file.

## Limits

Static text matching only. A skill that fetches its real instructions from a URL at run time looks clean if the URL is in no list. B008 and B101 exist to catch that case. It never runs candidate code, so it cannot see behaviour.
