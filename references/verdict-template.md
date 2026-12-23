# Skill Bouncer verdict

- Skill: `<name>`
- Source: `<url or path>`, found via `<directory / search / friend / agent>`
- Scanned with: `python scripts/bouncer.py`, exit code `<0|1|2|3>`
- Exit 3 means no scan ran: fix the invocation and re-scan before any verdict.
- Provenance: `python scripts/provenance.py`, exit code `<0|1|2|3>`
- Dependencies: `python scripts/deps.py`, exit code `<0|1|2|3>`
- Exit 3 on any check means it did not run: fix and re-run before any verdict.
- Files read by a person or agent: `<n of n>`
- Verdict: ADMIT | ADMIT WITH EDITS | REJECT

## Five questions
1. Provenance:
2. Run-on-install:
3. Hidden code:
4. Reach:
5. Overlap and value:

## Provenance
- Creator and org, and how verified (web search, other repos, links both ways):
- Official source of this skill name, and whether this is it:
- Issues, discussions and reviews checked for security reports:
- P findings and what was done about each:

## Dependencies
- Libraries declared, and manifests read:
- Each library confirmed real (maintainers, age, downloads); web search done where OSV was silent:
- D findings and what was done about each:

## Findings
| Sev | Rule | File:line | Issue | Cleared by person? (reason) |
|---|---|---|---|---|

## Required edits
- ...

## Next step
User confirms before any copy into a skills directory.
