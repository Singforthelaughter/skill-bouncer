# Skill Bouncer verdict

- Skill: `<name>`
- Source: `<url or path>`, found via `<directory / search / friend / agent>`
- Scanned with: `python scripts/bouncer.py`, exit code `<0|1|2|3>`
- Exit 3 means no scan ran: fix the invocation and re-scan before any verdict.
- Provenance: `python scripts/provenance.py`, exit code `<0|1|2|3>`
- Dependencies: `python scripts/deps.py`, exit code `<0|1|2|3>`
- Exit 3 on any check means it did not run: fix and re-run before any verdict. An interrupt (Ctrl-C) is not an exit code of this tool: re-run.
- B023 (file over 2 MB, partly scanned) or D010 (file not read) or D011 (nothing resolved, something skipped): read that file by hand and record it.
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
- Optional lookups listed as "not checked" (for example contributors), and P011 if issues are disabled:
- P findings and what was done about each:

## Dependencies
- Libraries declared, and manifests read:
- Each library confirmed real (maintainers, age, downloads); web search done where OSV was silent:
- Every item in the "Not checked against OSV" section, and how it was checked by hand:
- D findings and what was done about each:

## Findings
A medium or high finding counts as cleared only when a person names it and writes a reason that rests on a fact they checked (see Verdicts in `SKILL.md`).

| Sev | Rule | File:line | Issue | Cleared by person? (reason) |
|---|---|---|---|---|

## Required edits
- ...

## Next step
User confirms before any copy into a skills directory.
