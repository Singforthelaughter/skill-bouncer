# Skill Bouncer verdict

- Skill: `<name>`
- Source: `<url or path>`, found via `<directory / search / friend / agent>`
- Scanned with: `python scripts/bouncer.py`, exit code `<0|1|2|3>`
- Exit 3 means no scan ran: fix the invocation and re-scan before any verdict.
- Files read by a person or agent: `<n of n>`
- Verdict: ADMIT | ADMIT WITH EDITS | REJECT

## Five questions
1. Provenance:
2. Run-on-install:
3. Hidden code:
4. Reach:
5. Overlap and value:

## Findings
| Sev | Rule | File:line | Issue | Cleared by person? (reason) |
|---|---|---|---|---|

## Required edits
- ...

## Next step
User confirms before any copy into a skills directory.
