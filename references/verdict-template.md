# Skill Bouncer verdict

Filled by `scripts/vet.py`. Code computes the verdict. Nobody types it. ADMIT WITH EDITS is never computed: only a person sets it, in chat, after reading this report.

- Skill: `{{skill}}`
- Source: `{{source}}`
- Repository checked: `{{repository}}`
- Repository URLs found in the candidate: {{declared}}
- Steps: {{steps}}
- Files scanned: {{file_count}}, files_sha256 `{{files_sha256}}`
- Verdict: **{{verdict}}** (exit code {{exit_code}})

A step marked `failed` has a V000 finding above. A step marked `skipped` did not run because no repository was found (V001, not clearable): pass `--repo` with the repository you were given and run again. ADMIT needs every step `ok`, so any other status caps the verdict at REVIEW. Exit 3 means no verdict: fix the cause and run again.

## Findings ({{finding_count}})

{{findings_table}}

## Open items

Code cannot decide these. Each stays open until a person clears it in clearances.json.

{{open_items}}

Web searches to run for O001:

{{queries}}

O003 data:

{{reviews}}

O002 file list, every file the scan read:

{{file_list}}

## Clearances used

{{clearances_table}}

## Stale clearances (no finding has this fingerprint now)

{{stale_clearances}}

## Invalid clearances (refused)

{{invalid_clearances}}

## Next step

{{next_step}}

Generated {{generated_at}}
