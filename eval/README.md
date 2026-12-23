# Evaluation labels

A local web page for building the ground truth that skill-bouncer is scored against. You label third-party agent skills as safe or unsafe. Every label is saved to disk at once and pushed to GitHub automatically.

## 1. What this is

- **safe**: a person reviewed the files and found nothing malicious.
- **unsafe**: known or confirmed malicious or deceptive.
- There is no third label. A skill you have not judged stays unlabeled.

Goal: at least 100 labels, with both classes well represented (aim for 40 or more of each). The page warns when one class falls under 30% of the labeled set.

Label from evidence: your own reading of the files, a published report, a takedown notice. Do not label from skill-bouncer's output. That makes the evaluation circular.

## 2. Run

```
python eval/server.py --open
```

Then open http://127.0.0.1:8765 if the browser did not open.

Requirements:

- Python 3.8 or newer. Standard library only.
- git, with `git config user.name` and `git config user.email` set.
- Push credentials for the repo. For the Singforthelaughter repo run `gh auth switch -u Singforthelaughter`, or use a personal access token in your credential helper.

Options: `--port 8765`, `--open`, `--no-push`, `--push-branch eval-labels`, `--data DIR`. The server listens on 127.0.0.1 only.

## 3. Adding skills

- Top form: name, source URL, label (Safe, Unsafe or Unlabeled), notes, optional evidence URL. Press Enter or Add.
- Bulk import: paste one skill per line as `name | url | safe`, `name | url | unsafe` or `name | url |` for unlabeled. Tabs and commas also work. Blank lines and lines starting with `#` are skipped. A blank label never clears an existing label.
- Only http and https URLs are accepted. The URL is the identity of a skill: `HTTPS://www.GitHub.com/o/r.git/` and `https://github.com/o/r` are the same skill. Adding it again through the Add form changes nothing: the existing row keeps its label, notes and evidence, the page says "already exists" and highlights it. A blank label on the Add form never clears anything. To change a row, use its label buttons or edit its notes and evidence fields.
- `eval/data/example-import.txt` holds three fake lines on `example.invalid`. Try the import with it, then delete those rows and the file. They are not real skills.

## 4. Labelling workflow

1. Add skills, or import a list.
2. Open the source, read the files, decide.
3. Click SAFE or UNSAFE on the row, or use the keys. Click the active button again to clear it. Add notes and an evidence URL while you remember why.
4. Watch the "N / 100 labeled" bar and the balance warning.

| Key | Action |
| --- | --- |
| `j` / Down | next row |
| `k` / Up | previous row |
| `s` | mark selected SAFE |
| `u` | mark selected UNSAFE |
| `x` | clear the label |
| `/` | focus search |
| `n` | focus the add form |
| Esc | leave a text field |

"Next unlabeled" jumps to the next row without a label. Auto-advance (on by default) moves to the next unlabeled row after you label one.

## 5. Autosave and auto-push

- Every click is a POST. The server writes the file before it answers. Each row shows "saved" or "NOT SAVED - Retry". A failed save stays on screen until you retry it.
- Files: `eval/data/labels/<id>.json`, one per label, sorted keys, stable bytes. `<id>` is the first 12 hex characters of the SHA-1 of the normalised URL. One file per label means two people rarely touch the same file.
- After a write the server waits 8 seconds for quiet, then runs `git add eval/data/labels`, `git commit -m "eval: update labels (<labeled>/<total> labeled)"` and `git push origin eval-labels`. It never stages anything else, never force-pushes and never commits to main or master.
- On start the server moves a clean working tree onto `eval-labels`. If the branch does not exist yet, it is created from `origin/main` when that ref exists and your current HEAD has no commits that are not in it. Otherwise it is created from the current HEAD and the page shows an orange warning, because commits that are in HEAD and not in `origin/main` will be pushed to `eval-labels`. If the tree is not clean it leaves git alone, shows an orange banner with the command to run, and saving still works. If you start already on `eval-labels` with changes outside `eval/data/labels`, push is turned off with the same banner.
- Git commands that touch the working tree (`add`, `commit`, `pull --rebase`, `rebase --abort`) run while the label store is locked, so a save waits instead of colliding with a rebase. A failed or timed-out `pull --rebase` is always aborted.
- Each label file has `updated_at`, set by the server on every write, including a clear. A file without it is read as if `updated_at` equals `added_at`.
- If the push is rejected as non-fast-forward, it runs `git pull --rebase origin eval-labels` once and pushes again.

Sync chip in the header:

| Chip | Meaning |
| --- | --- |
| saved | written to disk, nothing waiting |
| pending push in Ns | push starts in N seconds |
| pushing... | git is running |
| pushed abc1234 | remote has commit abc1234 |
| push failed - retry | last push failed, hover for the message. Retries after 30 s, then 1, 2, 4, then every 5 minutes. Click the chip to retry now |
| push off | auto-push is disabled, see the banner |

On `push failed`: read the message. Typical causes are no credentials (`gh auth status`), no git identity, or a conflicting rebase. Your labels are safe on disk. Fix the cause. The next retry pushes everything.

When you are done, open a pull request from `eval-labels` into `main`. For two labelers, each uses their own clone and their own branch (`--push-branch eval-labels-alice`) and merges through a pull request.

## 6. Data safety

- Do not keep the clone under OneDrive, iCloud, Dropbox or Google Drive. Sync clients can corrupt files mid-session. The server prints a warning and the page shows a red banner if the path looks like one.
- Writes go to a temporary file in the same folder, are flushed and synced, then renamed into place. A crash leaves the old file or the new file, never half of one.
- A label file that cannot be read is skipped, copied to `eval/data/corrupt/`, and listed in a banner. Nothing is deleted.
- The browser keeps a copy of your labels in localStorage, per page origin and data folder. If the folder loses labels the page re-sends them and shows "recovered N labels". Recovery never undoes a deletion and never overwrites a newer record: the server keeps a list of deleted ids in `eval/data/deleted.json` (local, not committed) and recovery skips those ids, deleting a row also drops its unsent saves, and an unsent save is replayed only if the server record has not changed since. Adding the same URL again removes its id from the list. A row deleted in another clone and arriving by `git pull` is not in this list, so this page can bring it back if its copy still has the row.
- `--no-push` saves locally and never runs git.

## 7. Exporting, and what comes next

Export CSV or Export JSON from the page. Spreadsheet formulas in cells are neutralised with a leading `'`.

Next, not part of this tool: a scorer that runs `scripts/bouncer.py` and friends against each labeled URL and reports precision and recall against these labels.

## 8. Troubleshooting

- Blank page or dead buttons: open the browser console (F12). Run `python -m unittest tests.test_eval_server`, which syntax-checks the page script when Node is installed.
- "Cannot listen on 127.0.0.1": the port is in use. Pass `--port 8766`.
- push failed with "git identity missing": run `git config user.name "Your Name"` and `git config user.email you@example.com`.
- Orange banner "working tree not clean": commit or stash, run `git checkout eval-labels`, restart.
- Page says 403: open it as `http://127.0.0.1:<port>` or `http://localhost:<port>` with the port the server printed.
