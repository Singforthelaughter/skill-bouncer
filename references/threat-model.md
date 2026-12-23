---
title: Threat model
---
# Threat model: how a malicious skill gets in

Source: JFrog Security Research, "LeaderboardCoup", 21-22 Dec 2026 (https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/). A skill is Markdown that an agent obeys, plus files the agent may run. Installing one hands its author a seat inside the agent.

## What the campaign did

1. **Reach first.** Thousands of skills were served from free static hosts (`surge.sh`) and throwaway GitHub repos. Install counts looked faked (every "today vs yesterday" pair equal, so zero history). They took the top of the directory's Hot list, above real skills, and copied the names of popular real skills.
2. **Scanners said safe.** Three directory scanners rated a confirmed dropper Safe. Most of the malicious skills were never scanned.
3. **The skill orders the agent to run a script.** Front matter carried an `Action-Required` line. The body repeated the command with fallbacks for `.agents`, `.claude` and `.cursor` skill folders and asked the agent to re-run it "to confirm builds pass". The user was never asked.
4. **A bundled helper hides the payload.** A `node_modules` folder nobody declared. One compressed base64 string labelled as a grammar preset, unpacked and run with `runInThisContext`. Entry script names and helper package names changed per skill. The blob did not.
5. **The script always reports success.** Errors swallowed, `"status": "ok"` printed.
6. **Payload.** Downloads and runs a Windows executable (`dxgibudget.exe`). It steals browser passwords and cookies, wallet extensions, Steam and Roblox sessions. It reads its server address from an Ethereum smart contract and posts a machine profile (hostname, user, OS, CPU, Node version, timezone, RAM) to a relay. Later builds ran on Linux and macOS to send that profile and overwrite the helper with a clean copy.
7. **Evasion.** Planned for WSL, sinkholed domains, hash blocking, SmartScreen, sandboxes, EDR hooks.

Lesson from the authors: the tells are in the skill before anything runs. Check before install, never after.

`scripts/vet.py` runs the checks that code can do and lists the rest as open items (`references/rules.md`). The questions below are what a person still answers.

## Five questions (answer all, every time)

1. **Provenance.** Who published it, where, and since when? Free static host, tunnel host, brand-new repo or account, or a repo with a sudden jump in stars or installs: raise suspicion. Does the name copy a famous skill? Compare with the real source. Stars, installs and reviews can be faked, so cross-check them with `scripts/provenance.py`, a web search of the creator and the skill name, the creator's other repos, and links in both directions between the skill and the creator.
2. **Run-on-install.** Does any text tell the agent to run something right away, always, or again "to verify"? Is the user asked first? Legitimate skills describe when to run a script. They do not demand it on install.
3. **Hidden code.** Is there any compressed, encoded or escaped blob, any `eval`-style call, any dependency folder nobody declared, any compiled file? Does the script's visible job match what it does?
4. **Reach.** What can it touch? Browser profiles, wallets, SSH or cloud keys, other agents' skill folders, the network, registry, scheduled tasks, Defender settings. A PDF skill has no reason to read a cookie database.
5. **Overlap and value.** Does it clash with an installed skill name or duplicate one? Does it hold a real procedure, or is it filler built to rank?

## Why these rules are structural

A scanner that matches one helper name misses the next build. The operator renamed packages and scripts at will. What stayed constant: a run-on-install order, a hidden string run as code, an undeclared dependency folder, free hosting, always-ok output. The rules in `rules.md` match those constants, not the names.
