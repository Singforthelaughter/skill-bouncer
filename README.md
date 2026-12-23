# skill-bouncer

An agent skill that vets a third-party skill before you install it. It checks structure, scans for credential access, network exfiltration, destructive commands, obfuscation and prompt injection, checks overlap with installed skills, then returns ADMIT, ADMIT WITH EDITS or REJECT.

## Install

Copy this folder into your agent's skills directory (for Hermes: `~/.hermes/skills/skill-bouncer`).

See `SKILL.md` for the procedure and `references/verdict-template.md` for the report format.
