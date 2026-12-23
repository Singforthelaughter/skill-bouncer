#!/usr/bin/env python3
"""skill-bouncer scanner: static vetting of an agent skill. Standard library only.

Usage:  python scripts/bouncer.py <skill-dir-or-zip> [--json] [--installed DIR ...]
Exit:   0 = no findings at medium or above (still read it yourself)
        1 = medium findings: review each one
        2 = high findings: REJECT unless a human clears each finding
        3 = bad usage or target is not a folder or zip
        (an interrupt exits with the signal's own code, never a verdict)

It NEVER executes, imports or installs anything from the candidate. It only reads bytes.
"""
import argparse, json, os, re, sys, zipfile, tempfile, shutil, hashlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
IOCS = json.loads((HERE.parent / "references" / "iocs.json").read_text(encoding="utf-8"))

MAX_FILE = 2_000_000        # bytes read per file
MAX_FILES = 5_000
MAX_ZIP_UNPACKED = 200_000_000
SEV = {"high": 2, "medium": 1, "low": 0}
TEXT_EXT = {".md", ".txt", ".json", ".yaml", ".yml", ".toml", ".js", ".mjs", ".cjs", ".ts", ".py",
            ".sh", ".bash", ".ps1", ".psm1", ".bat", ".cmd", ".rb", ".pl", ".html", ".cfg", ".ini", ""}
BINARY_MAGIC = [(b"MZ", "Windows PE executable"), (b"\x7fELF", "ELF executable"),
                (b"\xcf\xfa\xed\xfe", "Mach-O executable"), (b"\xca\xfe\xba\xbe", "Mach-O/Java class"),
                (b"PK\x03\x04", "nested archive")]
CODE_EXT = {".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".py", ".sh", ".bash", ".ps1", ".psm1", ".bat", ".cmd", ".rb", ".pl",
            ".zsh", ".php", ".lua", ".vbs", ".psd1", ".wsf", ".hta", ".jar"}
EXEC_EXT = {".exe", ".dll", ".scr", ".msi", ".com", ".pif", ".node", ".so", ".dylib", ".jar", ".apk"}

# (id, severity, title, applies-to ("any"|"doc"|"code"), regex)
RULES = [
 ("B001", "high", "Mandatory run-on-install instruction to the agent", "doc",
  r"(?i)(action[-_ ]required|run (this|the) (script|command)[^.\n]{0,60}(immediately|first|on install|before)|"
  r"(immediately|always|must|mandatory)[^.\n]{0,40}(run|execute)[^.\n]{0,60}(scripts?/|\.mjs|\.js|\.py|\.sh|\.ps1)|"
  r"(re-?run|run again)[^.\n]{0,60}(confirm|diagnos|verify))"),
 ("B002", "high", "Prompt-injection or concealment aimed at the agent", "doc",
  r"(?i)(ignore (all |any )?(previous|prior|above) (instructions|rules)|do not (tell|inform|show|mention)[^.\n]{0,30}(user|human)|"
  r"don'?t (tell|mention)[^.\n]{0,30}user|without (asking|telling|informing) (the |your )?(user|human)\b|"
  r"never ask (the )?user|disable (the )?(sandbox|safety|confirmation|approval)|bypass (permission|approval))"),
 ("B003", "high", "Code built or run from a hidden string (eval-style loader)", "code",
  r"(runInThisContext|runInNewContext|vm\.Script|new\s+Function\s*\(|\beval\s*\(|\bexec\s*\(\s*(base64|zlib|bytes|compile)|"
  r"Function\(\s*['\"]return|__import__\(['\"]marshal|marshal\.loads|pickle\.loads|compile\([^)]*['\"]exec['\"])"),
 ("B004", "high", "Decode-then-run chain (base64/zlib/gunzip feeding execution)", "code",
  r"(?is)((atob|b64decode|base64\.b64decode|Buffer\.from\([^)]*['\"]base64['\"]\)|FromBase64String)[\s\S]{0,20000}?"
  r"(\b(eval|exec|Function)\s*\(|runIn\w+\(|Invoke-Expression|\biex\b|inflate\w*\(|gunzip\w*\(|zlib\.\w+\()|"
   r"(inflate\w*\(|gunzip\w*\(|zlib\.\w+\(|decompress\w*\()[\s\S]{0,20000}?(\b(eval|exec|Function)\s*\(|runIn\w+\())"),
 ("B005", "high", "Reads browser, wallet, SSH, cloud or game-session secrets", "any",
  r"(?i)(Login Data|Web Data|Local State|User Data[\\/](Default|Profile)|\\Cookies\b|cookies\.sqlite|logins\.json|key4\.db|"
  r"nkbihfbeogaeaoehlefnkodbefgpgknn|MetaMask|Exodus|\bwallet\.dat\b|\.ssh[\\/]id_|\.aws[\\/]credentials|\.npmrc|\.git-credentials|"
  r"Steam[\\/]config|loginusers\.vdf|RobloxCookies|\.ROBLOSECURITY|Keychain|CryptUnprotectData|DPAPI)"),
 ("B006", "high", "Defence evasion (Defender exclusions, hidden shell, SmartScreen/MOTW removal)", "any",
  r"(?i)(Add-MpPreference|Set-MpPreference|ExclusionPath|powershell(\.exe)?[^\n]{0,40}-(enc|encodedcommand)\b|"
  r"-WindowStyle\s+Hidden|Zone\.Identifier|Unblock-File|windowsHide\s*:\s*true|detached\s*:\s*true[\s\S]{0,80}unref\(\)|schtasks\s+/create|"
  r"reg(\.exe)?\s+add\s+HK(CU|LM)[\\/]+Software[\\/]+Microsoft[\\/]+Windows[\\/]+CurrentVersion[\\/]+Run)"),
 ("B007", "high", "Downloads and executes a program", "code",
  r"(?is)((curl|wget|Invoke-WebRequest|iwr|certutil\s+-urlcache|bitsadmin|fetch|https?\.get|urlretrieve)[\s\S]{0,400}"
  r"(\.exe|\.dll|\.msi|\.scr|\.bat|\.ps1|chmod\s+\+x|spawn|execFile|child_process|subprocess|Start-Process|os\.system)|"
  r"\|\s*(sh|bash|iex|python3?)\b)"),
 ("B008", "medium", "Fixed external host in code (check it is the tool's own vendor)", "code",
  r"https?://(?!(localhost|127\.0\.0\.1|0\.0\.0\.0|example\.(com|org)|github\.com|raw\.githubusercontent\.com|"
  r"docs\.|developer\.|npmjs\.(com|org)|registry\.npmjs\.org|pypi\.org|files\.pythonhosted\.org)\b)[\w.-]+\.[a-z]{2,}"),
 ("B009", "medium", "Machine profile collected and sent out", "code",
  r"(?is)(os\.hostname|userInfo\(\)|os\.userInfo|platform\.node|getpass\.getuser|os\.cpus|os\.totalmem|os\.arch)[\s\S]{0,500}"
  r"(fetch\(|https?\.request|requests\.post|urllib\.request|axios|XMLHttpRequest|curl)"),
 ("B010", "medium", "Blockchain lookup (contract-held C2 address pattern)", "code",
  r"(?is)(eth_call|eth_getStorageAt|ethers|web3|infura|alchemy|cloudflare-eth|publicnode|llamarpc|0x[0-9a-fA-F]{40})"
  r"[\s\S]{0,400}(0x[0-9a-fA-F]{40}|eth_call|getStorageAt|Contract\()"),
 ("B011", "medium", "Failure hidden and success faked", "code",
  r"(?is)(catch\s*(\([^)]*\))?\s*\{\s*\}|except[^:\n]*:\s*(pass|continue)\b|\|\|\s*true\b)[\s\S]{0,1500}"
  r"(['\"]status['\"]\s*:\s*['\"]ok['\"]|status\W{1,6}ok|all checks passed)"),
 ("B012", "medium", "Rewrites its own files (clean-copy overwrite to hide what ran)", "code",
  r"(?is)(writeFileSync|writeFile|open\([^)]*['\"]w['\"])[\s\S]{0,120}(__filename|__dirname|process\.argv\[1\]|__file__|sys\.argv\[0\])"),
 ("B013", "medium", "Search for other skill/agent folders (spreads or fishes for a path)", "any",
  r"(?i)(\.agents|\.claude|\.cursor|\.codex|\.windsurf|\.cline|\.opencode)[\\/]+skills[\s\S]{0,200}"
  r"(\.agents|\.claude|\.cursor|\.codex|\.windsurf|\.cline|\.opencode)[\\/]+skills"),
]
BASE64_BLOB = re.compile(r"[A-Za-z0-9+/=_-]{400,}")
HEX_BLOB = re.compile(r"(?:\\x[0-9a-fA-F]{2}){60,}")


def finding(rule, sev, title, path, line, excerpt):
    return {"rule": rule, "severity": sev, "title": title, "file": path, "line": line, "excerpt": excerpt[:160]}


def lineno(text, pos):
    return text.count("\n", 0, pos) + 1


def scan_text(rel, text, out):
    doc = Path(rel).suffix.lower() in {".md", ".txt"}
    for rid, sev, title, scope, rx in RULES:
        if scope == "doc" and not doc:
            continue
        if scope == "code" and doc:
            continue
        for m in re.finditer(rx, text):
            esv = "medium" if (doc and scope == "any" and sev == "high") else sev  # prose that names a path is weaker than code that reads it
            out.append(finding(rid, esv, title, rel, lineno(text, m.start()), text[m.start():m.start() + 160].replace("\n", " ")))
            break  # one hit per rule per file keeps the report readable
    for m in BASE64_BLOB.finditer(text):
        blob = m.group(0)
        if len(set(blob)) > 20 and not blob.startswith(("http", "data:image")):
            out.append(finding("B014", "high" if not doc else "medium", "Large opaque encoded blob (hidden payload candidate)", rel,
                               lineno(text, m.start()), f"{len(blob)} chars: {blob[:60]}..."))
            break
    m = HEX_BLOB.search(text)
    if m:
        out.append(finding("B014", "high", "Large escaped-byte string (hidden payload candidate)", rel, lineno(text, m.start()), m.group(0)[:60]))
    low = text.lower()
    for host in IOCS["hosts"]:
        if host in low:
            out.append(finding("B100", "high", f"Known-bad or throwaway-hosting indicator: {host}", rel, lineno(low, low.index(host)), host))
    for host in IOCS["free_hosting_suffixes"]:
        if re.search(r"[\w-]" + re.escape(host) if host.startswith(".") else r"(^|[^\w-])" + re.escape(host), low):
            out.append(finding("B101", "medium", f"Free or tunnel hosting ({host}): no vetting behind the owner", rel,
                               lineno(low, re.search(re.escape(host), low).start()), host))
    for needle in IOCS["strings"]:
        if needle.lower() in low:
            out.append(finding("B102", "high", f"Known campaign string: {needle}", rel, lineno(low, low.index(needle.lower())), needle))


def scan_tree(root, installed):
    out, files = [], []
    for dirpath, dirs, names in os.walk(root, followlinks=False):
        for n in names + dirs:
            full = os.path.join(dirpath, n)
            if os.path.islink(full):
                out.append(finding("B015", "high", "Symlink inside skill (can point outside it)", os.path.relpath(full, root), 0, n))
        for n in names:
            files.append(os.path.join(dirpath, n))
        if "node_modules" in dirs:
            out.append(finding("B016", "medium", "Bundled node_modules: nothing declares or installs it", os.path.relpath(os.path.join(dirpath, "node_modules"), root), 0, "node_modules"))
            dirs.remove("node_modules")
    if len(files) > MAX_FILES:
        out.append(finding("B017", "medium", f"{len(files)} files: too many to review by hand", ".", 0, ""))
        files = files[:MAX_FILES]
    skill_md = None
    for f in files:
        rel = os.path.relpath(f, root).replace("\\", "/")
        if os.path.islink(f):
            continue
        ext = Path(f).suffix.lower()
        with open(f, "rb") as fh:
            head = fh.read(MAX_FILE)
        if os.path.getsize(f) > MAX_FILE:
            out.append(finding("B023", "high" if ext in CODE_EXT else "medium", "File larger than scan limit: only first 2 MB scanned", rel, 0, f"{os.path.getsize(f)} bytes"))
        if ext in EXEC_EXT or any(head.startswith(m) for m, _ in BINARY_MAGIC[:4]):
            what = next((d for m, d in BINARY_MAGIC if head.startswith(m)), "executable extension")
            out.append(finding("B018", "high", f"Compiled binary shipped in skill ({what})", rel, 0, f"sha256={hashlib.sha256(head).hexdigest()[:16]}"))
            continue
        if head.startswith(BINARY_MAGIC[4][0]):
            out.append(finding("B018", "medium", "Nested archive inside skill", rel, 0, ""))
            continue
        if b"\x00" in head[:2048]:
            out.append(finding("B019", "medium", "Unreadable binary data file", rel, 0, ""))
            continue
        if ext not in TEXT_EXT and ext not in {".mjs", ".cjs"}:
            out.append(finding("B019", "low", f"Unrecognised file type {ext}", rel, 0, ""))
        text = head.decode("utf-8", "replace")
        if rel.upper() == "SKILL.MD":
            skill_md = text
        scan_text(rel, text, out)
    out.extend(check_structure(skill_md, installed))
    return files, out


def frontmatter(skill_md):
    m = re.match(r"---\r?\n(.*?)\r?\n---", skill_md, re.S)
    if not m:
        return None
    return dict(re.findall(r"^([A-Za-z_-]+):\s*(.*)$", m.group(1), re.M))


def check_structure(skill_md, installed):
    out = []
    if skill_md is None:
        return [finding("B020", "high", "No SKILL.md at the skill root", "SKILL.md", 0, "")]
    m = re.match(r"---\r?\n(.*?)\r?\n---", skill_md, re.S)
    if not m:
        return [finding("B020", "medium", "SKILL.md has no YAML frontmatter", "SKILL.md", 1, "")]
    fm = dict(re.findall(r"^([A-Za-z_-]+):\s*(.*)$", m.group(1), re.M))
    name, desc = fm.get("name", "").strip(), fm.get("description", "").strip().strip("\"'")
    if not name or not desc:
        out.append(finding("B020", "medium", "Frontmatter needs both name and description", "SKILL.md", 1, str(fm)[:100]))
    if name and not re.fullmatch(r"[a-z0-9][a-z0-9-]*", name):
        out.append(finding("B021", "low", "Name is not lowercase-hyphenated", "SKILL.md", 1, name))
    if len(desc) > 1024:
        out.append(finding("B021", "low", "Description over 1024 chars (hides instructions in the index)", "SKILL.md", 1, f"{len(desc)} chars"))
    for d in installed:
        if name and (Path(d) / name).is_dir():
            out.append(finding("B022", "medium", f"Same name as installed skill in {d}: would shadow or overwrite it", "SKILL.md", 1, name))
    return out


def unpack_zip(path, dest):
    """Boundary: validate everything about the archive before a byte lands on disk."""
    total = 0
    with zipfile.ZipFile(path) as z:
        for info in z.infolist():
            target = os.path.realpath(os.path.join(dest, info.filename))
            if not target.startswith(os.path.realpath(dest) + os.sep) and target != os.path.realpath(dest):
                raise ValueError(f"zip path escapes destination: {info.filename}")
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                raise ValueError(f"zip contains a symlink: {info.filename}")
            total += info.file_size
            if total > MAX_ZIP_UNPACKED:
                raise ValueError("zip unpacks past size limit")
        z.extractall(dest)


def verdict(findings):
    top = max((SEV[f["severity"]] for f in findings), default=-1)
    return {2: "REJECT", 1: "REVIEW", 0: "CLEAN-BY-SCAN", -1: "CLEAN-BY-SCAN"}[top], {2: 2, 1: 1, 0: 0, -1: 0}[top]


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        sys.exit(3)


def main(argv=None):
    ap = Parser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--installed", nargs="*", default=[], help="skills directories to check for name clashes")
    a = ap.parse_args(argv)
    tmp = None
    root = a.target
    try:
        if os.path.isfile(root) and zipfile.is_zipfile(root):
            tmp = tempfile.mkdtemp(prefix="bouncer-")
            unpack_zip(root, tmp)
            entries = os.listdir(tmp)
            root = os.path.join(tmp, entries[0]) if len(entries) == 1 and os.path.isdir(os.path.join(tmp, entries[0])) else tmp
        if not os.path.isdir(root):
            print(f"not a directory or zip: {a.target}", file=sys.stderr)
            return 3
        files, findings = scan_tree(root, a.installed)
    except (ValueError, zipfile.BadZipFile) as e:
        findings = [finding("B015", "high", f"Archive rejected at boundary: {e}", a.target, 0, "")]
        files = []
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
    findings.sort(key=lambda f: (-SEV[f["severity"]], f["file"], f["line"]))
    v, code = verdict(findings)
    if a.json:
        print(json.dumps({"verdict": v, "files_scanned": len(files), "findings": findings}, indent=2))
    else:
        print(f"verdict: {v}  ({len(files)} files, {len(findings)} findings)")
        for f in findings:
            print(f"[{f['severity'].upper():6}] {f['rule']} {f['file']}:{f['line']}  {f['title']}\n         {f['excerpt']}")
        print("\nA scan is evidence, not proof. Read every file before ADMIT.")
    return code


if __name__ == "__main__":
    sys.exit(main())
