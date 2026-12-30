import hmac, json, os, re, subprocess, sys
from pathlib import Path
from typing import NamedTuple
from system.checks import check_python
from system.syntax import check_syntax
from visual.graph import write_graph

RULES = {
    "AWS access key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "GitHub token": re.compile(r"ghp_[A-Za-z0-9]{36}"),
    "Private key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "Hardcoded secret": re.compile(r"""(api_?key|secret|password|token)\w*["']?\s*[:=]\s*["'](?P<secret>[^"']{8,})["']""", re.I),
    "Google API key": re.compile(r"AIza[0-9A-Za-z_-]{35}"),
    "Google OAuth client secret": re.compile(r"GOCSPX-[A-Za-z0-9_-]{20,}"),
    "Stripe live key": re.compile(r"(sk|rk)_live_[0-9A-Za-z]{24,}"),
    "Anthropic API key": re.compile(r"sk-ant-[A-Za-z0-9_-]{40,}"),
    "OpenAI project key": re.compile(r"sk-proj-[A-Za-z0-9_-]{40,}"),
    "GitHub fine-grained token": re.compile(r"github_pat_[A-Za-z0-9_]{22,}"),
    "GitLab token": re.compile(r"glpat-[A-Za-z0-9_-]{20,}"),
    "Slack token": re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    "npm token": re.compile(r"npm_[A-Za-z0-9]{36}"),
    "Hugging Face token": re.compile(r"hf_[A-Za-z0-9]{30,}"),
    "Telegram bot token": re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b"),
    "Database URL with password": re.compile(r"""(postgres(ql)?|mysql|mongodb(\+srv)?|rediss?)://[^\s:/"']*:[^\s/"']+@"""),
    "yaml/ini secret": re.compile(r"^\s*(?:-\s*)?[\w.-]*(password|secret|token|api_?key)[\w.-]*\s*[:=]\s*(?P<secret>[^\s\"'#$]{8,})", re.I),
}
ADVICE = {
    "AWS access key": "Deactivate it in IAM and create a new one",
    "GitHub token": "Revoke it in GitHub developer settings",
    "Google API key": "Rotate it in Google Cloud Console",
    "Stripe live key": "Roll the key in the Stripe Dashboard",
    "OpenAI project key": "Revoke it on the OpenAI API keys page",
    "Database URL with password": "Change the database password",
    "Private key": "Replace the key pair and remove the old public key",
    "Hardcoded secret": "Rotate it and load it from an environment variable",
    "Google OAuth client secret": "Reset the client secret in Google Cloud Console",
    "GitHub fine-grained token": "Revoke it in GitHub developer settings",
    "GitLab token": "Revoke it in GitLab access token settings",
    "Slack token": "Revoke it in your Slack app settings",
    "npm token": "Revoke it in your npm account's access tokens",
    "Hugging Face token": "Invalidate it in Hugging Face token settings",
    "Telegram bot token": "Revoke it with BotFather",
    "Anthropic API key": "Delete it in the Anthropic Console and create a new one",
    "yaml/ini secret": "Rotate it and keep the real value out of committed config",
}
WARN_ONLY = {"Request without timeout", "Unvalidated number conversion", "Request field used without validation", "Sensitive data logged", "Possible secret", "skipped"}
IGNORE_MARK = "foxsan: ignore"
FAKE_WORDS = ("changeme", "your_", "placeholder", "dummy")
ENV_TEMPLATES = {".example", ".sample", ".template"}
KEY_SUFFIXES = {".pem", ".key"}
IGNORE_DIRS = {"node_modules", "venv", ".venv", "__pycache__"}
CONFIG_SUFFIXES = {".yml", ".yaml", ".ini", ".cfg", ".conf", ".toml", ".properties", ".env"}
GENERIC_RULES = {"Hardcoded secret", "yaml/ini secret"}
MAX_BYTES = 1_000_000
SKIPPED = object()

class Finding(NamedTuple):
    file: str
    line: int
    rule: str
    col: int = 0
    end: int = 0
    fingerprint: str = ""
    commit: str = ""
    count: int = 1

def load_key():
    """Per-user random key, so fingerprints can't be brute-forced without it."""
    path = Path.home() / ".foxsan_key"
    if not path.exists():path.write_bytes(os.urandom(32))
    return path.read_bytes()

KEY = load_key()

# ---------- git ----------
def git_bytes(root, *args):return subprocess.run(["git", *args], cwd=root, capture_output=True, check=True).stdout

def git(root, *args):return git_bytes(root, *args).decode("utf-8", errors="replace")

def list_files(root):
    out = git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
    return [name for name in out.split("\0") if name]

def staged_files(root):
    out = git(root, "diff", "--cached", "--name-only", "-z", "--relative", "--diff-filter=ACMR", "--ignore-submodules")
    return [name for name in out.split("\0") if name]

def read_text(root, name, staged):
    if staged:data = git_bytes(root, "show", f":./{name}")
    else:
        path = root / name
        if not path.is_file():return None
        data = path.read_bytes()
    if len(data) > MAX_BYTES:return SKIPPED
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):return data.decode("utf-16", errors="ignore")
    if b"\0" in data:return None
    return data.decode("utf-8", errors="ignore")

# ---------- matching one line ----------
def fingerprint(secret):return hmac.new(KEY, secret.encode(), "sha256").hexdigest()[:16]

def is_config(name):return Path(name).suffix.lower() in CONFIG_SUFFIXES or Path(name).name.lower().startswith(".env")

def raw_matches(line, name):
    """Yield (rule, first column, last column, fingerprint) for every pattern hit."""
    fake = any(word in line.lower() for word in FAKE_WORDS)
    for rule, pattern in RULES.items():
        if fake and rule in GENERIC_RULES:continue
        if rule == "yaml/ini secret" and not is_config(name):continue
        group = "secret" if "secret" in pattern.groupindex else 0
        for m in pattern.finditer(line):
            start, end = m.span(group)
            fp = "" if rule == "Private key" else fingerprint(m.group(group))
            yield rule, start + 1, end, fp

def match_rules(line, name):
    if IGNORE_MARK in line:return []
    found = list(raw_matches(line, name))
    specific = {(start, end) for rule, start, end, _ in found if rule != "Hardcoded secret"}
    results = []
    for rule, start, end, fp in found:
        if rule == "Hardcoded secret":
            if (start, end) in specific:continue
            if re.fullmatch(r"[A-Za-z_]+|[a-z0-9]+(_[a-z0-9]+)+|[A-Z0-9]+(_[A-Z0-9]+)+", line[start - 1:end]):rule = "Possible secret"
        results.append((rule, start, end, fp))
    return results

# ---------- history scan ----------
def added_lines(log):
    """Yield (commit, file, line) for every line added in the log."""
    commit, file, header = "", "", False
    for line in log.split("\n"):
        if line.startswith("commit:"):commit = line[7:]
        elif line.startswith("diff --git"):header = True
        elif line.startswith("@@"):header = False
        elif header and line.startswith("+++ b/"):file = line[6:].rstrip("\t\r")
        elif not header and line.startswith("+"):yield commit, file, line[1:]

def scan_history(root):
    log = git(root, "-c", "core.quotepath=false", "log", "--all", "--date-order", "--reverse", "-m", "-p", "--unified=0", "--no-color", "--no-ext-diff", "--no-textconv", "--src-prefix=a/", "--dst-prefix=b/", "--format=commit:%h")
    found = {}  # (file, rule, fingerprint) -> commits, oldest first
    for commit, file, line in added_lines(log):
        for rule, _, _, fp in match_rules(line, file):found.setdefault((file, rule, fp), {})[commit] = None
    return [Finding(file, 0, rule, fingerprint=fp, commit=next(iter(commits)), count=len(commits)) for (file, rule, fp), commits in sorted(found.items())]

# ---------- working tree / staged scan ----------
def in_node_modules(name):return "node_modules" in Path(name).parts

def is_sensitive(name):
    path = Path(name)
    is_env = path.name == ".env" or (path.name.startswith(".env.") and path.suffix not in ENV_TEMPLATES)
    return is_env or path.suffix in KEY_SUFFIXES

def needs_ignore(name):return is_sensitive(name) or any(part.lower() in IGNORE_DIRS for part in Path(name).parts)

def check_repo(root, files, staged):
    """Problems visible from file names and .gitignore."""
    findings = []
    if any(in_node_modules(name) for name in files):findings.append(Finding("node_modules", 0, "node_modules not ignored"))
    ignore = Path(git(root, "rev-parse", "--show-toplevel").strip()) / ".gitignore"
    if any(needs_ignore(name) for name in files) and (not ignore.is_file() or not ignore.read_text(errors="ignore").strip()):
        findings.append(Finding(".gitignore", 0, "Missing or empty"))
    findings += [Finding(name, 0, "Sensitive file not ignored") for name in files if (staged or (root / name).is_file()) and is_sensitive(name)]
    return findings

def check_file(root, name, staged, syntax_check=False):
    """Problems found inside one file."""
    text = read_text(root, name, staged)
    if text is SKIPPED:return [Finding(name, 0, "skipped")]
    if text is None:return []
    lines = text.splitlines()
    findings = []
    if syntax_check:
        syntax_issues = check_syntax(text, name)
        findings += [Finding(name, number, rule, col, end) for number, rule, col, end in syntax_issues]
    if name.endswith(".py"):
        findings += [Finding(name, number, rule) for number, rule in check_python(text) if IGNORE_MARK not in lines[number - 1]]
    for number, line in enumerate(lines, 1):findings += [Finding(name, number, *match) for match in match_rules(line, name)]
    return findings

def scan(root, staged=False, syntax_check=False):
    root = Path(root)
    files = staged_files(root) if staged else list_files(root)
    findings = check_repo(root, files, staged)
    for name in files:
        if not in_node_modules(name):findings += check_file(root, name, staged, syntax_check=syntax_check)
    return findings

# ---------- command line ----------
def report(f):
    print(f.rule)
    where = f"{f.file}:{f.line}:{f.col} (to column {f.end})" if f.col else f"{f.file}:{f.line}"
    print(f"  File: {where}" + (f"  commit {f.commit}" if f.commit else ""))
    if f.count > 1:print(f"  Seen in: {f.count} commits")
    if f.fingerprint:print(f"  Fingerprint: {f.fingerprint[:4]}...{f.fingerprint[-4:]}")
    if f.rule in ADVICE:print(f"  Action: {ADVICE[f.rule]}")

def install_hook(root):
    hook = Path(root) / git(root, "rev-parse", "--git-path", "hooks").strip() / "pre-commit"
    if hook.exists():
        print(f"Hook already exists, not overwriting: {hook}")
        return
    def shell_quote(value):
        return "'" + str(value).replace("'", "'\\''") + "'"

    python = shell_quote(Path(sys.executable).as_posix())
    package_root = shell_quote(Path(__file__).resolve().parent.parent.as_posix())
    hook.parent.mkdir(parents=True, exist_ok=True)
    hook.write_bytes(f"#!/bin/sh\nPYTHONPATH={package_root} {python} -m system.scan . --staged\n".encode())
    hook.chmod(0o755)
    print(f"Installed: {hook}")

def main(argv):
    paths = [a for a in argv if not a.startswith("--")]
    root = paths[0] if paths else "."
    if "--install-hook" in argv:
        install_hook(root)
        return 0
    try:
        if "--history" in argv:results = scan_history(root)
        else:results = scan(root, staged="--staged" in argv, syntax_check="--syntax" in argv)
    except subprocess.CalledProcessError:
        print("Not a Git repo. Run 'git init' there first.", file=sys.stderr)
        return 2
    if "--json" in argv:print(json.dumps([f._asdict() for f in results], indent=2))
    else:
        for f in results:report(f)
    if "--graph" in argv:write_graph(root, list_files(root), results)
    return 1 if any(f.rule not in WARN_ONLY and "syntax check skipped:" not in f.rule for f in results) else 0

if __name__ == "__main__":sys.exit(main(sys.argv[1:]))
