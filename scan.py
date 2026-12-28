import hmac
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import NamedTuple
import json
from graph import write_graph
from checks import check_python

RULES = {
    "AWS access key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "GitHub token": re.compile(r"ghp_[A-Za-z0-9]{36}"),
    "Private key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "Hardcoded secret": re.compile( r"""(api_?key|secret|password|token)\w*["']?\s*[:=]\s*["'](?P<secret>[^"']{8,})["']""", re.I),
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
    "Database URL with password": re.compile(
    r"""(postgres(ql)?|mysql|mongodb(\+srv)?|rediss?)://[^\s:/"']*:[^\s/"']+@"""),
    "yaml/ini secret": re.compile(r"^\s*(?:-\s*)?[\w.-]*(password|secret|token|api_?key)[\w.-]*\s*[:=]\s*(?P<secret>[^\s\"'#$]{8,})"),
}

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
    path = Path.home() / ".foxsan_key"
    if not path.exists():
        path.write_bytes(os.urandom(32))
    return path.read_bytes()

KEY = load_key()
SKIPPED = object()
WARN_ONLY = {
    "Request without timeout",
    "Unvalidated number conversion",
    "Request field used without validation",
    "Sensitive data logged",
    "Possible secret",
}

def list_files(root):
    out = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],cwd=root, capture_output=True, check=True,).stdout.decode("utf-8", errors="replace")
    return [f for f in out.split("\0") if f]

def staged_files(root):
    out = subprocess.run(["git", "diff", "--cached", "--name-only", "-z", "--relative","--diff-filter=ACMR", "--ignore-submodules"],cwd=root, capture_output=True, check=True,).stdout.decode("utf-8", errors="replace")
    return [f for f in out.split("\0") if f]

def read_text(root, name, staged):
    if staged:  # the copy Git will commit
        data = subprocess.run(["git", "show", f":./{name}"], cwd=root,capture_output=True, check=True).stdout
    else:
        path = root/name
        if not path.is_file():return None
        data = path.read_bytes()
    if len(data) > 1_000_000:
        return SKIPPED
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="ignore")
    if b"\0" in data:  # binary
        return None
    return data.decode("utf-8", errors="ignore")

def match_rules(line):
    if "foxsan: ignore" in line:
        return []
    fake = any(w in line.lower() for w in ("changeme", "your_", "placeholder", "dummy"))
    found = []
    for rule, pattern in RULES.items():
        if rule == "Hardcoded secret" and fake:
            continue
        group = "secret" if "secret" in pattern.groupindex else 0
        for m in pattern.finditer(line):
            start, end = m.span(group)
            # a key header is the same for every key, so don't fingerprint it
            fp = "" if rule == "Private key" else hmac.new(
                KEY, m.group(group).encode(), "sha256").hexdigest()[:16]
            found.append((rule, start + 1, end, fp))
    specific_spans = [(start, end) for rule, start, end, _ in found if rule != "Hardcoded secret"]
    filtered = []
    for rule, start, end, fp in found:
        if rule == "Hardcoded secret" and (start, end) in specific_spans:
            continue
        if rule == "Hardcoded secret" and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", line[start - 1:end]):
            rule = "Possible secret"
        filtered.append((rule, start, end, fp))
    return filtered

def scan_history(root):
    log = subprocess.run(
        ["git", "-c", "core.quotepath=false", "log", "--all", "--date-order", "--reverse", "-m", "-p",
         "--unified=0", "--no-color", "--no-ext-diff", "--no-textconv",
         "--src-prefix=a/", "--dst-prefix=b/", "--format=commit:%h"],
        cwd=root, capture_output=True, check=True,
    ).stdout.decode("utf-8", errors="replace")

    found = {}  # (file, rule, fingerprint) -> commits, oldest first
    commit, file, header = "", "", False
    for line in log.split("\n"):
        if line.startswith("commit:"):
            commit = line[7:]
        elif line.startswith("diff --git"):
            header = True
        elif line.startswith("@@"):
            header = False
        elif header and line.startswith("+++ b/"):
            file = line[6:].rstrip("\t\r")
        elif not header and line.startswith("+"):
            for rule, _, _, fp in match_rules(line[1:]):
                found.setdefault((file, rule, fp), {})[commit] = None
    return [Finding(file, 0, rule, fingerprint=fp, commit=next(iter(commits)), count=len(commits))
            for (file, rule, fp), commits in sorted(found.items())]

def scan(root, staged=False):
    root = Path(root)
    findings = []
    files = staged_files(root) if staged else list_files(root)
    if any("node_modules" in Path(f).parts for f in files):findings.append(Finding("node_modules", 0, "node_modules not ignored"))
    git_root = Path(subprocess.run(["git", "rev-parse", "--show-toplevel"], cwd=root, capture_output=True,text=True, check=True,).stdout.strip())
    ignore = git_root / ".gitignore"
    if not ignore.is_file() or not ignore.read_text(errors="ignore").strip():
        findings.append(Finding(".gitignore", 0, "Missing or empty"))

    for name in files:
        p = Path(name)
        is_env = p.name == ".env" or (p.name.startswith(".env.") and p.suffix not in {".example", ".sample", ".template"})
        if (staged or (root / p).is_file()) and (is_env or p.suffix in {".pem", ".key"}):
            findings.append(Finding(name, 0, "Sensitive file not ignored"))

    for name in files:
        if "node_modules" in Path(name).parts:continue
        text = read_text(root, name, staged)
        if text is SKIPPED:
            findings.append(Finding(name, 0, "skipped"))
            continue
        if text is None:
            continue
        lines = text.splitlines()
        if name.endswith(".py"):
            findings += [Finding(name, n, rule) for n, rule in check_python(text)
                         if "foxsan: ignore" not in lines[n - 1]]
        for number, line in enumerate(lines, 1):
            findings += [Finding(name, number, *m) for m in match_rules(line)]
    return findings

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
}

def report(f):
    print(f.rule)
    where = f"{f.file}:{f.line}:{f.col} (to column {f.end})" if f.col else f"{f.file}:{f.line}"
    print(f"  File: {where}" + (f"  commit {f.commit}" if f.commit else ""))
    if f.count > 1:
        print(f"  Seen in: {f.count} commits")
    if f.fingerprint:
        print(f"  Fingerprint: {f.fingerprint[:4]}...{f.fingerprint[-4:]}")
    if f.rule in ADVICE:
        print(f"  Action: {ADVICE[f.rule]}")

def install_hook(root):
    out = subprocess.run(["git", "rev-parse", "--git-path", "hooks"], cwd=root,capture_output=True, text=True, check=True).stdout.strip()
    hook = Path(root) / out / "pre-commit"
    if hook.exists():
        print(f"Hook already exists, not overwriting: {hook}")
        return
    python = Path(sys.executable).as_posix()
    script = Path(__file__).resolve().as_posix()
    hook.parent.mkdir(parents=True, exist_ok=True)
    hook.write_bytes(f'#!/bin/sh\n"{python}" "{script}" . --staged\n'.encode())
    hook.chmod(0o755)
    print(f"Installed: {hook}")

if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    root = args[0] if args else "."
    if "--install-hook" in sys.argv:
        install_hook(root)
        sys.exit(0)
    try:
        if "--history" in sys.argv:
            results = scan_history(root)
        else:
            results = scan(root, staged="--staged" in sys.argv)
    except subprocess.CalledProcessError:
        print("Not a Git repo. Run 'git init' there first.", file=sys.stderr)
        sys.exit(2)

    if "--json" in sys.argv:
        print(json.dumps([f._asdict() for f in results], indent=2))
    else:
        for f in results:
            report(f)
    if "--graph" in sys.argv:
        write_graph(root, list_files(root), results)
    sys.exit(1 if any(f.rule not in WARN_ONLY for f in results) else 0)
