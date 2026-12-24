import re
import subprocess
import sys
from pathlib import Path
import json
import ast
from graph import write_graph

RULES = {
    "AWS access key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "GitHub token": re.compile(r"ghp_[A-Za-z0-9]{36}"),
    "Private key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "Hardcoded secret": re.compile(r"""(api_?key|secret|password|token)\w*\s*[:=]\s*["'][^"']{8,}["']""",re.I),
    "Google API key": re.compile(r"AIza[0-9A-Za-z_-]{35}"),
    "Google OAuth client secret": re.compile(r"GOCSPX-[A-Za-z0-9_-]{20,}"),
    "Stripe live key": re.compile(r"(sk|rk)_live_[0-9A-Za-z]{24,}"),
    "OpenAI project key": re.compile(r"sk-proj-[A-Za-z0-9_-]{40,}"),
    "GitHub fine-grained token": re.compile(r"github_pat_[A-Za-z0-9_]{22,}"),
    "GitLab token": re.compile(r"glpat-[A-Za-z0-9_-]{20,}"),
    "Slack token": re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    "npm token": re.compile(r"npm_[A-Za-z0-9]{36}"),
    "Hugging Face token": re.compile(r"hf_[A-Za-z0-9]{30,}"),
    "Telegram bot token": re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b"),
    "Database URL with password": re.compile(
    r"""(postgres(ql)?|mysql|mongodb(\+srv)?|rediss?)://[^\s:/"']*:[^\s/"']+@"""),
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
    if len(data) > 1_000_000 or b"\0" in data:  # huge or binary
        return None
    return data.decode("utf-8", errors="ignore")

def match_rules(line):
    if "foxsan: ignore" in line:
        return []
    fake = any(w in line.lower() for w in ("changeme", "your_", "placeholder", "dummy"))
    return [rule for rule, pattern in RULES.items()
            if pattern.search(line) and not (rule == "Hardcoded secret" and fake)]

def scan_history(root):
    log = subprocess.run(
        ["git", "-c", "core.quotepath=false", "log", "--all", "-m", "-p",
         "--unified=0", "--no-color", "--no-ext-diff", "--no-textconv",
         "--src-prefix=a/", "--dst-prefix=b/", "--format=commit:%h"],
        cwd=root, capture_output=True, check=True,
    ).stdout.decode("utf-8", errors="replace")

    found = set()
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
            for rule in match_rules(line[1:]):
                found.add((f"{commit} {file}", 0, rule))
    return sorted(found)

def check_python(text):
    try:tree = ast.parse(text)
    except (SyntaxError, ValueError):return []
    issues = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):continue
        func = node.func
        name = getattr(func, "id", getattr(func, "attr", ""))
        if isinstance(func, ast.Name) and name in {"eval", "exec"}:
            if not (node.args and isinstance(node.args[0], ast.Constant)):
                issues.append((node.lineno, "Use of eval/exec"))
        if name in {"execute", "executemany"} and node.args:
            query = node.args[0]
            formatted = isinstance(query, ast.Call) and getattr(query.func, "attr", "") == "format"
            if formatted or isinstance(query, (ast.JoinedStr, ast.BinOp)):
                issues.append((node.lineno, "SQL built from strings"))
        for kw in node.keywords: 
            if kw.arg in {"shell", "debug"} and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                issues.append((node.lineno, f"{kw.arg}=True"))
    return issues

def scan(root, staged=False):
    root = Path(root)
    findings = []
    files = staged_files(root) if staged else list_files(root)
    if any("node_modules" in Path(f).parts for f in files):print("WARNING: node_modules is not ignored", file=sys.stderr)
    ignore = root / ".gitignore"
    if not ignore.is_file() or not ignore.read_text(errors="ignore").strip():
        findings.append((".gitignore", 0, "Missing or empty"))

    for name in files:
        p = Path(name)
        is_env = p.name == ".env" or (p.name.startswith(".env.") and p.suffix != ".example")
        if (staged or (root / p).is_file()) and (is_env or p.suffix in {".pem", ".key"}):
            findings.append((name, 0, "Sensitive file not ignored"))

    for name in files:
        if "node_modules" in Path(name).parts:
            continue
        text = read_text(root, name, staged)
        if text is None:
            continue
        lines = text.splitlines()
        if name.endswith(".py"):
            findings += [(name, n, rule) for n, rule in check_python(text) if "foxsan: ignore" not in lines[n - 1]]
        for number, line in enumerate(lines, 1):
            findings += [(name, number, rule) for rule in match_rules(line)]
    return findings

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
        print(json.dumps([{"file": f, "line": n, "rule": r} for f, n, r in results], indent=2))
    else:
        for file, line, rule in results:
            print(f"{file}:{line}  {rule}")
    if "--graph" in sys.argv:
        write_graph(root, list_files(root), results)
    sys.exit(1 if results else 0)
