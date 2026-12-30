import sys
from pathlib import Path
import subprocess
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from system.scan import scan, scan_history

FAKE_KEY = "AKIA" + "X" * 16

def git(repo, *args):
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)

@pytest.fixture
def repo(tmp_path):  # a fresh, empty Git project for each test
    git(tmp_path, "init")
    (tmp_path / ".gitignore").write_text("__pycache__/\n")
    return tmp_path

def rules_found(repo, **kwargs):
    return [f.rule for f in scan(repo, **kwargs)]

@pytest.mark.parametrize("text, rule", [
    (FAKE_KEY, "AWS access key"),
    ("AIza" + "x" * 35, "Google API key"),
    ("GOCSPX-" + "x" * 28, "Google OAuth client secret"),
    ("sk_live_" + "x" * 24, "Stripe live key"),
    ("sk-proj-" + "x" * 48, "OpenAI project key"),
    ("github_pat_" + "x" * 30, "GitHub fine-grained token"),
    ("glpat-" + "x" * 24, "GitLab token"),
    ("xoxb-" + "x" * 20, "Slack token"),
    ("npm_" + "x" * 36, "npm token"),
    ("hf_" + "x" * 34, "Hugging Face token"),
    ("123456789:" + "x" * 35, "Telegram bot token"),
    ("postgres://admin:" + "pass123@localhost/db", "Database URL with password"),
])
def test_secret_rules(repo, text, rule):
    (repo / "a.txt").write_text(text)
    assert rule in rules_found(repo)

def test_ignore_comment(repo):
    (repo / "a.js").write_text(f"{FAKE_KEY} // foxsan: ignore")
    assert rules_found(repo) == []

def test_eval(repo):
    (repo / "a.py").write_text('eval("2+2")\neval(user_input)\n')
    assert [(f.line, f.rule) for f in scan(repo)] == [(2, "Use of eval/exec")]

def test_syntax_check_is_opt_in(repo):
    (repo / "broken.py").write_text("def broken(:\n    pass\n")
    assert "Python syntax error" not in rules_found(repo)
    assert "Python syntax error" in rules_found(repo, syntax_check=True)

@pytest.mark.parametrize("code, rule", [
    ("import pickle\npickle.loads(data)", "Unsafe deserialization"),
    ("import random\ntoken = random.randint(1, 9)", "Insecure random for a secret"),
    ("import hashlib\nhashlib.md5(b'x')", "Weak cryptography"),
    ("import jwt\njwt.encode(data, 'abc')", "Hardcoded JWT secret"),
    ("CORS(app)", "Unsafe CORS"),
    ("import requests\nrequests.get(url)", "Request without timeout"),
    ("open(request.args['f'])", "Possible path traversal"),
    ("f.save('up/' + f.filename)", "Unsafe file upload"),
])
def test_code_checks(repo, code, rule):
    (repo / "a.py").write_text(code)
    assert rule in rules_found(repo)

@pytest.mark.parametrize("code, rule", [
    ("redirect(request.args['next'])", "Possible open redirect"),
    ("def f():\n    try:\n        x()\n    except Exception as e:\n        return str(e)",
     "Exception details returned"),
    ("print(password)", "Sensitive data logged"),
    ("int(request.args['n'])", "Unvalidated number conversion"),
    ("name = request.json['name']", "Request field used without validation"),
    ("User(**request.json)", "Request data passed directly (mass assignment)"),
])
def test_web_checks(repo, code, rule):
    (repo / "a.py").write_text(code)
    assert rule in rules_found(repo)

def test_env_file(repo):
    (repo / ".env").write_text("X=1")
    assert "Sensitive file not ignored" in rules_found(repo)

def test_parent_without_ignore_targets(tmp_path):
    parent = tmp_path / "Parent"
    backend = parent / "backend"
    backend.mkdir(parents=True)
    (parent / "frontend").mkdir()
    git(backend, "init")
    assert "Missing or empty" not in rules_found(backend)

def test_missing_gitignore_with_sensitive_file(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init")
    (repo / "credentials.pem").write_text("test")
    assert "Missing or empty" in rules_found(repo)

def test_staged_gap(repo):
    file = repo / "a.js"
    file.write_text(FAKE_KEY)
    git(repo, "add", "a.js")
    file.write_text("clean")  # changed on disk, not added again
    assert rules_found(repo) == []
    assert "AWS access key" in rules_found(repo, staged=True)

def test_history(repo):
    who = ("-c", "user.name=t", "-c", "user.email=t@t")
    for content in (FAKE_KEY, "clean"):
        (repo / "a.js").write_text(content)
        git(repo, "add", "a.js")
        git(repo, *who, "commit", "-m", "x")
    assert rules_found(repo) == []
    assert "AWS access key" in [f.rule for f in scan_history(repo)]
