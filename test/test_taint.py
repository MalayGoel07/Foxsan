import sys
from pathlib import Path
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from system.checks import check_python

def rules(code):
    return {r for _, r in check_python(code)}

@pytest.mark.parametrize("code, rule", [
    ("def f():\n    name = request.args['f']\n    open(name)", "Possible path traversal"),
    ("def f():\n    a = request.args['f']\n    b = 'up/' + a\n    open(b)", "Possible path traversal"),
    ("def f():\n    url = request.args.get('next')\n    return redirect(url)", "Possible open redirect"),
    ("def f():\n    data = request.get_json()\n    User(**data)", "Request data passed directly (mass assignment)"),
    ("def f():\n    n = request.args['n']\n    q = f'select {n}'\n    cur.execute(q)", "SQL built from strings"),
    ("def f():\n    for p in request.args.getlist('p'):\n        open(p)", "Possible path traversal"),
])
def test_flags(code, rule):
    assert rule in rules(code)

@pytest.mark.parametrize("code", [
    "def f():\n    name = secure_filename(request.args['f'])\n    open(name)",
    "def a():\n    name = request.args['f']\ndef b():\n    name = 'x.txt'\n    open(name)",
    "def f():\n    name = request.args['f']\n    def g(name):\n        open(name)",
    "def f():\n    stmt = select(User).where(User.id == request.args['id'])\n    session.execute(stmt)",
])
def test_stays_quiet(code):
    assert rules(code) == set()
