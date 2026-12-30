import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from system.syntax import check_syntax


def test_python_syntax_is_exposed_from_syntax_module():
    assert check_syntax("def ok():\n    return 1\n", "sample.py") == []
    assert check_syntax("def broken(:\n", "sample.py")[0][1] == "Python syntax error"


def test_json_syntax():
    assert check_syntax('{"ok": true}', "sample.json") == []
    issue = check_syntax('{"ok": }', "sample.json")[0]
    assert issue[1] == "JSON syntax error"
    assert issue[0] == 1


def test_yaml_syntax():
    valid = check_syntax("items:\n  - one\n", "sample.yaml")
    if valid:
        assert "PyYAML unavailable" in valid[0][1]
        return
    assert check_syntax("items: [one\n", "sample.yml")[0][1] == "YAML syntax error"


def test_js_syntax_when_node_is_available():
    result = check_syntax("const value = ;", "sample.js")
    assert result and ("Syntax error" in result[0][1] or "Node.js unavailable" in result[0][1])
