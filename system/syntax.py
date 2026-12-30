"""Syntax checks for source and configuration files supported by Foxsan."""

import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path


def _issue(text, rule, line=0, col=0, end=0):
    return [(line, rule, col, end)]


def _external(command, text, suffix, *, stdin=False):
    """Run an optional validator and convert its output to scanner findings."""
    if shutil.which(command[0]) is None:
        return None
    temp_path = None
    try:
        if not stdin:
            with tempfile.NamedTemporaryFile("w", suffix=suffix, encoding="utf-8", delete=False) as temp:
                temp.write(text)
                temp_path = temp.name
            command = [*command, temp_path]
        result = subprocess.run(command, input=text if stdin else None, encoding="utf-8", errors="replace", capture_output=True, check=False, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return [(0, "Syntax check failed to run", 0, 0)]
    finally:
        if temp_path:Path(temp_path).unlink(missing_ok=True)
    if result.returncode == 0:return []
    out = (result.stderr or result.stdout).strip().splitlines() or ["validator reported an error"]
    detail = next((line for line in out if "SyntaxError" in line), out[0])
    match = re.search(r"\[stdin\]:(\d+)()", "\n".join(out)) or re.search(r":(\d+)(?::(\d+))?(?::|$)", detail)
    line, col = (int(match.group(1)), int(match.group(2) or 0)) if match else (0, 0)
    return [(line, f"Syntax error: {detail}", col, col)]


def check_python_syntax(text):
    try:
        compile(text, "<scanner>", "exec")
        return []
    except SyntaxError as error:
        return [(error.lineno or 0, "Python syntax error", error.offset or 0, error.end_offset or 0)]
    except ValueError:
        return [(0, "Invalid Python source", 0, 0)]


def check_syntax(text, filename):
    """Return (line, rule, column, end-column) syntax findings for a file."""
    suffix = Path(filename).suffix.lower()
    if suffix == ".py":
        return check_python_syntax(text)
    if suffix == ".json":
        try:
            json.loads(text)
            return []
        except json.JSONDecodeError as error:
            return [(error.lineno, "JSON syntax error", error.colno, error.colno + 1)]
    if suffix in {".yaml", ".yml"}:
        try:
            import yaml
        except ImportError:
            return [(0, "YAML syntax check skipped: PyYAML unavailable", 0, 0)]
        try:
            yaml.safe_load(text)
            return []
        except yaml.YAMLError as error:
            mark = getattr(error, "problem_mark", None)
            return [(mark.line + 1 if mark else 0, "YAML syntax error", mark.column + 1 if mark else 0, 0)]
    if suffix in {".js", ".mjs", ".cjs"}:
        modes = {".mjs": ["module"], ".cjs": ["commonjs"]}.get(suffix, ["commonjs", "module"])
        for mode in modes:
            result = _external(["node", f"--input-type={mode}", "--check", "-"], text, suffix, stdin=True)
            if not result:
                break
        return result if result is not None else [(0, "JavaScript syntax check skipped: Node.js unavailable", 0, 0)]
    if suffix in {".jsx"}:
        if shutil.which("node") is None:
            return [(0, "JSX syntax check skipped: Node.js unavailable", 0, 0)]
        try:
            parser = subprocess.run(["node", "-e", "require.resolve('@babel/parser')"], capture_output=True, timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            parser = None
        if parser is None or parser.returncode != 0:
            return [(0, "JSX syntax check skipped: @babel/parser unavailable", 0, 0)]
        script = "const p=require('@babel/parser');let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{try{p.parse(s,{sourceType:'unambiguous',plugins:['jsx']})}catch(e){console.error(e.message);process.exit(1)}})"
        result = _external(["node", "-e", script], text, suffix, stdin=True)
        return result if result is not None else [(0, "JSX syntax check skipped: Node.js unavailable", 0, 0)]
    if suffix in {".ts", ".tsx"}:
        result = _external(["tsc", "--noEmit", "--skipLibCheck", "--pretty", "false"], text, suffix)
        return result if result is not None else [(0, "TypeScript syntax check skipped: tsc unavailable", 0, 0)]
    if suffix in {".html", ".htm"}:
        result = _external(["htmlhint"], text, suffix)
        return result if result is not None else [(0, "HTML syntax check skipped: HTMLHint unavailable", 0, 0)]
    if suffix == ".css":
        result = _external(["stylelint", "--no-color"], text, suffix)
        return result if result is not None else [(0, "CSS syntax check skipped: Stylelint unavailable", 0, 0)]
    if suffix in {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".hh"}:
        compiler = "gcc" if suffix == ".c" else "g++"
        result = _external([compiler, "-fsyntax-only"], text, suffix)
        return result if result is not None else [(0, f"C/C++ syntax check skipped: {compiler} unavailable", 0, 0)]
    return []
