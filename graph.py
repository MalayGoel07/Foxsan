import ast
import posixpath
import re
from pathlib import Path

JS = (".js", ".jsx", ".ts", ".tsx")
JS_IMPORT = re.compile(
    r"""(?:from\s+|require\(\s*|import\s+|import\s*\(\s*)["'](\.[^"']+)["']"""
)

def targets(name, text):
    folder = posixpath.dirname(name)
    if name.endswith(".py"):
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError):
            return
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                level, modules = 0, [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                base = node.module or ""
                level = node.level
                modules = [base] + [f"{base}.{a.name}".strip(".") for a in node.names]
            else:
                continue
            start = folder
            for _ in range(level - 1):
                start = posixpath.dirname(start)
            for module in filter(None, modules):
                path = module.replace(".", "/")
                prefixes = [start] if level else []
                parent = folder
                while parent:
                    prefixes.append(parent)
                    parent = posixpath.dirname(parent)
                prefixes.append("")
                for prefix in dict.fromkeys(prefixes):
                    full = posixpath.join(prefix, path)
                    yield full + ".py"
                    yield full + "/__init__.py"
    elif name.endswith(JS):
        for spec in JS_IMPORT.findall(text):
            base = posixpath.normpath(posixpath.join(folder, spec))
            yield base
            if base.endswith(".js"):
                yield base[:-3] + ".ts"
                yield base[:-3] + ".tsx"
            for ext in JS:
                yield base + ext
                yield base + "/index" + ext

def collect(root, files, findings):
    known = {f for f in files if "node_modules" not in f.split("/")}
    edges = set()
    for name in known:
        path = Path(root) / name
        if name.endswith((".py",) + JS) and path.is_file() and path.stat().st_size <= 1_000_000:
            text = path.read_text(encoding="utf-8", errors="ignore")
            edges |= {(name, t) for t in targets(name, text) if t in known and t != name}

    bad = {f.file for f in findings}
    nodes = sorted({n for edge in edges for n in edge} | (bad & known))
    return nodes, sorted(edges), bad

def write_graph(root, files, findings, out="graph.md"):
    nodes, edges, bad = collect(root, files, findings)
    ids = {n: f"n{i}" for i, n in enumerate(nodes)}
    lines = ["```mermaid", "graph LR"]
    lines += [f'  {ids[n]}["{n}"]:::{"bad" if n in bad else "ok"}' for n in nodes]
    lines += [f"  {ids[a]} --> {ids[b]}" for a, b in edges]
    lines += ["  classDef bad fill:#f88,color:#000", "  classDef ok fill:#8d8,color:#000", "```"]
    Path(out).write_text("\n".join(lines), encoding="utf-8")
