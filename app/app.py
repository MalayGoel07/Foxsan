"""Foxsan dashboard. Run: python -m app.app, then open http://127.0.0.1:5050."""
import subprocess
from pathlib import Path

import uvicorn
from fastapi import FastAPI
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from visual.graph import collect
from system.scan import ADVICE, list_files, scan, scan_history, staged_files
from app.source import router as source_router

app = FastAPI()
# blocks other websites from reaching this server through DNS tricks
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])
app.include_router(source_router)
STATIC = Path(__file__).resolve().parents[1] / "static"


class ScanRequest(BaseModel):
    path: str = ""
    mode: str = "full"
    syntax_check: bool = False


LANGUAGE_TYPES = {
    ".py": "Python",
    ".json": "JSON",
    ".yaml": "YAML",
    ".yml": "YAML",
    ".js": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".jsx": "JavaScript JSX",
    ".ts": "TypeScript",
    ".tsx": "TypeScript JSX",
    ".html": "HTML",
    ".htm": "HTML",
    ".css": "CSS",
    ".c": "C",
    ".cc": "C++",
    ".cpp": "C++",
    ".cxx": "C++",
    ".h": "C/C++ header",
    ".hh": "C++ header",
    ".hpp": "C++ header",
}


def build_graph(root, findings):
    nodes, edges, bad = collect(root, list_files(root), findings)
    return {"nodes": [{"id": n, "bad": n in bad} for n in nodes], "edges": edges}


def fail(message):
    return JSONResponse({"error": message}, status_code=400)


@app.post("/api/scan")
def api_scan(req: ScanRequest):
    root = req.path.strip().strip('"')
    mode = req.mode
    if not root or not Path(root).is_dir():
        return fail("That folder doesn't exist. Paste its full path.")
    try:
        if mode == "history":
            results = scan_history(root)
        else:
            results = scan(root, staged=mode == "staged", syntax_check=req.syntax_check)
        graph = build_graph(root, results)
    except subprocess.CalledProcessError:
        return fail("Git couldn't read this folder. Is it a Git repo?")
    findings = [dict(f._asdict(), advice=ADVICE.get(f.rule, "Review this line")) for f in results]
    return {"findings": findings, "graph": graph,
            "files": [f for f in list_files(root) if "node_modules" not in f.split("/")]}


@app.post("/api/languages")
def api_languages(req: ScanRequest):
    root = req.path.strip().strip('"')
    if not root or not Path(root).is_dir():
        return fail("That folder doesn't exist. Paste its full path.")
    try:
        files = staged_files(root) if req.mode == "staged" else list_files(root)
    except subprocess.CalledProcessError:
        return fail("Git couldn't read this folder. Is it a Git repo?")

    counts = {}
    for name in files:
        if "node_modules" in Path(name).parts:
            continue
        extension = Path(name).suffix.lower()
        language = LANGUAGE_TYPES.get(extension)
        if language:
            key = (language, extension)
            counts[key] = counts.get(key, 0) + 1
    languages = [
        {"name": language, "extension": extension, "count": count}
        for (language, extension), count in sorted(counts.items())
    ]
    return {"languages": languages}


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")


app.mount("/static", StaticFiles(directory=STATIC), name="static")


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=5050)
