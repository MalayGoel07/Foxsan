"""Foxsan dashboard. Run: python app.py  then open http://127.0.0.1:5050"""
import subprocess
from pathlib import Path

import uvicorn
from fastapi import FastAPI
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from graph import targets
from scan import ADVICE, list_files, scan, scan_history

app = FastAPI()
# blocks other websites from reaching this server through DNS tricks
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])
CODE = (".py", ".js", ".jsx", ".ts", ".tsx")
STATIC = Path(__file__).parent / "static"


class ScanRequest(BaseModel):
    path: str = ""
    mode: str = "full"


def build_graph(root, findings):
    known = {f for f in list_files(root) if "node_modules" not in f.split("/")}
    edges = set()
    for name in known:
        path = Path(root) / name
        if name.endswith(CODE) and path.is_file() and path.stat().st_size <= 1_000_000:
            text = path.read_text(encoding="utf-8", errors="ignore")
            edges |= {(name, t) for t in targets(name, text) if t in known and t != name}
    bad = {f.file for f in findings}
    nodes = sorted({n for e in edges for n in e} | (bad & known))
    return {"nodes": [{"id": n, "bad": n in bad} for n in nodes], "edges": sorted(edges)}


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
            results = scan(root, staged=mode == "staged")
        graph = build_graph(root, results)
    except subprocess.CalledProcessError:
        return fail("Git couldn't read this folder. Is it a Git repo?")
    findings = [dict(f._asdict(), advice=ADVICE.get(f.rule, "Review this line")) for f in results]
    return {"findings": findings, "graph": graph,
            "files": [f for f in list_files(root) if "node_modules" not in f.split("/")]}


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")


app.mount("/static", StaticFiles(directory=STATIC), name="static")


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=5050)
