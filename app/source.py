"""Read one project file for the dashboard's code viewer."""
import subprocess
from pathlib import Path

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

router = APIRouter()
LIMIT = 1_000_000


class SourceRequest(BaseModel):
    path: str
    file: str
    mode: str = "full"


@router.post("/api/source")
def source(req: SourceRequest):
    base = Path(req.path.strip().strip('"')).resolve()
    target = (base / req.file).resolve()
    if not target.is_relative_to(base):  # blocks ../ and symlinks leaving the project
        raise HTTPException(403, "File is outside the project")
    try:
        if req.mode == "staged":  # show what will be committed, not the working copy
            spec = ":./" + target.relative_to(base).as_posix()
            data = subprocess.run(["git", "-C", str(base), "show", spec], capture_output=True, check=True, timeout=10).stdout
        else:
            if not target.is_file(): raise HTTPException(404, "File not found")
            with target.open("rb") as handle: data = handle.read(LIMIT + 1)
    except (OSError, subprocess.SubprocessError):
        raise HTTPException(400, "Could not read this file")
    if b"\0" in data[:8000]: raise HTTPException(415, "Binary file, no preview")
    return {"text": data[:LIMIT].decode("utf-8", "replace"), "truncated": len(data) > LIMIT}
