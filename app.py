from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse

from src.database import get_all_scans, init_db


INDEX_PATH = Path(__file__).resolve().parent / "index.html"

app = FastAPI(title="Phishing Detector WLAN API")
init_db()


@app.get("/")
def read_root():
    return FileResponse(INDEX_PATH)


@app.get("/api/scans")
def get_scans():
    return get_all_scans()