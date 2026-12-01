import csv
import io
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from src.database import delete_scan, export_rows, get_all_scans, get_history, get_scan, get_stats, init_db, review_scan
from src.email_analysis import load_text_model, load_url_model
from src.parser import EmailFormatError, MAX_MESSAGE_BYTES
from src.scan_service import scan_and_record


ROOT = Path(__file__).resolve().parent
ALLOWED_HOSTS = {"localhost", "127.0.0.1", "::1"} | {
    host.strip().casefold() for host in os.getenv("ETD_WEB_HOSTS", "").split(",") if host.strip()
}
DEMO_FILES = {
    "legitimate": "legitimo/04_soporte_tercerizado.eml",
    "suspicious": "phishing/02_enlace_discrepante_texto_neutro.eml",
    "high": "phishing/03_texto_neutro_destino_ip.eml",
}
Risk = Literal["low", "medium", "high"]
Source = Literal["smtp", "upload", "demo", "legacy"]
Review = Literal["pending", "legitimate", "phishing"]
Mode = Literal["hybrid", "rules"]


class ReviewUpdate(BaseModel):
    review: Review


@asynccontextmanager
async def lifespan(_app):
    await run_in_threadpool(init_db)
    yield


app = FastAPI(title="Email Threat Detector", version="2.0.0", lifespan=lifespan, docs_url=None, redoc_url=None)
app.mount("/static", StaticFiles(directory=ROOT / "static"), name="static")


@app.middleware("http")
async def protect_local_panel(request: Request, call_next):
    host = request.headers.get("host", "")
    try:
        trusted_host = urlsplit(f"//{host}").hostname in ALLOWED_HOSTS
    except ValueError:
        trusted_host = False
    if not trusted_host:
        return JSONResponse({"detail": "El nombre de host del panel no está habilitado."}, status_code=400)

    if request.method in {"POST", "PATCH", "DELETE"}:
        origin = request.headers.get("origin")
        same_origin = origin is None or origin.casefold() == f"{request.url.scheme}://{host}".casefold()
        if not same_origin or request.headers.get("sec-fetch-site") == "cross-site":
            return JSONResponse({"detail": "La operación debe hacerse desde el panel local."}, status_code=403)

    response = await call_next(request)
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
        "font-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
    )
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/", include_in_schema=False)
def read_root():
    return FileResponse(ROOT / "index.html")


@app.get("/api/status")
def status():
    return {
        "version": app.version,
        "models": {
            "text": (load_text_model() or {}).get("version"),
            "url": (load_url_model() or {}).get("version"),
        },
        "max_message_bytes": MAX_MESSAGE_BYTES,
    }


@app.get("/api/stats")
def stats():
    return get_stats()


@app.get("/api/scans")
def scans():
    return get_all_scans()


@app.get("/api/history")
def history(
    q: str = Query("", max_length=160), risk: Risk | None = None, source: Source | None = None,
    review: Review | None = None, limit: int = Query(20, ge=1, le=100), offset: int = Query(0, ge=0),
):
    return get_history(q.strip(), risk, source, review, limit, offset)


@app.get("/api/scans/{scan_id}")
def scan_details(scan_id: int):
    scan = get_scan(scan_id)
    if scan is None:
        raise HTTPException(404, "El análisis no existe.")
    return scan


@app.post("/api/scans", status_code=201)
async def upload(request: Request, mode: Mode = "hybrid"):
    content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if content_type not in {"message/rfc822", "application/octet-stream"}:
        raise HTTPException(415, "Envía el archivo con Content-Type message/rfc822.")
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > MAX_MESSAGE_BYTES:
            raise HTTPException(413, "El mensaje supera el límite de 10 MiB.")
        raw.extend(chunk)
    try:
        return await run_in_threadpool(scan_and_record, bytes(raw), source="upload", use_model=mode == "hybrid")
    except EmailFormatError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.post("/api/demo/{case}", status_code=201)
def run_demo(case: Literal["legitimate", "suspicious", "high"], mode: Mode = "hybrid"):
    raw = (ROOT / "data" / "evaluacion" / DEMO_FILES[case]).read_bytes()
    return scan_and_record(raw, source="demo", use_model=mode == "hybrid")


@app.patch("/api/scans/{scan_id}", status_code=204)
def set_review(scan_id: int, update: ReviewUpdate):
    if not review_scan(scan_id, update.review):
        raise HTTPException(404, "El análisis no existe.")
    return Response(status_code=204)


@app.delete("/api/scans/{scan_id}", status_code=204)
def remove_scan(scan_id: int):
    if not delete_scan(scan_id):
        raise HTTPException(404, "El análisis no existe.")
    return Response(status_code=204)


def _csv_cell(value):
    if isinstance(value, str) and (value.lstrip().startswith(("=", "+", "-", "@")) or value.startswith(("\t", "\r", "\n"))):
        return "'" + value
    return value


@app.get("/api/export.csv")
def export(
    q: str = Query("", max_length=160), risk: Risk | None = None,
    source: Source | None = None, review: Review | None = None,
):
    target = io.StringIO(newline="")
    writer = csv.writer(target)
    writer.writerow(("ID", "Fecha", "IP SMTP", "Remitente", "Asunto", "Puntaje", "Categoría", "Nivel", "Origen", "Revisión"))
    writer.writerows(tuple(_csv_cell(value) for value in row) for row in export_rows(q.strip(), risk, source, review))
    return Response(
        target.getvalue().encode("utf-8-sig"), media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="historial_etd.csv"'},
    )
