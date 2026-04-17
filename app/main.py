"""
Punto de entrada principal de la aplicación FastAPI.
Configura CORS, incluye todos los routers y arranca el servidor.
"""
import asyncio
from contextlib import asynccontextmanager

import uvicorn
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from app.database import engine, Base
from app.routers import auth, emails, gmail, rules


# ─── Ciclo de vida de la app ─────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Crea las tablas al arrancar si no existen (idempotente)."""
    Base.metadata.create_all(bind=engine)
    yield


# ─── Aplicación FastAPI ───────────────────────────────────────────────────────

app = FastAPI(
    title="Phishing Detector API",
    description="Sistema de detección de phishing mediante análisis heurístico e integración con VirusTotal y URLScan.",
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

# ─── CORS ──────────────────────────────────────────────────────────────────────
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],         # Ajustar en producción con dominios específicos
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ─── Routers ──────────────────────────────────────────────────────────────────
app.include_router(auth.router)
app.include_router(emails.router)
app.include_router(gmail.router)
app.include_router(rules.router)

import sys
import os
from pathlib import Path
from starlette.responses import Response

class NoCacheStaticFiles(StaticFiles):
    def is_not_modified(self, response_headers, request_headers) -> bool:
        return False

    async def get_response(self, path: str, scope) -> Response:
        response = await super().get_response(path, scope)
        response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
        response.headers["Expires"] = "0"
        response.headers["Pragma"] = "no-cache"
        return response

import logging

if hasattr(sys, '_MEIPASS'):
    base_dir = Path(sys._MEIPASS)
else:
    base_dir = Path(__file__).resolve().parent.parent

frontend_path = base_dir / "frontend"

if frontend_path.exists():
    app.mount("/", NoCacheStaticFiles(directory=str(frontend_path), html=True), name="frontend")



# ─── Ruta de health check ────────────────────────────────────────────────────
@app.get("/health", tags=["Sistema"])
async def health_check():
    return {"status": "ok", "version": "1.0.0"}


# ─── Entry point ─────────────────────────────────────────────────────────────
if __name__ == "__main__":
    uvicorn.run(
        app,
        host="0.0.0.0",
        port=8000,
        reload=False,
        log_level="info",
    )
