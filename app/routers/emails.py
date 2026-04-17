"""
Router de análisis de correos:
- POST /emails/upload-eml     → Subir archivo .eml
- POST /emails/manual         → Análisis de correo manual
- POST /emails/analyze/{id}   → Analizar un mensaje ya guardado
- GET  /emails/history        → Historial de análisis del usuario
- GET  /emails/{id}           → Detalle de un análisis
"""
import hashlib
import json
import os
import shutil
from pathlib import Path
from typing import List, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Mensaje, MetodoCarga, Url, Usuario
from app.schemas import AnalisisResultadoSchema, CorreoManualSchema, HistorialItemSchema
from app.services.auth_service import get_current_user
from app.services.classifier import classify_email
from app.services.email_parser import parse_eml_file, parse_manual_input
from app.services.scanner_service import (
    scan_urls_batch,
    vt_get_domain_report,
    vt_get_file_hash_report,
    vt_get_ip_report,
)

router = APIRouter(prefix="/emails", tags=["Correos"])

UPLOAD_DIR = Path("uploads/eml")
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)


# ─── Función interna de análisis ────────────────────────────────────────────

async def _run_analysis(
    db: Session,
    mensaje: Mensaje,
    parsed_data: dict,
) -> dict:
    """
    Ejecuta el análisis completo de un mensaje ya guardado en la BD.
    Llama a VirusTotal, URLScan y al clasificador.
    """
    ip_sender     = parsed_data.get("ip_sender")
    dominio_sender = parsed_data.get("dominio_sender")
    hash_contenido = parsed_data.get("hash_contenido")
    urls           = parsed_data.get("urls", [])

    # Guardar URLs en la base de datos
    for url_str in urls:
        from urllib.parse import urlparse
        try:
            domain = urlparse(url_str).netloc.lstrip("www.").lower()
        except Exception:
            domain = None

        url_obj = Url(
            mensajeID=mensaje.mensajeID,
            url=url_str,
            dominio_extraido=domain,
        )
        db.add(url_obj)
    db.commit()

    # Llamar a las APIs externas de forma concurrente
    import asyncio

    async def _empty_dict(): return {}
    async def _empty_list(): return []

    vt_ip_task     = vt_get_ip_report(ip_sender) if ip_sender else _empty_dict()
    vt_domain_task = vt_get_domain_report(dominio_sender) if dominio_sender else _empty_dict()
    vt_hash_task   = vt_get_file_hash_report(hash_contenido) if hash_contenido else _empty_dict()
    url_scan_task  = scan_urls_batch(urls) if urls else _empty_list()

    vt_ip_res, vt_domain_res, vt_hash_res, url_results = await asyncio.gather(
        vt_ip_task,
        vt_domain_task,
        vt_hash_task,
        url_scan_task,
        return_exceptions=True,
    )

    # Convertir excepciones en dicts vacíos
    vt_ip_res     = vt_ip_res     if isinstance(vt_ip_res, dict)     else {}
    vt_domain_res = vt_domain_res if isinstance(vt_domain_res, dict) else {}
    vt_hash_res   = vt_hash_res   if isinstance(vt_hash_res, dict)   else {}
    url_results   = url_results   if isinstance(url_results, list)   else []

    # Clasificar
    return classify_email(
        db=db,
        mensaje=mensaje,
        parsed_data=parsed_data,
        url_scan_results=url_results,
        vt_ip_result=vt_ip_res,
        vt_domain_result=vt_domain_res,
        vt_hash_result=vt_hash_res,
    )


# ─── Endpoints ───────────────────────────────────────────────────────────────

@router.post("/upload-eml", status_code=status.HTTP_201_CREATED)
async def upload_eml(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: Usuario = Depends(get_current_user),
):
    """
    Sube un archivo .eml, lo parsea y realiza el análisis completo.
    Retorna el resultado de clasificación.
    """
    if not file.filename.endswith(".eml"):
        raise HTTPException(status_code=400, detail="Solo se aceptan archivos .eml")

    file_bytes = await file.read()

    # Guardar el archivo en disco
    save_path = UPLOAD_DIR / f"{current_user.usuarioID}_{file.filename}"
    with open(save_path, "wb") as f:
        f.write(file_bytes)

    # Parsear
    parsed_data = parse_eml_file(file_bytes)

    # Guardar mensaje en BD
    mensaje = Mensaje(
        usuarioID=current_user.usuarioID,
        metodo_carga=MetodoCarga.eml,
        sender=parsed_data.get("sender"),
        subject=parsed_data.get("subject"),
        cuerpo=parsed_data.get("body_text", "")[:65535],
        hash_contenido=parsed_data.get("hash_contenido"),
        ruta_eml=str(save_path),
    )
    db.add(mensaje)
    db.commit()
    db.refresh(mensaje)

    return await _run_analysis(db, mensaje, parsed_data)


@router.post("/manual", status_code=status.HTTP_201_CREATED)
async def analyze_manual(
    data: CorreoManualSchema,
    db: Session = Depends(get_db),
    current_user: Usuario = Depends(get_current_user),
):
    """Analiza un correo ingresado manualmente (sender, subject, cuerpo, urls)."""
    parsed_data = parse_manual_input(
        sender=data.sender,
        subject=data.subject,
        cuerpo=data.cuerpo,
        extra_urls=data.urls,
    )

    mensaje = Mensaje(
        usuarioID=current_user.usuarioID,
        metodo_carga=MetodoCarga.manual,
        sender=parsed_data.get("sender"),
        subject=parsed_data.get("subject"),
        cuerpo=parsed_data.get("body_text", "")[:65535],
        hash_contenido=parsed_data.get("hash_contenido"),
    )
    db.add(mensaje)
    db.commit()
    db.refresh(mensaje)

    return await _run_analysis(db, mensaje, parsed_data)


@router.post("/from-gmail", status_code=status.HTTP_201_CREATED)
async def analyze_gmail_message(
    gmail_access_token: str = Form(...),
    message_id: str = Form(...),
    db: Session = Depends(get_db),
    current_user: Usuario = Depends(get_current_user),
):
    """
    Obtiene un correo de Gmail por su ID, lo parsea y lo analiza.
    Requiere el access_token de Gmail del usuario.
    """
    from app.services.gmail_service import get_gmail_message_detail

    try:
        detail = await get_gmail_message_detail(gmail_access_token, message_id)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Error obteniendo correo de Gmail: {e}")

    parsed_data = parse_manual_input(
        sender=detail.get("sender", ""),
        subject=detail.get("subject", ""),
        cuerpo=detail.get("body", ""),
    )

    mensaje = Mensaje(
        usuarioID=current_user.usuarioID,
        uid_correo=message_id,
        metodo_carga=MetodoCarga.gmail,
        sender=parsed_data.get("sender"),
        subject=parsed_data.get("subject"),
        cuerpo=parsed_data.get("body_text", "")[:65535],
        hash_contenido=parsed_data.get("hash_contenido"),
    )
    db.add(mensaje)
    db.commit()
    db.refresh(mensaje)

    return await _run_analysis(db, mensaje, parsed_data)


@router.get("/history", response_model=List[HistorialItemSchema])
def get_history(
    db: Session = Depends(get_db),
    current_user: Usuario = Depends(get_current_user),
    limit: int = 20,
    offset: int = 0,
):
    """Retorna el historial de correos analizados del usuario autenticado."""
    mensajes = (
        db.query(Mensaje)
        .filter(Mensaje.usuarioID == current_user.usuarioID)
        .order_by(Mensaje.fecha_subida.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )

    result = []
    for m in mensajes:
        clasificacion = None
        score = None
        if m.resultado_scaneo:
            clasificacion = m.resultado_scaneo.clasificacion.value
            score = float(m.resultado_scaneo.score)

        result.append(HistorialItemSchema(
            mensajeID=m.mensajeID,
            sender=m.sender,
            subject=m.subject,
            clasificacion=clasificacion,
            score=score,
            fecha_subida=m.fecha_subida,
            metodo_carga=m.metodo_carga.value,
        ))
    return result


@router.get("/{mensaje_id}")
def get_email_detail(
    mensaje_id: int,
    db: Session = Depends(get_db),
    current_user: Usuario = Depends(get_current_user),
):
    """Retorna el detalle completo de un análisis por ID."""
    mensaje = db.query(Mensaje).filter(
        Mensaje.mensajeID == mensaje_id,
        Mensaje.usuarioID == current_user.usuarioID,
    ).first()

    if not mensaje:
        raise HTTPException(status_code=404, detail="Mensaje no encontrado")

    resultado = mensaje.resultado_scaneo
    urls = mensaje.urls
    reglas = mensaje.resultados_regla

    return {
        "mensajeID":       mensaje.mensajeID,
        "sender":          mensaje.sender,
        "subject":         mensaje.subject,
        "metodo_carga":    mensaje.metodo_carga.value,
        "fecha_subida":    mensaje.fecha_subida.isoformat(),
        "hash_contenido":  mensaje.hash_contenido,
        "clasificacion":   resultado.clasificacion.value if resultado else None,
        "score":           float(resultado.score) if resultado else None,
        "detalle":         json.loads(resultado.detalle) if resultado and resultado.detalle else {},
        "urls": [
            {
                "url": u.url,
                "dominio_extraido": u.dominio_extraido,
                "es_maliciosa": u.es_maliciosa,
            }
            for u in urls
        ],
        "reglas_activadas": [
            {
                "nombre":          rr.regla.nombre if rr.regla else "",
                "valor_detectado": rr.valor_detectado,
                "activada":        rr.activada,
            }
            for rr in reglas
        ],
    }
