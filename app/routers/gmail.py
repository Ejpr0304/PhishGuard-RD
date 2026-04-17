"""
Router de Gmail:
- POST /gmail/list    → Lista los últimos correos de Gmail del usuario
- GET  /gmail/{id}    → Obtiene el detalle de un correo de Gmail
"""
from fastapi import APIRouter, Depends, HTTPException
from typing import List, Optional

from app.schemas import GmailTokenSchema, GmailMensajeSchema, GmailMensajeDetalleSchema
from app.services.auth_service import get_current_user
from app.services.gmail_service import list_gmail_messages, get_gmail_message_detail
from app.models import Usuario
from pydantic import BaseModel

router = APIRouter(prefix="/gmail", tags=["Gmail"])


class GmailListRequest(BaseModel):
    access_token: str
    query: Optional[str] = ""
    max_results: Optional[int] = 6


class GmailDetailRequest(BaseModel):
    access_token: str
    message_id: str


@router.post("/list", response_model=List[GmailMensajeSchema])
async def list_messages(
    data: GmailListRequest,
    current_user: Usuario = Depends(get_current_user),
):
    """
    Lista los correos más recientes del buzón del usuario autenticado.
    Requiere el access_token de Gmail.
    """
    try:
        messages = await list_gmail_messages(
            access_token=data.access_token,
            query=data.query or "",
            max_results=data.max_results or 6,
        )
        return [
            GmailMensajeSchema(
                id=m["id"],
                subject=m.get("subject"),
                sender=m.get("sender"),
                snippet=m.get("snippet"),
                date=m.get("date"),
            )
            for m in messages
        ]
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Error listando correos de Gmail: {str(e)}")


@router.post("/detail", response_model=GmailMensajeDetalleSchema)
async def get_message_detail(
    data: GmailDetailRequest,
    current_user: Usuario = Depends(get_current_user),
):
    """
    Obtiene el detalle completo de un correo de Gmail por su ID.
    """
    try:
        detail = await get_gmail_message_detail(
            access_token=data.access_token,
            message_id=data.message_id,
        )
        return GmailMensajeDetalleSchema(
            id=detail["id"],
            subject=detail.get("subject"),
            sender=detail.get("sender"),
            body=detail.get("body"),
            date=detail.get("date"),
        )
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Error obteniendo detalle de Gmail: {str(e)}")
