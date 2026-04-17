"""
Servicio de integración con la Gmail API.
Obtiene y parsea correos directamente desde la cuenta de Google del usuario.
"""
import base64
import re
from typing import Optional

import httpx
from bs4 import BeautifulSoup


GMAIL_BASE_URL = "https://gmail.googleapis.com/gmail/v1/users/me"


# ─── Funciones auxiliares ─────────────────────────────────────────────────────

def _decode_body_part(data: str) -> str:
    """Decodifica un fragmento de body en base64url de Gmail."""
    try:
        padded = data + "=" * (4 - len(data) % 4)
        return base64.urlsafe_b64decode(padded).decode("utf-8", errors="ignore")
    except Exception:
        return ""


def _extract_header(headers: list, name: str) -> str:
    """Busca un header por nombre en la lista de headers de Gmail."""
    for h in headers:
        if h.get("name", "").lower() == name.lower():
            return h.get("value", "")
    return ""


def _extract_body_from_payload(payload: dict) -> str:
    """
    Extrae el cuerpo del mensaje recursivamente desde el payload de Gmail.
    Prefiere texto plano; si no hay, usa HTML y limpia las etiquetas.
    """
    mime_type = payload.get("mimeType", "")
    body_data = payload.get("body", {}).get("data", "")

    if mime_type == "text/plain" and body_data:
        return _decode_body_part(body_data)

    if mime_type == "text/html" and body_data:
        html = _decode_body_part(body_data)
        try:
            soup = BeautifulSoup(html, "lxml")
            return soup.get_text(separator=" ", strip=True)
        except Exception:
            return html

    # Buscar recursivamente en las partes del mensaje
    for part in payload.get("parts", []):
        result = _extract_body_from_payload(part)
        if result:
            return result

    return ""


# ─── Funciones Principales ────────────────────────────────────────────────────

async def list_gmail_messages(access_token: str, query: str = "", max_results: int = 6) -> list[dict]:
    """
    Lista los mensajes más recientes del buzón del usuario.

    Args:
        access_token: Token de acceso OAuth2 de Google.
        query: Filtro de búsqueda Gmail (ej: "is:unread", "from:banco.com").
        max_results: Número máximo de mensajes a retornar.

    Returns:
        Lista de dicts con id, subject, sender, snippet y date.
    """
    params = {"maxResults": max_results}
    if query and query.strip():
        params["q"] = query.strip()

    async with httpx.AsyncClient(timeout=20.0) as client:
        # Obtener lista de IDs de mensajes
        list_resp = await client.get(
            f"{GMAIL_BASE_URL}/messages",
            headers={"Authorization": f"Bearer {access_token}"},
            params=params,
        )
        list_resp.raise_for_status()
        message_ids = [m["id"] for m in list_resp.json().get("messages", [])]

        if not message_ids:
            return []

        # Obtener metadatos de cada mensaje en paralelo
        async def fetch_metadata(msg_id: str) -> dict:
            resp = await client.get(
                f"{GMAIL_BASE_URL}/messages/{msg_id}",
                headers={"Authorization": f"Bearer {access_token}"},
                params={"format": "metadata", "metadataHeaders": ["From", "Subject", "Date"]},
            )
            if resp.status_code != 200:
                return {"id": msg_id, "error": f"HTTP {resp.status_code}"}

            data = resp.json()
            headers = data.get("payload", {}).get("headers", [])
            return {
                "id":      data.get("id"),
                "subject": _extract_header(headers, "Subject") or "(Sin asunto)",
                "sender":  _extract_header(headers, "From"),
                "date":    _extract_header(headers, "Date"),
                "snippet": data.get("snippet", ""),
            }

        import asyncio
        results = await asyncio.gather(*[fetch_metadata(mid) for mid in message_ids])
        return list(results)


async def get_gmail_message_detail(access_token: str, message_id: str) -> dict:
    """
    Obtiene el detalle completo de un mensaje de Gmail.

    Args:
        access_token: Token de acceso OAuth2 de Google.
        message_id: ID del mensaje en Gmail.

    Returns:
        Dict con id, subject, sender, date y body completo.
    """
    async with httpx.AsyncClient(timeout=20.0) as client:
        resp = await client.get(
            f"{GMAIL_BASE_URL}/messages/{message_id}",
            headers={"Authorization": f"Bearer {access_token}"},
            params={"format": "full"},
        )
        resp.raise_for_status()
        data = resp.json()

        payload = data.get("payload", {})
        headers = payload.get("headers", [])

        subject = _extract_header(headers, "Subject") or "(Sin asunto)"
        sender  = _extract_header(headers, "From")
        date    = _extract_header(headers, "Date")
        body    = _extract_body_from_payload(payload) or data.get("snippet", "")

        return {
            "id":      data.get("id"),
            "subject": subject,
            "sender":  sender,
            "date":    date,
            "body":    body,
        }
