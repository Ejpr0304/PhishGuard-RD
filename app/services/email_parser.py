"""
Servicio de parsing de correos electrónicos.
Soporta:
- Archivos .eml
- Texto plano (entrada manual)
Extrae: sender, subject, body, URLs, IPs, dominios, hash SHA-256.
"""
import email
import hashlib
import re
import socket
from email import policy
from email.parser import BytesParser
from typing import Optional
from urllib.parse import urlparse

from bs4 import BeautifulSoup


# ─── Constantes y Patrones ────────────────────────────────────────────────────

# Expresión regular para extraer URLs o dominios del texto
URL_REGEX = re.compile(
    r"(?:https?://[^\s<>\"'{}|\\^`\[\]]+)|(?:\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}(?:/[^\s<>\"'{}|\\^`\[\]]*)?\b)",
    re.IGNORECASE
)

# Expresión regular para detectar IPs en cabeceras
IP_REGEX = re.compile(
    r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
)


# ─── Funciones Auxiliares ─────────────────────────────────────────────────────

def extract_urls_from_text(text: str) -> list[str]:
    """Extrae todas las URLs encontradas en un texto."""
    if not text:
        return []
    
    matches = URL_REGEX.findall(text)
    valid_urls = []
    
    # Extensiones a ignorar para no atrapar nombres de archivos como dominios
    ignored_exts = {".jpg", ".jpeg", ".png", ".gif", ".pdf", ".docx", ".xlsx", ".zip", ".rar", ".mp3", ".mp4"}
    
    for m in matches:
        m_lower = m.lower()
        if any(m_lower.endswith(ext) for ext in ignored_exts):
            continue
        # Asegurarse de excluir correos si el dominio coincide de forma aislada
        # (Aunque si es un correo, registrar su dominio no es necesariamente malo, pero para link puro:)
        valid_urls.append(m)
        
    return valid_urls


def extract_domain_from_url(url: str) -> Optional[str]:
    """Extrae el dominio limpio de una URL."""
    try:
        parsed = urlparse(url)
        return parsed.netloc.lower().lstrip("www.")
    except Exception:
        return None


def extract_domain_from_email(email_address: str) -> Optional[str]:
    """Extrae el dominio de una dirección de correo electrónico."""
    if not email_address:
        return None
    match = re.search(r"@([\w.\-]+)", email_address)
    if match:
        return match.group(1).lower()
    return None


def resolve_ip_from_domain(domain: str) -> Optional[str]:
    """Intenta resolver la IP de un dominio usando DNS."""
    try:
        return socket.gethostbyname(domain)
    except Exception:
        return None


def compute_sha256(text: str) -> str:
    """Calcula el hash SHA-256 de un texto."""
    return hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()


def extract_html_text(html_content: str) -> str:
    """Extrae texto limpio de HTML usando BeautifulSoup."""
    try:
        soup = BeautifulSoup(html_content, "lxml")
        return soup.get_text(separator=" ", strip=True)
    except Exception:
        return html_content


def extract_ips_from_headers(raw_headers: str) -> list[str]:
    """Extrae todas las IPs que aparecen en las cabeceras del correo."""
    if not raw_headers:
        return []
    return list(set(IP_REGEX.findall(raw_headers)))


# ─── Parser de .EML ───────────────────────────────────────────────────────────

def parse_eml_file(file_bytes: bytes) -> dict:
    """
    Parsea un archivo .eml y extrae toda la información relevante.

    Retorna un dict con:
    - sender, subject, body_text, body_html
    - urls, dominios_urls, ip_sender, dominio_sender
    - hash_contenido, raw_headers
    """
    msg = BytesParser(policy=policy.default).parsebytes(file_bytes)

    sender  = msg.get("From", "")
    subject = msg.get("Subject", "")
    raw_headers = str(msg.items())

    # Extraer cuerpo del mensaje (texto plano y HTML)
    body_text = ""
    body_html = ""

    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            if content_type == "text/plain" and not body_text:
                body_text = part.get_payload(decode=True).decode(
                    part.get_content_charset() or "utf-8", errors="ignore"
                )
            elif content_type == "text/html" and not body_html:
                body_html = part.get_payload(decode=True).decode(
                    part.get_content_charset() or "utf-8", errors="ignore"
                )
    else:
        raw_payload = msg.get_payload(decode=True)
        if raw_payload:
            charset = msg.get_content_charset() or "utf-8"
            decoded = raw_payload.decode(charset, errors="ignore")
            if msg.get_content_type() == "text/html":
                body_html = decoded
            else:
                body_text = decoded

    # Si solo hay HTML, extraer el texto
    full_text = body_text or extract_html_text(body_html)

    # Extraer información adicional
    urls             = extract_urls_from_text(full_text + " " + body_html)
    dominio_sender   = extract_domain_from_email(sender)
    ip_from_headers  = extract_ips_from_headers(raw_headers)
    ip_sender        = ip_from_headers[0] if ip_from_headers else resolve_ip_from_domain(dominio_sender or "")
    hash_contenido   = compute_sha256(full_text)

    dominios_urls = [extract_domain_from_url(u) for u in urls if u]
    dominios_urls = list({d for d in dominios_urls if d})

    return {
        "sender":          sender,
        "subject":         subject,
        "body_text":       full_text,
        "body_html":       body_html,
        "urls":            urls,
        "dominios_urls":   dominios_urls,
        "ip_sender":       ip_sender,
        "dominio_sender":  dominio_sender,
        "hash_contenido":  hash_contenido,
        "raw_headers":     raw_headers,
    }


def parse_manual_input(sender: str, subject: str, cuerpo: str, extra_urls: list[str] = None) -> dict:
    """
    Procesa una entrada manual de correo.
    Combina las URLs del cuerpo con las proporcionadas explícitamente.
    """
    urls_from_body = extract_urls_from_text(cuerpo)
    all_urls       = urls_from_body + (extra_urls or [])

    dominio_sender  = extract_domain_from_email(sender)
    ip_sender       = resolve_ip_from_domain(dominio_sender or "")
    hash_contenido  = compute_sha256(cuerpo)

    dominios_urls = [extract_domain_from_url(u) for u in all_urls if u]
    dominios_urls = list({d for d in dominios_urls if d})

    return {
        "sender":         sender,
        "subject":        subject,
        "body_text":      cuerpo,
        "body_html":      "",
        "urls":           all_urls,
        "dominios_urls":  dominios_urls,
        "ip_sender":      ip_sender,
        "dominio_sender": dominio_sender,
        "hash_contenido": hash_contenido,
        "raw_headers":    "",
    }
