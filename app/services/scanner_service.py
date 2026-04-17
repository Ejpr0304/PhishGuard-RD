"""
Servicio de escaneo externo: VirusTotal y URLScan.
Analiza IPs, dominios, hashes y URLs extraídas de correos sospechosos.
"""
import asyncio
import json
import time
from typing import Optional

import httpx

from app.config import get_settings

settings = get_settings()

# ─── Claves API ──────────────────────────────────────────────────────────────
# Insertar aquí las claves o configurarlas en el archivo .env
VT_API_KEY      = settings.vt_api_key       # VirusTotal
URLSCAN_API_KEY = settings.urlscan_api_key  # URLScan.io

VT_BASE_URL      = "https://www.virustotal.com/api/v3"
URLSCAN_BASE_URL = "https://urlscan.io/api/v1"


# ─── VirusTotal ───────────────────────────────────────────────────────────────

async def vt_get_ip_report(ip: str) -> dict:
    """Consulta el reporte de reputación de una IP en VirusTotal."""
    if not ip or not VT_API_KEY or VT_API_KEY in ("dummy_vt_key", "TU_VT_API_KEY"):
        return {"error": "API Key de VirusTotal no configurada"}
    async with httpx.AsyncClient(timeout=20.0) as client:
        try:
            resp = await client.get(
                f"{VT_BASE_URL}/ip_addresses/{ip}",
                headers={"x-apikey": VT_API_KEY},
            )
            if resp.status_code == 200:
                data = resp.json()
                stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                return {
                    "ip": ip,
                    "malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "harmless": stats.get("harmless", 0),
                    "country": data.get("data", {}).get("attributes", {}).get("country", "?"),
                    "raw": data,
                }
            return {"error": f"VT HTTP {resp.status_code}", "ip": ip}
        except Exception as e:
            return {"error": str(e), "ip": ip}


async def vt_get_domain_report(domain: str) -> dict:
    """Consulta el reporte de reputación de un dominio en VirusTotal."""
    if not domain or not VT_API_KEY or VT_API_KEY in ("dummy_vt_key", "TU_VT_API_KEY"):
        return {"error": "API Key de VirusTotal no configurada"}
    async with httpx.AsyncClient(timeout=20.0) as client:
        try:
            resp = await client.get(
                f"{VT_BASE_URL}/domains/{domain}",
                headers={"x-apikey": VT_API_KEY},
            )
            if resp.status_code == 200:
                data = resp.json()
                stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                return {
                    "domain": domain,
                    "malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "harmless": stats.get("harmless", 0),
                    "raw": data,
                }
            return {"error": f"VT HTTP {resp.status_code}", "domain": domain}
        except Exception as e:
            return {"error": str(e), "domain": domain}


async def vt_get_file_hash_report(file_hash: str) -> dict:
    """Consulta el reporte de un hash SHA-256 en VirusTotal."""
    if not file_hash or not VT_API_KEY or VT_API_KEY in ("dummy_vt_key", "TU_VT_API_KEY"):
        return {"error": "API Key de VirusTotal no configurada"}
    async with httpx.AsyncClient(timeout=20.0) as client:
        try:
            resp = await client.get(
                f"{VT_BASE_URL}/files/{file_hash}",
                headers={"x-apikey": VT_API_KEY},
            )
            if resp.status_code == 200:
                data = resp.json()
                stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                return {
                    "hash": file_hash,
                    "malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "harmless": stats.get("harmless", 0),
                }
            return {"error": f"VT HTTP {resp.status_code}", "hash": file_hash}
        except Exception as e:
            return {"error": str(e), "hash": file_hash}


async def vt_scan_url(url: str) -> dict:
    """
    Envía una URL a VirusTotal para análisis y retorna el reporte.
    El proceso es asíncrono: primero se envía, luego se consulta el análisis.
    """
    if not VT_API_KEY or VT_API_KEY in ("dummy_vt_key", "TU_VT_API_KEY"):
        return {"error": "API Key de VirusTotal no configurada"}
    async with httpx.AsyncClient(timeout=30.0) as client:
        try:
            # Paso 1: Enviar la URL para análisis
            submit_resp = await client.post(
                f"{VT_BASE_URL}/urls",
                headers={"x-apikey": VT_API_KEY},
                data={"url": url},
            )
            if submit_resp.status_code not in (200, 201):
                return {"error": f"VT submit HTTP {submit_resp.status_code}", "url": url}

            analysis_id = submit_resp.json().get("data", {}).get("id")
            if not analysis_id:
                return {"error": "No se obtuvo analysis_id de VT", "url": url}

            # Paso 2: Esperar y consultar el resultado (máximo 3 intentos)
            for _ in range(3):
                await asyncio.sleep(3)
                result_resp = await client.get(
                    f"{VT_BASE_URL}/analyses/{analysis_id}",
                    headers={"x-apikey": VT_API_KEY},
                )
                if result_resp.status_code == 200:
                    data = result_resp.json()
                    status = data.get("data", {}).get("attributes", {}).get("status")
                    if status == "completed":
                        stats = data.get("data", {}).get("attributes", {}).get("stats", {})
                        return {
                            "url": url,
                            "malicious": stats.get("malicious", 0),
                            "suspicious": stats.get("suspicious", 0),
                            "harmless": stats.get("harmless", 0),
                            "status": "completed",
                        }
            return {"url": url, "status": "queued", "error": "Análisis aún en progreso"}
        except Exception as e:
            return {"error": str(e), "url": url}


# ─── URLScan.io ───────────────────────────────────────────────────────────────

async def urlscan_submit_and_get(url: str) -> dict:
    """
    Envía una URL a URLScan.io y espera el resultado del escaneo.
    Retorna un resumen con el veredicto de maliciosidad.
    """
    if not URLSCAN_API_KEY or URLSCAN_API_KEY in ("dummy_urlscan_key", "TU_URLSCAN_API_KEY"):
        return {"error": "API Key de URLScan no configurada"}

    async with httpx.AsyncClient(timeout=60.0) as client:
        try:
            # Paso 1: Enviar para escaneo
            submit_resp = await client.post(
                f"{URLSCAN_BASE_URL}/scan/",
                headers={
                    "API-Key": URLSCAN_API_KEY,
                    "Content-Type": "application/json",
                },
                json={"url": url, "visibility": "unlisted"},
            )
            if submit_resp.status_code not in (200, 201):
                return {"error": f"URLScan submit HTTP {submit_resp.status_code}", "url": url}

            result_uuid = submit_resp.json().get("uuid")
            if not result_uuid:
                return {"error": "No se obtuvo UUID de URLScan", "url": url}

            # Paso 2: Esperar y consultar (máximo 5 intentos, 10s entre intentos)
            result_url = f"{URLSCAN_BASE_URL}/result/{result_uuid}/"
            for attempt in range(5):
                await asyncio.sleep(10)
                result_resp = await client.get(result_url)
                if result_resp.status_code == 200:
                    data = result_resp.json()
                    verdicts   = data.get("verdicts", {})
                    overall    = verdicts.get("overall", {})
                    malicious  = overall.get("malicious", False)
                    score      = overall.get("score", 0)
                    categories = overall.get("categories", [])
                    return {
                        "url": url,
                        "uuid": result_uuid,
                        "malicious": malicious,
                        "score": score,
                        "categories": categories,
                        "screenshot": data.get("task", {}).get("screenshotURL", ""),
                        "report_url": f"https://urlscan.io/result/{result_uuid}/",
                    }
                elif result_resp.status_code == 404:
                    # El resultado aún no está listo
                    continue

            return {"url": url, "uuid": result_uuid, "status": "pending", "error": "Resultado aún no disponible"}

        except Exception as e:
            return {"error": str(e), "url": url}


# ─── Análisis Batch ───────────────────────────────────────────────────────────

async def scan_urls_batch(urls: list[str]) -> list[dict]:
    """
    Escanea múltiples URLs de forma concurrente usando VirusTotal y URLScan.
    Retorna una lista de resultados combinados por URL.
    """
    async def scan_single(url: str) -> dict:
        vt_result, urlscan_result = await asyncio.gather(
            vt_scan_url(url),
            urlscan_submit_and_get(url),
            return_exceptions=True,
        )
        vt_res = vt_result if isinstance(vt_result, dict) else {"error": str(vt_result)}
        us_res = urlscan_result if isinstance(urlscan_result, dict) else {"error": str(urlscan_result)}

        # Determinar si es maliciosa basado en ambas fuentes
        vt_malicious = vt_res.get("malicious", 0) > 0
        us_malicious = us_res.get("malicious", False)
        es_maliciosa = vt_malicious or us_malicious

        return {
            "url": url,
            "es_maliciosa": es_maliciosa,
            "virustotal": vt_res,
            "urlscan": us_res,
        }

    # Limitar a máximo 5 URLs para no agotar cuotas de API
    unique_urls = list(dict.fromkeys(urls))
    limited_urls = unique_urls[:5]
    results = await asyncio.gather(*[scan_single(u) for u in limited_urls], return_exceptions=True)
    return [r if isinstance(r, dict) else {"url": "", "error": str(r), "es_maliciosa": False} for r in results]
