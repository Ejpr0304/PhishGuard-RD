"""
Motor de clasificación de phishing.
Combina resultados de APIs externas con reglas heurísticas para asignar
un score y clasificar cada correo como SEGURO, SOSPECHOSO o PHISHING.
"""
import json
import re
from typing import Optional

from sqlalchemy.orm import Session

from app.models import Mensaje, Regla, ResultadoRegla, ResultadoScaneo, Url, Dominio
from app.models import Clasificacion


# ─── Umbrales de clasificación ────────────────────────────────────────────────
# Score de 0 a 100:
#   0–39  → SEGURO
#  40–69  → SOSPECHOSO
#  70–100 → PHISHING

THRESHOLD_PHISHING    = 70.0
THRESHOLD_SOSPECHOSO  = 40.0


# ─── Puntuaciones fijas de APIs externas ─────────────────────────────────────

SCORE_VT_IP_MALICIOUS      = 30.0  # IP marcada como maliciosa en VT
SCORE_VT_DOMAIN_MALICIOUS  = 30.0  # Dominio marcado como malicioso en VT
SCORE_VT_URL_MALICIOUS     = 25.0  # URL marcada como maliciosa en VT (por URL)
SCORE_URLSCAN_MALICIOUS    = 20.0  # URL marcada como maliciosa en URLScan


def apply_heuristic_rules(
    db: Session,
    mensaje: Mensaje,
    texto: str,
) -> tuple[float, list[dict]]:
    """
    Aplica todas las reglas activas de la tabla `regla` al texto del correo.

    Returns:
        (score_total, lista_de_reglas_activadas)
    """
    reglas = db.query(Regla).filter(Regla.activa == True).all()
    score_total = 0.0
    activadas = []

    full_text = (texto or "").lower()

    for regla in reglas:
        patron = regla.patron or ""
        match_value = None

        if regla.tipo.value in ("keyword", "KEYWORD"):
            # Buscar cualquiera de las keywords separadas por | o ,
            keywords = [k.strip() for k in re.split(r'[|,]', patron) if k.strip()]
            for kw in keywords:
                count = full_text.count(kw.lower())
                for _ in range(count):
                    score_total += float(regla.peso)
                    activadas.append({
                        "reglaID":         regla.reglaID,
                        "nombre":          regla.nombre,
                        "descripcion":     regla.descripcion,
                        "valor_detectado": kw,
                        "peso":            float(regla.peso),
                    })
                    resultado_regla = ResultadoRegla(
                        mensajeID=mensaje.mensajeID,
                        reglaID=regla.reglaID,
                        activada=True,
                        valor_detectado=kw,
                    )
                    db.add(resultado_regla)

        elif regla.tipo.value in ("regex", "heuristica", "PATRON"):
            try:
                matches = list(re.finditer(patron, full_text, re.IGNORECASE))
                for match in matches:
                    val = match.group(0)
                    score_total += float(regla.peso)
                    activadas.append({
                        "reglaID":         regla.reglaID,
                        "nombre":          regla.nombre,
                        "descripcion":     regla.descripcion,
                        "valor_detectado": val,
                        "peso":            float(regla.peso),
                    })
                    resultado_regla = ResultadoRegla(
                        mensajeID=mensaje.mensajeID,
                        reglaID=regla.reglaID,
                        activada=True,
                        valor_detectado=val,
                    )
                    db.add(resultado_regla)
            except re.error:
                pass

    db.commit()
    return score_total, activadas


def classify_email(
    db: Session,
    mensaje: Mensaje,
    parsed_data: dict,
    url_scan_results: list[dict],
    vt_ip_result: Optional[dict],
    vt_domain_result: Optional[dict],
    vt_hash_result: Optional[dict],
) -> dict:
    """
    Clasificador principal de correos.

    Parámetros:
        db: Sesión de base de datos
        mensaje: ORM del mensaje ya guardado
        parsed_data: Resultado del parser (sender, subject, body_text, urls, etc.)
        url_scan_results: Lista con resultados por URL [{url, es_maliciosa, virustotal, urlscan}]
        vt_ip_result: Resultado de VT para la IP del sender
        vt_domain_result: Resultado de VT para el dominio del sender
        vt_hash_result: Resultado de VT para el hash del contenido

    Returns:
        Dict completo con score, clasificacion, reglas activadas, detalle, etc.
    """
    score = 0.0
    detalle = {
        "heuristicas": [],
        "urls_maliciosas": [],
        "vt_ip": {},
        "vt_domain": {},
        "vt_hash": {},
        "urlscan": [],
    }

    # ── 1. Score por IP maliciosa en VirusTotal ─────────────────────────────
    if vt_ip_result and vt_ip_result.get("malicious", 0) > 0:
        score += SCORE_VT_IP_MALICIOUS
        detalle["vt_ip"] = vt_ip_result

    # ── 2. Score por dominio malicioso en VirusTotal ────────────────────────
    if vt_domain_result and vt_domain_result.get("malicious", 0) > 0:
        score += SCORE_VT_DOMAIN_MALICIOUS
        detalle["vt_domain"] = vt_domain_result

    # ── 3. Score por hash malicioso en VirusTotal ───────────────────────────
    if vt_hash_result and vt_hash_result.get("malicious", 0) > 0:
        score += 20.0
        detalle["vt_hash"] = vt_hash_result

    # ── 4. Score por URLs maliciosas ────────────────────────────────────────
    todas_urls = parsed_data.get("urls", [])
    if not todas_urls:
        todas_urls = [r.get("url", "") for r in url_scan_results]
        
    scan_dict = {res.get("url", ""): res for res in url_scan_results}

    for url_str in todas_urls:
        if not url_str: continue
        url_result = scan_dict.get(url_str, {})
        vt_res  = url_result.get("virustotal", {})
        us_res  = url_result.get("urlscan", {})
        es_maliciosa = False

        if vt_res.get("malicious", 0) > 0:
            score += SCORE_VT_URL_MALICIOUS
            es_maliciosa = True

        if us_res.get("malicious", False):
            score += SCORE_URLSCAN_MALICIOUS
            es_maliciosa = True

        if es_maliciosa:
            detalle["urls_maliciosas"].append(url_str)

        # Actualizar flag en la tabla URL
        url_obj = db.query(Url).filter(
            Url.mensajeID == mensaje.mensajeID,
            Url.url == url_str,
        ).first()
        if url_obj:
            url_obj.es_maliciosa = es_maliciosa
            db.commit()

    # ── 5. Score por reglas heurísticas ────────────────────────────────────
    texto_analizar = f"{parsed_data.get('sender', '')} {parsed_data.get('subject', '')} {parsed_data.get('body_text', '')}"
    score_heuristico, reglas_activadas = apply_heuristic_rules(db, mensaje, texto_analizar)
    score += score_heuristico
    detalle["heuristicas"] = reglas_activadas

    # ── 6. Normalizar score (máx 100) ──────────────────────────────────────
    score = min(score, 100.0)

    # ── 7. Clasificación final ─────────────────────────────────────────────
    if score >= THRESHOLD_PHISHING:
        clasificacion = Clasificacion.PHISHING
    elif score >= THRESHOLD_SOSPECHOSO:
        clasificacion = Clasificacion.SOSPECHOSO
    else:
        clasificacion = Clasificacion.SEGURO

    # ── 8. Guardar resultado en la base de datos ───────────────────────────
    resultado = db.query(ResultadoScaneo).filter(
        ResultadoScaneo.mensajeID == mensaje.mensajeID
    ).first()

    if resultado:
        resultado.score         = round(score, 2)
        resultado.clasificacion = clasificacion
        resultado.detalle       = json.dumps(detalle, ensure_ascii=False)
    else:
        resultado = ResultadoScaneo(
            mensajeID=mensaje.mensajeID,
            score=round(score, 2),
            clasificacion=clasificacion,
            detalle=json.dumps(detalle, ensure_ascii=False),
        )
        db.add(resultado)

    db.commit()
    db.refresh(resultado)

    return {
        "mensajeID":        mensaje.mensajeID,
        "sender":           mensaje.sender,
        "subject":          mensaje.subject,
        "clasificacion":    clasificacion.value,
        "score":            round(score, 2),
        "hash_contenido":   mensaje.hash_contenido,
        "ip_sender":        parsed_data.get("ip_sender"),
        "dominio_sender":   parsed_data.get("dominio_sender"),
        "reglas_activadas": reglas_activadas,
        "virustotal_ip":    vt_ip_result,
        "virustotal_dominio": vt_domain_result,
        "detalle":          detalle,
        "urls":             url_scan_results,
    }
