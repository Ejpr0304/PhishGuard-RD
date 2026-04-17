"""
Esquemas Pydantic para validación de request/response.
"""
from pydantic import BaseModel, EmailStr, Field
from typing import Optional, List
from datetime import datetime
from enum import Enum


# ─── Enums ────────────────────────────────────────────────────────────────────

class MetodoCarga(str, Enum):
    eml    = "eml"
    manual = "manual"
    gmail  = "gmail"


class Clasificacion(str, Enum):
    SEGURO     = "SEGURO"
    SOSPECHOSO = "SOSPECHOSO"
    PHISHING   = "PHISHING"


class TipoRegla(str, Enum):
    heuristica = "heuristica"
    regex      = "regex"
    keyword    = "keyword"
    KEYWORD    = "KEYWORD"
    PATRON     = "PATRON"


# ─── Auth ─────────────────────────────────────────────────────────────────────

class UsuarioRegistroSchema(BaseModel):
    nombre: str = Field(..., min_length=2, max_length=100)
    email: EmailStr
    password: str = Field(..., min_length=6, max_length=128)


class UsuarioLoginSchema(BaseModel):
    email: EmailStr
    password: str


class UsuarioResponseSchema(BaseModel):
    usuarioID: int
    nombre: str
    email: str
    fecha_registro: datetime

    class Config:
        from_attributes = True


class TokenSchema(BaseModel):
    access_token: str
    token_type: str = "bearer"
    usuario: UsuarioResponseSchema


class GoogleTokenSchema(BaseModel):
    """Token de acceso de Google OAuth enviado desde el frontend."""
    access_token: str


class GoogleRegisterSchema(BaseModel):
    """Datos para completar el registro de un usuario de Google."""
    nombre: str = Field(..., min_length=2, max_length=100, description="Nombre del usuario (puede ser editado)")
    google_access_token: str = Field(..., description="Access token de Google para re-verificar identidad")


# ─── Correo Manual ────────────────────────────────────────────────────────────

class CorreoManualSchema(BaseModel):
    sender: str = Field(..., description="Remitente del correo")
    subject: str = Field(..., description="Asunto del correo")
    cuerpo: str = Field(..., description="Cuerpo del correo")
    urls: Optional[List[str]] = Field(default=[], description="URLs adicionales proporcionadas manualmente")


# ─── Reglas ───────────────────────────────────────────────────────────────────

class ReglaBase(BaseModel):
    nombre: str = Field(..., max_length=150)
    descripcion: Optional[str] = None
    tipo: TipoRegla = TipoRegla.keyword
    patron: str
    peso: float = 1.00
    activa: bool = True

class ReglaCreate(ReglaBase):
    pass

class ReglaUpdate(ReglaBase):
    pass

class ReglaResponse(ReglaBase):
    reglaID: int
    fecha_creacion: datetime

    class Config:
        from_attributes = True


# ─── Gmail ────────────────────────────────────────────────────────────────────

class GmailTokenSchema(BaseModel):
    """Token de acceso de Gmail enviado desde el frontend."""
    access_token: str
    query: Optional[str] = Field(default="", description="Filtro de búsqueda Gmail, ej: is:unread")


class GmailMensajeSchema(BaseModel):
    id: str
    subject: Optional[str]
    sender: Optional[str]
    snippet: Optional[str]
    date: Optional[str]


class GmailMensajeDetalleSchema(BaseModel):
    id: str
    subject: Optional[str]
    sender: Optional[str]
    body: Optional[str]
    date: Optional[str]


# ─── Resultado de Análisis ────────────────────────────────────────────────────

class UrlResultadoSchema(BaseModel):
    url: str
    dominio: Optional[str]
    es_maliciosa: bool
    urlscan_resultado: Optional[dict] = None
    virustotal_resultado: Optional[dict] = None


class ReglaActivadaSchema(BaseModel):
    nombre: str
    descripcion: Optional[str]
    valor_detectado: Optional[str]
    peso: float


class AnalisisResultadoSchema(BaseModel):
    mensajeID: int
    sender: Optional[str]
    subject: Optional[str]
    clasificacion: Clasificacion
    score: float
    hash_contenido: Optional[str]
    ip_sender: Optional[str]
    dominio_sender: Optional[str]
    urls: List[UrlResultadoSchema]
    reglas_activadas: List[ReglaActivadaSchema]
    virustotal_ip: Optional[dict] = None
    virustotal_dominio: Optional[dict] = None
    detalle_json: Optional[dict] = None


# ─── Historial ────────────────────────────────────────────────────────────────

class HistorialItemSchema(BaseModel):
    mensajeID: int
    sender: Optional[str]
    subject: Optional[str]
    clasificacion: Optional[Clasificacion]
    score: Optional[float]
    fecha_subida: datetime
    metodo_carga: MetodoCarga

    class Config:
        from_attributes = True
