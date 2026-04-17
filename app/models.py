"""
Modelos ORM de SQLAlchemy que mapean el esquema de la base de datos.
"""
from datetime import datetime
from sqlalchemy import (
    Column, Integer, String, Text, DateTime, Enum,
    DECIMAL, ForeignKey, Boolean, UniqueConstraint
)
from sqlalchemy.orm import relationship
from app.database import Base
import enum


# ─── Enums Python que reflejan los ENUM de MySQL ──────────────────────────────

class MetodoCarga(str, enum.Enum):
    eml    = "eml"
    manual = "manual"
    gmail  = "gmail"


class Clasificacion(str, enum.Enum):
    SEGURO      = "SEGURO"
    SOSPECHOSO  = "SOSPECHOSO"
    PHISHING    = "PHISHING"


class TipoRegla(str, enum.Enum):
    heuristica = "heuristica"
    regex      = "regex"
    keyword    = "keyword"
    KEYWORD    = "KEYWORD"
    PATRON     = "PATRON"


# ─── Modelos ──────────────────────────────────────────────────────────────────

class Usuario(Base):
    __tablename__ = "usuario"

    usuarioID      = Column(Integer, primary_key=True, autoincrement=True)
    nombre         = Column(String(100), nullable=False)
    email          = Column(String(150), nullable=False, unique=True)
    password_hash  = Column(String(255), nullable=True)   # NULL = usuario Google
    google_id      = Column(String(255), nullable=True, unique=True)
    fecha_registro = Column(DateTime, default=datetime.utcnow, nullable=False)

    mensajes = relationship("Mensaje", back_populates="usuario", cascade="all, delete-orphan")


class Mensaje(Base):
    __tablename__ = "mensaje"

    mensajeID      = Column(Integer, primary_key=True, autoincrement=True)
    usuarioID      = Column(Integer, ForeignKey("usuario.usuarioID", ondelete="CASCADE"), nullable=False)
    uid_correo     = Column(String(255), nullable=True)
    metodo_carga   = Column(Enum(MetodoCarga), nullable=False, default=MetodoCarga.manual)
    sender         = Column(String(255), nullable=True)
    subject        = Column(String(255), nullable=True)
    cuerpo         = Column(Text, nullable=True)
    hash_contenido = Column(String(255), nullable=True)
    ruta_eml       = Column(String(255), nullable=True)
    fecha_subida   = Column(DateTime, default=datetime.utcnow, nullable=False)

    usuario         = relationship("Usuario", back_populates="mensajes")
    urls            = relationship("Url", back_populates="mensaje", cascade="all, delete-orphan")
    resultado_scaneo = relationship("ResultadoScaneo", back_populates="mensaje", uselist=False, cascade="all, delete-orphan")
    resultados_regla = relationship("ResultadoRegla", back_populates="mensaje", cascade="all, delete-orphan")


class Dominio(Base):
    __tablename__ = "dominio"

    dominioID              = Column(Integer, primary_key=True, autoincrement=True)
    dominio                = Column(String(255), nullable=False, unique=True)
    fecha_primera_aparicion = Column(DateTime, default=datetime.utcnow, nullable=False)
    esta_en_blacklist       = Column(Boolean, nullable=False, default=False)


class Url(Base):
    __tablename__ = "url"

    urlID            = Column(Integer, primary_key=True, autoincrement=True)
    mensajeID        = Column(Integer, ForeignKey("mensaje.mensajeID", ondelete="CASCADE"), nullable=False)
    url              = Column(Text, nullable=False)
    dominio_extraido = Column(String(255), nullable=True)
    es_maliciosa     = Column(Boolean, nullable=False, default=False)

    mensaje = relationship("Mensaje", back_populates="urls")


class ResultadoScaneo(Base):
    __tablename__ = "resultado_scan"

    resultadoID   = Column(Integer, primary_key=True, autoincrement=True)
    mensajeID     = Column(Integer, ForeignKey("mensaje.mensajeID", ondelete="CASCADE"), nullable=False, unique=True)
    score         = Column(DECIMAL(5, 2), nullable=False, default=0.00)
    clasificacion = Column(Enum(Clasificacion), nullable=False, default=Clasificacion.SEGURO)
    detalle       = Column(Text, nullable=True)
    fecha_scan    = Column(DateTime, default=datetime.utcnow, nullable=False)

    mensaje = relationship("Mensaje", back_populates="resultado_scaneo")


class Regla(Base):
    __tablename__ = "regla"

    reglaID        = Column(Integer, primary_key=True, autoincrement=True)
    nombre         = Column(String(150), nullable=False)
    descripcion    = Column(Text, nullable=True)
    tipo           = Column(Enum(TipoRegla), nullable=False, default=TipoRegla.keyword)
    patron         = Column(Text, nullable=False)
    peso           = Column(DECIMAL(5, 2), nullable=False, default=1.00)
    activa         = Column(Boolean, nullable=False, default=True)
    fecha_creacion = Column(DateTime, default=datetime.utcnow, nullable=False)

    resultados_regla = relationship("ResultadoRegla", back_populates="regla")


class ResultadoRegla(Base):
    __tablename__ = "resultado_regla"

    resultadoReglaID = Column(Integer, primary_key=True, autoincrement=True)
    mensajeID        = Column(Integer, ForeignKey("mensaje.mensajeID", ondelete="CASCADE"), nullable=False)
    reglaID          = Column(Integer, ForeignKey("regla.reglaID", ondelete="CASCADE"), nullable=False)
    activada         = Column(Boolean, nullable=False, default=False)
    valor_detectado  = Column(Text, nullable=True)

    mensaje = relationship("Mensaje", back_populates="resultados_regla")
    regla   = relationship("Regla", back_populates="resultados_regla")
