"""
Motor de base de datos SQLAlchemy y gestión de sesiones.
"""
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, DeclarativeBase
from app.config import get_settings

settings = get_settings()

engine = create_engine(
    settings.database_url,
    pool_pre_ping=True,          # Reconectar si la conexión se perdió
    pool_recycle=3600,           # Reciclar conexiones cada hora
    echo=False,                  # Cambiar a True para debug SQL
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


class Base(DeclarativeBase):
    """Clase base para todos los modelos ORM."""
    pass


def get_db():
    """Dependencia FastAPI para inyectar sesión de base de datos."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
