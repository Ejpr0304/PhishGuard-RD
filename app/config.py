"""
Configuración centralizada del proyecto.
Lee variables desde .env usando pydantic-settings.
"""
from pydantic_settings import BaseSettings
from functools import lru_cache


import sys
from pathlib import Path

if hasattr(sys, '_MEIPASS'):
    base_dir = Path(sys._MEIPASS)
else:
    base_dir = Path(__file__).resolve().parent.parent

_env_path = str(base_dir / ".env")

class Settings(BaseSettings):
    # Base de datos
    db_host: str = "localhost"
    db_port: int = 3306
    db_user: str = "root"
    db_password: str = "root"
    db_name: str = "sistema_phishing"

    # JWT
    secret_key: str = "CAMBIA_ESTA_CLAVE_SECRETA_EN_PRODUCCION"
    algorithm: str = "HS256"
    access_token_expire_minutes: int = 60

    # Google OAuth
    google_client_id: str = ""  # Tu Google OAuth Client ID
    google_client_secret: str = ""

    # APIs externas
    vt_api_key: str = "f2759e35c6cb83b66c9c434a5f98247a78572310ae757bb61b3edf2c011007d8"
    urlscan_api_key: str = "019d17a1-4aa0-77a8-bf86-f4f8e04be577"

    class Config:
        env_file = _env_path
        env_file_encoding = "utf-8"

    @property
    def database_url(self) -> str:
        return (
            f"mysql+pymysql://{self.db_user}:{self.db_password}"
            f"@{self.db_host}:{self.db_port}/{self.db_name}?charset=utf8mb4"
        )


@lru_cache()
def get_settings() -> Settings:
    return Settings()
