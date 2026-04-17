"""
Servicio de autenticación: JWT, bcrypt y verificación de tokens de Google.
"""
from datetime import datetime, timedelta
from typing import Optional

import bcrypt
import httpx
from jose import JWTError, jwt
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import Usuario

settings = get_settings()

# URL oficial de Google para obtener info del usuario con el access_token
GOOGLE_USERINFO_URL = "https://www.googleapis.com/oauth2/v3/userinfo"


# ─── Contraseñas ──────────────────────────────────────────────────────────────

def hash_password(password: str) -> str:
    """Genera el hash bcrypt de una contraseña."""
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Compara una contraseña en texto plano con su hash."""
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), hashed_password.encode("utf-8"))
    except Exception:
        return False


# ─── JWT ──────────────────────────────────────────────────────────────────────

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    """Genera un token JWT firmado."""
    to_encode = data.copy()
    expire = datetime.utcnow() + (expires_delta or timedelta(minutes=settings.access_token_expire_minutes))
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, settings.secret_key, algorithm=settings.algorithm)


def decode_access_token(token: str) -> Optional[dict]:
    """
    Decodifica y valida un token JWT.
    Retorna el payload o None si es inválido/expirado.
    """
    try:
        payload = jwt.decode(token, settings.secret_key, algorithms=[settings.algorithm])
        return payload
    except JWTError:
        return None


# ─── Usuario ──────────────────────────────────────────────────────────────────

def authenticate_user(db: Session, email: str, password: str) -> Optional[Usuario]:
    """
    Autentica un usuario por email y contraseña.
    Retorna el usuario si las credenciales son correctas, None en caso contrario.
    """
    usuario = db.query(Usuario).filter(Usuario.email == email).first()
    if not usuario:
        return None
    if not usuario.password_hash:
        return None  # Es usuario de Google, no puede hacer login tradicional
    if not verify_password(password, usuario.password_hash):
        return None
    return usuario


def get_usuario_by_email(db: Session, email: str) -> Optional[Usuario]:
    """Busca un usuario por email."""
    return db.query(Usuario).filter(Usuario.email == email).first()


def create_usuario(db: Session, nombre: str, email: str, password: Optional[str] = None, google_id: Optional[str] = None) -> Usuario:
    """
    Crea un nuevo usuario en la base de datos.
    - Si se proporciona password, se guarda su hash (login tradicional).
    - Si se proporciona google_id, es un usuario de Google OAuth.
    """
    hashed = hash_password(password) if password else None
    usuario = Usuario(
        nombre=nombre,
        email=email,
        password_hash=hashed,
        google_id=google_id,
    )
    db.add(usuario)
    db.commit()
    db.refresh(usuario)
    return usuario


# ─── Google OAuth ─────────────────────────────────────────────────────────────

async def verify_google_token(access_token: str) -> Optional[dict]:
    """
    Verifica un access_token de Google consultando el endpoint de userinfo
    pasando el token como parametro y auth header.
    """
    async with httpx.AsyncClient() as client:
        try:
            # Algunas veces Bearer token falla si el cliente tiene ciertas restricciones, 
            # usar query parameter es más infalible.
            url = f"https://www.googleapis.com/oauth2/v3/userinfo?access_token={access_token}"
            response = await client.get(url, timeout=10.0)
            
            if response.status_code == 200:
                return response.json()
            else:
                # Intento de fallback a tokeninfo por si es un ID_TOKEN accidentalmente
                tokeninfo_url = f"https://oauth2.googleapis.com/tokeninfo?id_token={access_token}"
                resp2 = await client.get(tokeninfo_url, timeout=10.0)
                if resp2.status_code == 200:
                    return resp2.json()
                
                print(f"Error from Google: {response.status_code} - {response.text}")
                from fastapi import HTTPException
                raise HTTPException(status_code=401, detail=f"Token inválido: {response.text}")
        except Exception as e:
            if "Token inválido" in str(e):
                raise
            print(f"Exception verifying Google token: {e}")
            from fastapi import HTTPException
            raise HTTPException(status_code=500, detail=f"Exception verifying Google token: {str(e)}")


def get_google_user(db: Session, google_payload: dict) -> Optional[Usuario]:
    """
    Busca un usuario existente a partir del payload de Google, SIN crearlo.
    Retorna el usuario si lo encuentra, o None si no existe.
    """
    google_id = google_payload.get("sub")
    email     = google_payload.get("email")

    # Buscar por google_id
    if google_id:
        usuario = db.query(Usuario).filter(Usuario.google_id == google_id).first()
        if usuario:
            return usuario

    # Buscar por email (el usuario puede haberse registrado de forma tradicional)
    if email:
        usuario = db.query(Usuario).filter(Usuario.email == email).first()
        if usuario:
            # Actualizar google_id si no lo tenía
            if not usuario.google_id and google_id:
                usuario.google_id = google_id
                db.commit()
                db.refresh(usuario)
            return usuario

    return None


def get_or_create_google_user(db: Session, google_payload: dict) -> Usuario:
    """
    Busca o crea un usuario a partir del payload de Google.
    Maneja el caso donde el email ya existe como usuario tradicional.
    """
    usuario = get_google_user(db, google_payload)
    if usuario:
        return usuario

    google_id = google_payload.get("sub")
    email     = google_payload.get("email")
    nombre    = google_payload.get("name", email)

    # Crear nuevo usuario de Google
    return create_usuario(db, nombre=nombre, email=email, google_id=google_id)


# ─── Dependencia FastAPI ──────────────────────────────────────────────────────

from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session
from app.database import get_db

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")


def get_current_user(token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)) -> Usuario:
    """
    Dependencia FastAPI que extrae y valida el usuario actual del JWT.
    Lanza 401 si el token es inválido.
    """
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Token inválido o expirado",
        headers={"WWW-Authenticate": "Bearer"},
    )
    payload = decode_access_token(token)
    if payload is None:
        raise credentials_exception

    usuario_id: int = payload.get("sub")
    if usuario_id is None:
        raise credentials_exception

    usuario = db.query(Usuario).filter(Usuario.usuarioID == int(usuario_id)).first()
    if usuario is None:
        raise credentials_exception

    return usuario
