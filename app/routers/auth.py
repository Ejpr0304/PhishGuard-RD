"""
Router de autenticación:
- POST /auth/register          → Registro tradicional
- POST /auth/login             → Login con email + contraseña
- POST /auth/google            → Login con Google (verifica si existe; si no, retorna needs_registration)
- POST /auth/google/register   → Completa el registro de un usuario de Google
- GET  /auth/me                → Perfil del usuario autenticado
"""
from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas import (
    UsuarioRegistroSchema,
    UsuarioLoginSchema,
    TokenSchema,
    GoogleTokenSchema,
    GoogleRegisterSchema,
    UsuarioResponseSchema,
)
from app.services.auth_service import (
    authenticate_user,
    create_access_token,
    create_usuario,
    get_usuario_by_email,
    get_google_user,
    verify_google_token,
    get_current_user,
)
from app.models import Usuario

router = APIRouter(prefix="/auth", tags=["Autenticación"])


@router.post("/register", response_model=TokenSchema, status_code=status.HTTP_201_CREATED)
async def register(data: UsuarioRegistroSchema, db: Session = Depends(get_db)):
    """Registra un nuevo usuario con email y contraseña."""
    # Verificar si el email ya existe
    if get_usuario_by_email(db, data.email):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="El correo electrónico ya está registrado",
        )
    usuario = create_usuario(db, nombre=data.nombre, email=data.email, password=data.password)
    token = create_access_token(data={"sub": str(usuario.usuarioID)})
    return TokenSchema(access_token=token, usuario=UsuarioResponseSchema.from_orm(usuario))


@router.post("/login", response_model=TokenSchema)
async def login(data: UsuarioLoginSchema, db: Session = Depends(get_db)):
    """Autentica un usuario con email y contraseña, retorna JWT."""
    usuario = authenticate_user(db, email=data.email, password=data.password)
    if not usuario:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Credenciales incorrectas",
            headers={"WWW-Authenticate": "Bearer"},
        )
    token = create_access_token(data={"sub": str(usuario.usuarioID)})
    return TokenSchema(access_token=token, usuario=UsuarioResponseSchema.from_orm(usuario))


@router.post("/google")
async def google_login(data: GoogleTokenSchema, db: Session = Depends(get_db)):
    """
    Login con Google OAuth.
    - Si el usuario YA existe en la DB (por google_id o email) → retorna JWT.
    - Si NO existe → retorna 202 con needs_registration=True y los datos de Google
      para que el frontend muestre el formulario de registro pre-llenado.
    """
    google_payload = await verify_google_token(data.access_token)
    if not google_payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token de Google inválido o expirado",
        )

    email = google_payload.get("email")
    if not email:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="El token de Google no contiene un email válido",
        )

    # Intentar encontrar el usuario existente (sin crearlo)
    usuario = get_google_user(db, google_payload)

    if usuario:
        # Usuario encontrado → autenticar directamente
        token = create_access_token(data={"sub": str(usuario.usuarioID)})
        return {
            "needs_registration": False,
            "access_token": token,
            "token_type": "bearer",
            "usuario": {
                "usuarioID": usuario.usuarioID,
                "nombre": usuario.nombre,
                "email": usuario.email,
                "fecha_registro": usuario.fecha_registro.isoformat(),
            },
        }
    else:
        # Usuario NO encontrado → pedir registro
        return JSONResponse(
            status_code=202,
            content={
                "needs_registration": True,
                "google_access_token": data.access_token,
                "google_data": {
                    "nombre": google_payload.get("name", ""),
                    "email": email,
                    "google_id": google_payload.get("sub", ""),
                },
            },
        )


@router.post("/google/register", response_model=TokenSchema, status_code=status.HTTP_201_CREATED)
async def google_register(data: GoogleRegisterSchema, db: Session = Depends(get_db)):
    """
    Completa el registro de un usuario autenticado con Google.
    Verifica el token de Google nuevamente, luego crea el usuario en la DB.
    """
    # Re-verificar el token de Google por seguridad
    google_payload = await verify_google_token(data.google_access_token)
    if not google_payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token de Google inválido o expirado",
        )

    email = google_payload.get("email")
    google_id = google_payload.get("sub")

    # Doble chequeo: asegurarse que no existe ya
    if get_usuario_by_email(db, email):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Este correo ya está registrado. Inicia sesión directamente.",
        )

    # Crear el usuario con el nombre proporcionado por el usuario (puede ser editado)
    usuario = create_usuario(
        db,
        nombre=data.nombre,
        email=email,
        google_id=google_id,
    )
    token = create_access_token(data={"sub": str(usuario.usuarioID)})
    return TokenSchema(access_token=token, usuario=UsuarioResponseSchema.from_orm(usuario))


@router.get("/me", response_model=UsuarioResponseSchema)
async def get_me(current_user: Usuario = Depends(get_current_user)):
    """Retorna el perfil del usuario autenticado."""
    return UsuarioResponseSchema.from_orm(current_user)
