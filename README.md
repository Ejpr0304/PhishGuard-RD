# PhishGuard – Detector de Phishing

Sistema completo de detección de phishing con **FastAPI** + **MySQL** + **VirusTotal** + **URLScan** + **Gmail API** + Frontend JavaScript.

---

## 📁 Estructura del Proyecto

```
PhishGuard_Project/
├── app/
│   ├── main.py              # Entrada de la aplicación FastAPI
│   ├── config.py            # Configuración y variables de entorno
│   ├── database.py          # Motor SQLAlchemy y sesiones
│   ├── models.py            # Modelos ORM (7 tablas)
│   ├── schemas.py           # Esquemas Pydantic
│   ├── routers/
│   │   ├── auth.py          # Login, registro, Google OAuth
│   │   ├── emails.py        # Subir EML, análisis manual, desde Gmail
│   │   └── gmail.py         # Listar y obtener correos de Gmail
│   └── services/
│       ├── auth_service.py  # JWT, bcrypt, verificación de Google
│       ├── email_parser.py  # Parser .eml y extractor de URLs/IPs
│       ├── gmail_service.py # Llamadas a la Gmail API
│       ├── scanner_service.py # VirusTotal + URLScan
│       └── classifier.py    # Motor de clasificación (score + reglas)
├── frontend/
│   ├── index.html           # Interfaz principal
│   ├── style.css            # Estilos Dark Mode
│   └── script.js            # Google Identity Services + lógica UI
├── schema.sql               # Script SQL para crear la BD
├── requirements.txt         # Dependencias Python
├── .env.example             # Plantilla de variables de entorno
└── .env                     # ⚠️ NO subir a GitHub (está en .gitignore)
```

---

## 🚀 Configuración e Instalación

### 1. Clonar el repositorio

```bash
git clone https://github.com/tu-usuario/PhishGuard_Project.git
cd PhishGuard_Project
```

### 2. Instalar dependencias Python

```bash
pip install -r requirements.txt
```

### 3. Crear la base de datos MySQL

Ejecuta el script SQL con tu cliente MySQL:

```bash
mysql -u root -p < schema.sql
```

O desde MySQL Workbench: `Archivo → Ejecutar Script → schema.sql`

### 4. Configurar variables de entorno

Copia el archivo de ejemplo y llénalo con tus credenciales:

```bash
cp .env.example .env
```

Edita `.env` con tus propios valores:

```env
DB_PASSWORD=tu_password_de_mysql

GOOGLE_CLIENT_ID=tu-client-id.apps.googleusercontent.com
GOOGLE_CLIENT_SECRET=tu-client-secret

VT_API_KEY=tu_virustotal_api_key
URLSCAN_API_KEY=tu_urlscan_api_key
```

### 5. Configurar el Client ID de Google en el frontend

Edita `frontend/script.js`, línea 20:

```javascript
const CLIENT_ID = 'tu-client-id.apps.googleusercontent.com';
```

### 6. Iniciar el servidor

```bash
python -m uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

El servidor arranca en **http://localhost:8000**

- **Frontend**: Abre `frontend/index.html` en tu navegador
- **API Docs**: http://localhost:8000/docs

---

## 🔐 Google Cloud Console – Configuración

1. Ir a https://console.cloud.google.com/
2. Crear un proyecto o seleccionar uno existente
3. Habilitar la **Gmail API**
4. Ir a **Credenciales → Crear credencial → ID de cliente OAuth 2.0**
5. Tipo de aplicación: **Aplicación web**
6. Orígenes JS autorizados: `http://localhost:8000` y el origen donde sirvas el frontend
7. Copiar el **Client ID** y colocarlo en `.env` y `frontend/script.js`

### APIs externas necesarias

| API | Dónde obtenerla |
|-----|----------------|
| **VirusTotal** | https://www.virustotal.com/gui/my-apikey |
| **URLScan.io** | https://urlscan.io/user/apikey |
| **Google OAuth** | https://console.cloud.google.com/apis/credentials |

---

## 🌐 Endpoints de la API

| Método | Ruta | Descripción |
|--------|------|-------------|
| POST | `/auth/register` | Registro de usuario |
| POST | `/auth/login` | Login con email + contraseña |
| POST | `/auth/google` | Login con token de Google |
| POST | `/auth/google/register` | Completar registro con Google |
| GET  | `/auth/me` | Perfil del usuario actual |
| POST | `/emails/upload-eml` | Subir y analizar archivo .eml |
| POST | `/emails/manual` | Analizar correo manual |
| POST | `/emails/from-gmail` | Analizar correo de Gmail |
| GET  | `/emails/history` | Historial de análisis |
| GET  | `/emails/{id}` | Detalle de un análisis |
| POST | `/gmail/list` | Listar correos de Gmail |
| POST | `/gmail/detail` | Detalle de un correo de Gmail |

---

## 🧠 Lógica de Clasificación

| Score | Clasificación |
|-------|--------------|
| 0–39  | ✅ SEGURO |
| 40–69 | ⚠️ SOSPECHOSO |
| 70–100 | 🚨 PHISHING |

La puntuación se calcula con:
- Resultados de **VirusTotal** (IP, dominio, hash, URLs)
- Resultados de **URLScan.io** (URLs)
- **Reglas heurísticas** configuradas en la BD

---

## 🔑 Base de Datos

```
Host:   localhost
Puerto: 3306
BD:     sistema_phishing
```

> ⚠️ Configura tu propio usuario y contraseña de MySQL en el archivo `.env`
