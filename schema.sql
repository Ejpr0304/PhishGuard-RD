-- ============================================================
-- PHISHING DETECTOR - Database Schema
-- MySQL 8.0+
-- ============================================================

CREATE DATABASE IF NOT EXISTS phishing_detector
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

USE phishing_detector;

-- ------------------------------------------------------------
-- Tabla: usuario
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS usuario (
    usuarioID     INT AUTO_INCREMENT PRIMARY KEY,
    nombre        VARCHAR(100)  NOT NULL,
    email         VARCHAR(150)  NOT NULL UNIQUE,
    password_hash VARCHAR(255)  NULL COMMENT 'NULL para usuarios de Google OAuth',
    google_id     VARCHAR(255)  NULL UNIQUE COMMENT 'Sub ID de Google',
    fecha_registro DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_usuario_email (email)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- ------------------------------------------------------------
-- Tabla: mensaje
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS mensaje (
    mensajeID       INT AUTO_INCREMENT PRIMARY KEY,
    usuarioID       INT           NOT NULL,
    uid_correo      VARCHAR(255)  NULL COMMENT 'UID del correo en Gmail si aplica',
    metodo_carga    ENUM('eml', 'manual', 'gmail') NOT NULL DEFAULT 'manual',
    sender          VARCHAR(255)  NULL,
    subject         VARCHAR(255)  NULL,
    cuerpo          TEXT          NULL,
    hash_contenido  VARCHAR(255)  NULL COMMENT 'SHA-256 del cuerpo del correo',
    ruta_eml        VARCHAR(255)  NULL COMMENT 'Ruta del archivo .eml subido',
    fecha_subida    DATETIME      NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_mensaje_usuario FOREIGN KEY (usuarioID)
        REFERENCES usuario(usuarioID) ON DELETE CASCADE ON UPDATE CASCADE,
    INDEX idx_mensaje_usuario (usuarioID),
    INDEX idx_mensaje_fecha (fecha_subida)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- ------------------------------------------------------------
-- Tabla: dominio
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS dominio (
    dominioID           INT AUTO_INCREMENT PRIMARY KEY,
    dominio             VARCHAR(255) NOT NULL UNIQUE,
    fecha_primera_aparicion DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    esta_en_blacklist   TINYINT(1)   NOT NULL DEFAULT 0,
    INDEX idx_dominio_nombre (dominio)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- ------------------------------------------------------------
-- Tabla: url
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS url (
    urlID              INT AUTO_INCREMENT PRIMARY KEY,
    mensajeID          INT   NOT NULL,
    url                TEXT  NOT NULL,
    dominio_extraido   VARCHAR(255) NULL,
    es_maliciosa       TINYINT(1)   NOT NULL DEFAULT 0,
    CONSTRAINT fk_url_mensaje FOREIGN KEY (mensajeID)
        REFERENCES mensaje(mensajeID) ON DELETE CASCADE ON UPDATE CASCADE,
    INDEX idx_url_mensaje (mensajeID)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- ------------------------------------------------------------
-- Tabla: resultado_scaneo
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS resultado_scaneo (
    resultadoID    INT AUTO_INCREMENT PRIMARY KEY,
    mensajeID      INT            NOT NULL UNIQUE,
    score          DECIMAL(5,2)   NOT NULL DEFAULT 0.00 COMMENT 'Score de 0 a 100',
    clasificacion  ENUM('SEGURO', 'SOSPECHOSO', 'PHISHING') NOT NULL DEFAULT 'SEGURO',
    detalle        TEXT           NULL COMMENT 'JSON con detalles del análisis',
    fecha_scan     DATETIME       NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_resultado_mensaje FOREIGN KEY (mensajeID)
        REFERENCES mensaje(mensajeID) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- ------------------------------------------------------------
-- Tabla: regla
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS regla (
    reglaID       INT AUTO_INCREMENT PRIMARY KEY,
    nombre        VARCHAR(150) NOT NULL,
    descripcion   TEXT         NULL,
    tipo          ENUM('heuristica', 'regex', 'keyword', 'KEYWORD', 'PATRON') NOT NULL DEFAULT 'keyword',
    patron        TEXT         NOT NULL COMMENT 'Patrón regex o keyword a buscar',
    peso          DECIMAL(5,2) NOT NULL DEFAULT 1.00 COMMENT 'Peso en el scoring final',
    activa        TINYINT(1)   NOT NULL DEFAULT 1,
    fecha_creacion DATETIME    NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- ------------------------------------------------------------
-- Tabla: resultado_regla
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS resultado_regla (
    resultadoReglaID INT AUTO_INCREMENT PRIMARY KEY,
    mensajeID        INT         NOT NULL,
    reglaID          INT         NOT NULL,
    activada         TINYINT(1)  NOT NULL DEFAULT 0,
    valor_detectado  TEXT        NULL COMMENT 'Fragmento del texto que activó la regla',
    CONSTRAINT fk_rregla_mensaje FOREIGN KEY (mensajeID)
        REFERENCES mensaje(mensajeID) ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT fk_rregla_regla FOREIGN KEY (reglaID)
        REFERENCES regla(reglaID) ON DELETE CASCADE ON UPDATE CASCADE,
    INDEX idx_rregla_mensaje (mensajeID)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- ============================================================
-- DATOS INICIALES: Reglas heurísticas de phishing
-- ============================================================
INSERT INTO regla (nombre, descripcion, tipo, patron, peso) VALUES
('Cacería de Credenciales', 'Robar accesos, identidad digital o factores de autenticación.', 'KEYWORD', 'password,contraseña,pin,otp,código de verificación,token,credenciales', 25.00),
('Solicitud de Datos Sensibles', 'Obtener información personal, bancaria o confidencial.', 'KEYWORD', 'número de tarjeta,cvv,cédula,dni,cuenta bancaria,datos personales', 20.00),
('Amenaza de Bloqueo o Suspensión', 'Asustar al usuario con pérdida de acceso para que actúe impulsivamente.', 'KEYWORD', 'cuenta bloqueada,suspendida,desactivada,será cerrada,acceso restringido', 15.00),
('Sentido de Urgencia Extrema', 'Generar presión emocional para forzar una acción rápida sin validar el mensaje.', 'KEYWORD', 'urgente,inmediato,ahora,último aviso,hoy mismo,acción requerida', 10.00),
('Ganchos Financieros', 'Aprovechar deuda, premio, reembolso o pagos pendientes para manipular a la víctima.', 'KEYWORD', 'factura adjunta,pago retenido,reembolso,premio,bono,transferencia pendiente', 10.00),
('Llamado a Acción Directa', 'Empujar al usuario a obedecer sin cuestionar el contexto.', 'KEYWORD', 'verifique ahora,confirme de inmediato,actualice sus datos,inicie sesión,complete el formulario', 8.00),
('Falso Soporte Técnico', 'Suplantar personal técnico o de seguridad para aparentar legitimidad.', 'KEYWORD', 'departamento de it,mesa de ayuda,soporte técnico,equipo de seguridad,administrador del sistema', 6.00),
('Mensaje Breve con Acción Inmediata', 'Usar correos muy cortos para empujar una acción sin contexto.', 'KEYWORD', 'revise esto,confirme,vea adjunto,necesito esto hoy,responda ahora', 4.00),
('Error Lingüístico o Redacción Forzada', 'Detectar mensajes con mala redacción, traducción extraña o trato poco natural.', 'PATRON', '(querido|estimado) (usuario|cliente)|cuenta sido|ha ganado el', 2.00);
