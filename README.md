# Lacre — Bóveda Documental Jurídica

Plataforma multi-tenant de gestión de expedientes, custodia cifrada de documentos y seguimiento de plazos procesales para estudios jurídicos. Diseñada bajo principios de **secreto profesional**, aislamiento estricto a nivel de base de datos y trazabilidad criptográfica verificable.

## Arquitectura y Seguridad

* **Aislamiento multi-tenant con PostgreSQL RLS:** Todas las consultas operan con Row-Level Security forzado (`app.current_tenant_id`), evitando fugas de datos entre estudios.
* **Ethical Wall y Modo Emergencia (Break-Glass):** Cada expediente pertenece a su abogado titular; los permisos a terceros son explícitos (`viewer` / `editor`, temporales o hasta el cierre). Los administradores cuentan con acceso de emergencia por 24 horas que exige motivo obligatorio, notifica al titular por correo y queda sellado en auditoría.
* **Cifrado de sobre (AES-256-GCM):** Cada documento se cifra en disco (`VAULT_DIR`) con una DEK única protegida por `BOVEDA_MASTER_KEY`, con verificación de integridad SHA-256 al descifrar.
* **Auditoría criptográfica SHA-256:** Cadena de hashes encadenados en `audit_logs` con no repudio de actor, verificador de integridad (`GET /audit/verify`) y visor paginado/filtrable con resolución legible de entidades (`GET /audit/logs`).
* **Autenticación y control de acceso:** JWT (HS256), roles `admin` y `lawyer`, registro público deshabilitado (`ALLOW_PUBLIC_REGISTER=0`) e invitaciones institucionales de un solo uso (48 h) restringidas a dominios autorizados (`allowed_domains`).
* **Worker de plazos procesales:** Hilo nativo en C++ (`std::thread`) con `FOR UPDATE SKIP LOCKED` y función `SECURITY DEFINER` que despacha alertas por correo cuando un vencimiento entra en la ventana configurada (`ALERT_WINDOW_HOURS`).

## Stack Tecnológico

* **Backend:** C++ (Crow HTTP, libpqxx, OpenSSL) compilado con CMake.
* **Base de datos:** PostgreSQL (Docker) con migraciones incrementales (`001`–`009`).
* **Frontend:** React + Vite + Tailwind CSS.
* **Correo en desarrollo:** SMTP local / Mailpit.

## Arranque Local

### 1. Requisitos previos
* Docker y Docker Compose
* Compilador C++17+, CMake, `libpqxx` y `OpenSSL` (entorno Linux / WSL)
* Node.js 18+ y `npm`

### 2. Variables de entorno
Copiá la plantilla y ajustá los valores necesarios:
```bash
cp .env.example .env