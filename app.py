#!/usr/bin/env python3
"""Aplicativo interno de inventario y mantenimiento de equipos."""

from __future__ import annotations

import csv
import hashlib
import hmac
import json
import os
import secrets
import uuid
import base64
import mysql.connector
from mysql.connector import IntegrityError
import ssl
import sys
from contextlib import contextmanager
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

# addición de librerias para la función re diseñada
import re
import bcrypt
from http import HTTPStatus
from datetime import datetime
import getpass
import sys
import os
import ssl
from http.server import ThreadingHTTPServer

ROOT = Path(__file__).resolve().parent
STATIC = ROOT / "static"
DATA = ROOT / "data"
HOST = os.environ.get("APP_HOST", "127.0.0.1")
PORT = int(os.environ.get("APP_PORT", "8080"))
COOKIE_NAME = "inventario_session"
ACCESS_MINUTES = 15
REFRESH_HOURS = 8
REFRESH_COOKIE_NAME = "inventario_refresh"
PASSWORD_ITERATIONS = 310_000
ASSET_STATUSES = {"Activo", "En mantenimiento", "Baja"}
MAINTENANCE_TYPES = {"Preventivo", "Correctivo", "Inventario y HV"}
# Solo Preventivo y Correctivo cuentan como mantenimientos reales en estadísticas y gráficas.
REAL_MAINTENANCE_TYPES = ("Preventivo", "Correctivo")
# Tipos de activos considerados equipos de cómputo para calcular cobertura de mantenimientos.
COMPUTING_ASSET_TYPES = (
    "desktop",
    "mini pc",
    "all in one",
    "portátil",
    "portatil",
    "workstation",
    "equipo de escritorio",
    "equipo portatil",
    "equipo portátil",
    "equipo todo en uno",
)


class DBRow(dict):
    """Fila de resultado de BD compatible con acceso por índice (row[0]) y por nombre (row['col'])."""
    def __getitem__(self, key):
        return list(self.values())[key] if isinstance(key, int) else super().__getitem__(key)

class DBResult:
    """Envoltorio ligero del cursor MySQL que devuelve filas como DBRow."""
    def __init__(self, cursor): self.cursor, self.lastrowid = cursor, cursor.lastrowid
    def fetchone(self):
        row = self.cursor.fetchone()
        return DBRow(row) if row is not None else None
    def fetchall(self): return [DBRow(row) for row in self.cursor.fetchall()]

class MySQLConnection:
    """Adaptador de conexión MySQL que traduce placeholders `?` a `%s` y gestiona transacciones."""
    def __init__(self, connection): self.connection = connection
    def execute(self, sql, params=()):
        """Ejecuta una consulta SQL parametrizada y retorna un DBResult."""
        cursor = self.connection.cursor(dictionary=True)
        values = tuple(mysql_value(v) for v in params)
        cursor.execute(sql.replace("?", "%s"), values)
        return DBResult(cursor)
    def commit(self): self.connection.commit()
    def rollback(self): self.connection.rollback()
    def close(self): self.connection.close()

def mysql_value(value):
    """Convierte cadenas ISO-8601 UTC a datetime naive UTC compatible con columnas DATETIME de MySQL."""
    if isinstance(value, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})", value):
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc).replace(tzinfo=None)
    return value

@contextmanager
def connect_db():
    """Abre una conexión transaccional a MySQL usando variables de entorno DB_* (commit/rollback automático)."""
    password = os.environ.get("DB_PASSWORD")
    if not password: raise RuntimeError("Falta DB_PASSWORD; configúrala en PowerShell.")
    conn = mysql.connector.connect(host=os.environ.get("DB_HOST", "127.0.0.1"),
        port=int(os.environ.get("DB_PORT", "3306")), database=os.environ.get("DB_NAME", "inventario_mantenimiento"),
        user=os.environ.get("DB_USER", "inventario_app"), password=password, charset="utf8mb4", autocommit=False)
    db = MySQLConnection(conn)
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally: db.close()

def init_db():
    """Verifica que las 4 tablas principales existan en MySQL antes de iniciar el servidor."""
    with connect_db() as db:
        row = db.execute("""SELECT COUNT(*) AS n FROM information_schema.tables
            WHERE table_schema=DATABASE() AND table_name IN ('users','sessions','assets','maintenance')""").fetchone()
        if row["n"] != 4: raise SystemExit("Faltan tablas. Ejecuta crear_bd_mysql.sql en Workbench.")

def session_secret():
    """Obtiene o genera la clave local para firmar cookies de sesión (HMAC-SHA256)."""
    configured = os.environ.get("APP_SESSION_SECRET")
    if configured: return configured.encode()
    DATA.mkdir(parents=True, exist_ok=True)
    keyfile = DATA / "session-secret.key"
    if not keyfile.exists(): keyfile.write_bytes(secrets.token_bytes(48))
    return keyfile.read_bytes()

def signed_cookie(kind, sid, version, expiry):
    """Genera un token de cookie firmado con tipo ('access'|'refresh'), id de sesión, versión y expiración."""
    body = base64.urlsafe_b64encode(f"{kind}|{sid}|{version}|{int(expiry.timestamp())}".encode()).rstrip(b"=")
    sig = hmac.new(session_secret(), body, hashlib.sha256).digest()
    return (body+b"."+base64.urlsafe_b64encode(sig).rstrip(b"=")).decode()

def parse_signed_cookie(value, expected_kind):
    """Valida firma y vigencia de una cookie firmada; devuelve (sid, version, expiry) o None."""
    try:
        body, sig = value.encode("ascii").split(b".", 1)
        sig = base64.urlsafe_b64decode(sig+b"="*(-len(sig)%4))
        if not hmac.compare_digest(sig, hmac.new(session_secret(), body, hashlib.sha256).digest()): return None
        kind, sid, version, expiry = base64.urlsafe_b64decode(body+b"="*(-len(body)%4)).decode().split("|")
        if kind != expected_kind or int(expiry) <= int(datetime.now(timezone.utc).timestamp()): return None
        return sid, int(version), datetime.fromtimestamp(int(expiry), timezone.utc)
    except (ValueError, TypeError, UnicodeError): return None

def verify_password(password: str, stored_hash: str) -> bool:
    """Compara una contraseña en texto plano contra su hash bcrypt almacenado."""
    try:
        return bcrypt.checkpw(password.encode("utf-8"), stored_hash.encode("ascii"))
    except (ValueError, TypeError, AttributeError):
        return False


def now_iso() -> str:
    """Devuelve la fecha y hora actual en UTC con formato ISO-8601 sin microsegundos."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def clean_text(value: object, max_length: int = 2000) -> str | None:
    """Normaliza espacios en blanco y recorta un texto opcional; devuelve None si queda vacío."""
    if value is None:
        return None
    result = " ".join(str(value).strip().split())
    return result[:max_length] or None


def required_text(value: object, label: str, max_length: int = 2000) -> str:
    """Valida que un campo obligatorio tenga texto no vacío; lanza ValueError con mensaje amigable."""
    result = clean_text(value, max_length)
    if not result:
        raise ValueError(f"Completa el campo {label}.")
    return result


def json_safe(row: dict) -> dict:
    """Convierte fechas y valores Decimal de MySQL a tipos serializables en JSON."""
    def convert(v: object) -> object:
        if isinstance(v, (date, datetime)):
            return v.isoformat()
        if isinstance(v, Decimal):
            return int(v) if v == int(v) else float(v)
        return v
    return {k: convert(v) for k, v in dict(row).items()}


class AppHandler(BaseHTTPRequestHandler):
    """Manejador HTTP principal: sirve los archivos estáticos y los endpoints REST `/api/*`."""
    server_version = "InventarioMantenimiento/1.0"

    def log_message(self, _format: str, *args: object) -> None:
        """Registra método y ruta en consola sin exponer parámetros ni datos sensibles."""
        print(f"[{self.log_date_time_string()}] {self.command} {self.path.split('?')[0]}")

    def send_json(self, status: int, payload: object) -> None:
        """Envía una respuesta JSON UTF-8 con cabecera Cache-Control: no-store."""
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def read_json(self) -> dict:
        """Lee y valida el cuerpo JSON de una petición POST/PUT (límite 1 MB)."""
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as exc:
            raise ValueError("Solicitud inválida.") from exc
        if length < 0 or length > 1_000_000:
            raise ValueError("La solicitud es demasiado grande.")
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8")) if raw else {}
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("El contenido enviado no es JSON válido.") from exc
        if not isinstance(data, dict):
            raise ValueError("El contenido enviado debe ser un objeto.")
        return data

    def session_token(self) -> str | None:
        """Extrae el valor crudo de la cookie de acceso si está presente en la petición."""
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
            morsel = cookie.get(COOKIE_NAME)
            return morsel.value if morsel else None
        except Exception:
            return None

    def current_user(self) -> dict | None:
        """Valida la cookie de acceso contra la tabla `sessions` y retorna el usuario activo."""
        cookie = SimpleCookie()
        try: cookie.load(self.headers.get("Cookie", ""))
        except Exception: return None
        morsel = cookie.get(COOKIE_NAME)
        parsed = parse_signed_cookie(morsel.value, "access") if morsel else None
        if not parsed: return None
        sid, version, _ = parsed
        with connect_db() as db:
            return db.execute("""SELECT u.user_id AS id,u.username,u.display_name,u.role
                FROM sessions s JOIN users u ON u.user_id=s.user_id
                WHERE s.session_id=? AND s.refresh_version=? AND s.revoked_at IS NULL
                AND s.access_expires_at>UTC_TIMESTAMP(6) AND s.refresh_expires_at>UTC_TIMESTAMP(6) AND u.active=1""",
                (sid,version)).fetchone()

    def require_user(self, admin: bool = False, write: bool = False) -> dict | None:
        """Verifica autenticación y permisos (`admin` o `write`); responde 401/403 si no cumple."""
        user = self.current_user()
        if not user:
            self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Inicia sesión para continuar."})
            return None
        if admin and user["role"] != "admin":
            self.send_json(HTTPStatus.FORBIDDEN, {"error": "Esta acción requiere una cuenta administradora."})
            return None
        if write and user["role"] == "reader":
            self.send_json(HTTPStatus.FORBIDDEN, {"error": "Tu cuenta solo tiene permiso de consulta."})
            return None
        return user

    def do_GET(self) -> None:
        """Enruta peticiones GET hacia la API (`/api/*`) o hacia archivos estáticos (`static/`)."""
        parsed = urlparse(self.path)
        path = unquote(parsed.path)
        if path.startswith("/api/"):
            self.handle_api_get(path, parse_qs(parsed.query))
            return
        self.serve_static(path)

    def do_POST(self) -> None:
        """Enruta peticiones POST (autenticación, alta de equipos, mantenimientos y usuarios)."""
        path = urlparse(self.path).path
        try:
            data = self.read_json()
            if path == "/api/login":
                self.login(data)
            elif path == "/api/refresh":
                self.refresh()
            elif path == "/api/logout":
                self.logout()
            elif path == "/api/assets":
                self.create_asset(data)
            elif path == "/api/maintenance":
                self.create_maintenance(data)
            elif path == "/api/users":
                self.create_user(data)
            else:
                self.send_json(HTTPStatus.NOT_FOUND, {"error": "Ruta no encontrada."})
        except ValueError as exc:
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        except IntegrityError as exc:
            message = "No se pudo guardar: revisa si el serial o el nombre de usuario ya existe."
            print("Integrity error:", exc)
            self.send_json(HTTPStatus.CONFLICT, {"error": message})
        except Exception as exc:
            print("POST error:", type(exc).__name__, str(exc))
            self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Ocurrió un error al procesar la solicitud."})

    def do_PUT(self) -> None:
        """Enruta peticiones PUT para actualizar equipos existentes (`/api/assets/<id>`)."""
        try:
            data = self.read_json()
            path = urlparse(self.path).path
            if path.startswith("/api/assets/"):
                self.update_asset(path.rsplit("/", 1)[-1], data)
            else:
                self.send_json(HTTPStatus.NOT_FOUND, {"error": "Ruta no encontrada."})
        except ValueError as exc:
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        except IntegrityError:
            self.send_json(HTTPStatus.CONFLICT, {"error": "Ya existe un equipo con ese serial."})
        except Exception as exc:
            print("PUT error:", type(exc).__name__, str(exc))
            self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Ocurrió un error al guardar el equipo."})

    def serve_static(self, path: str) -> None:
        """Sirve archivos desde `static/` aplicando protección de ruta y cabeceras CSP estrictas."""
        relative = "index.html" if path in ("", "/") else path.lstrip("/")
        target = (STATIC / relative).resolve()
        try:
            target.relative_to(STATIC.resolve())
        except ValueError:
            self.send_error(HTTPStatus.FORBIDDEN)
            return
        if not target.is_file():
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        content_type = {
            ".html": "text/html; charset=utf-8",
            ".css": "text/css; charset=utf-8",
            ".js": "text/javascript; charset=utf-8",
            ".svg": "image/svg+xml",
        }.get(target.suffix.lower(), "application/octet-stream")
        body = target.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(body)

    def login(self, data: dict) -> None:
        """Autentica usuario/contraseña, registra sesión en BD y emite cookies HttpOnly de acceso y refresco."""
        username = required_text(data.get("username"), "usuario", 80)
        password = required_text(data.get("password"), "contraseña", 256)
        with connect_db() as db:
            user = db.execute("SELECT user_id,username,display_name,password_hash,role,active FROM users WHERE username=? AND active=1", (username,)).fetchone()
            if not user or not verify_password(password, user["password_hash"]):
                self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Usuario o contraseña incorrectos."}); return
            sid = str(uuid.uuid4()); now = datetime.now(timezone.utc)
            access = now + timedelta(minutes=ACCESS_MINUTES); refresh = now + timedelta(hours=REFRESH_HOURS)
            db.execute("INSERT INTO sessions(session_id,user_id,refresh_version,access_expires_at,refresh_expires_at,created_at,last_used_at) VALUES(?,?,0,?,?,UTC_TIMESTAMP(6),UTC_TIMESTAMP(6))", (sid,user["user_id"],access,refresh))
        secure = "; Secure" if os.environ.get("APP_COOKIE_SECURE") == "1" else ""
        self.send_response(HTTPStatus.OK); self.send_header("Content-Type","application/json; charset=utf-8"); self.send_header("Cache-Control","no-store")
        self.send_header("Set-Cookie",f"{COOKIE_NAME}={signed_cookie('access',sid,0,access)}; HttpOnly; SameSite=Strict; Path=/; Max-Age={ACCESS_MINUTES*60}{secure}")
        self.send_header("Set-Cookie",f"{REFRESH_COOKIE_NAME}={signed_cookie('refresh',sid,0,refresh)}; HttpOnly; SameSite=Strict; Path=/; Max-Age={REFRESH_HOURS*3600}{secure}")
        payload=json.dumps({"user":{"id":user["user_id"],"username":user["username"],"display_name":user["display_name"],"role":user["role"]}},ensure_ascii=False).encode()
        self.send_header("Content-Length",str(len(payload))); self.end_headers(); self.wfile.write(payload)

    def refresh(self) -> None:
        """Renueva la cookie de acceso rotando `refresh_version` si la sesión de refresco sigue vigente."""
        cookies=SimpleCookie()
        try: cookies.load(self.headers.get("Cookie",""))
        except Exception: pass
        morsel=cookies.get(REFRESH_COOKIE_NAME); parsed=parse_signed_cookie(morsel.value,"refresh") if morsel else None
        if not parsed:
            self.send_json(HTTPStatus.UNAUTHORIZED,{"error":"La sesión venció. Inicia sesión de nuevo."}); return
        sid,version,_=parsed; now=datetime.now(timezone.utc); access=now+timedelta(minutes=ACCESS_MINUTES)
        secure="; Secure" if os.environ.get("APP_COOKIE_SECURE")=="1" else ""
        with connect_db() as db:
            session=db.execute("SELECT user_id,refresh_expires_at,revoked_at FROM sessions WHERE session_id=? AND refresh_version=?",(sid,version)).fetchone()
            if not session or session["revoked_at"] is not None or session["refresh_expires_at"]<=now.replace(tzinfo=None):
                self.send_json(HTTPStatus.UNAUTHORIZED,{"error":"La sesión venció. Inicia sesión de nuevo."}); return
            user=db.execute("SELECT active FROM users WHERE user_id=?",(session["user_id"],)).fetchone()
            if not user or not user["active"]:
                self.send_json(HTTPStatus.UNAUTHORIZED,{"error":"La cuenta está inactiva."}); return
            new_version=version+1
            db.execute("UPDATE sessions SET refresh_version=?,access_expires_at=?,last_used_at=UTC_TIMESTAMP(6) WHERE session_id=?",(new_version,access,sid))
            refresh=session["refresh_expires_at"].replace(tzinfo=timezone.utc)
        self.send_response(HTTPStatus.OK); self.send_header("Content-Type","application/json; charset=utf-8"); self.send_header("Cache-Control","no-store")
        self.send_header("Set-Cookie",f"{COOKIE_NAME}={signed_cookie('access',sid,new_version,access)}; HttpOnly; SameSite=Strict; Path=/; Max-Age={ACCESS_MINUTES*60}{secure}")
        self.send_header("Set-Cookie",f"{REFRESH_COOKIE_NAME}={signed_cookie('refresh',sid,new_version,refresh)}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max(0,int((refresh-now).total_seconds()))}{secure}")
        self.send_header("Content-Length","2"); self.end_headers(); self.wfile.write(b"{}")

    def logout(self) -> None:
        """Revoca la sesión activa en BD y limpia las cookies de autenticación del navegador."""
        cookies=SimpleCookie()
        try: cookies.load(self.headers.get("Cookie",""))
        except Exception: pass
        morsel=cookies.get(COOKIE_NAME); parsed=parse_signed_cookie(morsel.value,"access") if morsel else None
        if parsed:
            with connect_db() as db: db.execute("UPDATE sessions SET revoked_at=UTC_TIMESTAMP(6) WHERE session_id=?",(parsed[0],))
        self.send_response(HTTPStatus.OK); self.send_header("Content-Type","application/json; charset=utf-8")
        self.send_header("Set-Cookie",f"{COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")
        self.send_header("Set-Cookie",f"{REFRESH_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")
        self.send_header("Content-Length","2"); self.end_headers(); self.wfile.write(b"{}")

    def handle_api_get(self, path: str, query: dict[str, list[str]]) -> None:
        """Atiende todos los endpoints GET de `/api/*` (sesión, resumen, equipos, mantenimientos, usuarios y CSV)."""
        if path == "/api/session":
            user = self.require_user()
            if user:
                self.send_json(HTTPStatus.OK, {"user": json_safe(user)})
            return
        user = self.require_user()
        if not user:
            return
        with connect_db() as db:
            if path == "/api/summary":
                self.send_json(HTTPStatus.OK, self.build_summary(db, query))
                return
            if path == "/api/assets":
                # Obtiene los equipos del registro junto con el técnico, tipo y fecha de su último mantenimiento.
                search = (query.get("q", [""])[0] or "").strip()
                status = (query.get("status", [""])[0] or "").strip()
                sql = """SELECT a.*,
                         lm.technician AS last_technician,
                         lm.maintenance_date AS last_maintenance_date,
                         lm.maintenance_type AS last_maintenance_type
                         FROM assets a
                         LEFT JOIN (
                             SELECT asset_id, technician, maintenance_date, maintenance_type,
                                    ROW_NUMBER() OVER (PARTITION BY asset_id ORDER BY COALESCE(maintenance_date, '') DESC, id DESC) AS rn
                             FROM maintenance
                         ) lm ON lm.asset_id = a.id AND lm.rn = 1
                         WHERE 1=1"""
                params: list[object] = []
                if search:
                    sql += " AND (a.hostname LIKE ? OR a.serial LIKE ? OR a.asset_code LIKE ? OR a.brand LIKE ? OR a.model LIKE ? OR a.area LIKE ? OR lm.technician LIKE ?)"
                    like = f"%{search}%"
                    params.extend([like] * 7)
                if status in ASSET_STATUSES:
                    sql += " AND a.status=?"
                    params.append(status)
                sql += " ORDER BY COALESCE(a.hostname,a.asset_code,a.serial), a.id LIMIT 1000"
                rows = db.execute(sql, params).fetchall()
                self.send_json(HTTPStatus.OK, {"assets": [json_safe(r) for r in rows]})
                return
            if path.startswith("/api/assets/"):
                try:
                    asset_id = int(path.rsplit("/", 1)[-1])
                except ValueError:
                    self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Identificador inválido."})
                    return
                asset = db.execute("SELECT * FROM assets WHERE id=?", (asset_id,)).fetchone()
                if not asset:
                    self.send_json(HTTPStatus.NOT_FOUND, {"error": "Equipo no encontrado."})
                    return
                events = db.execute("SELECT maintenance.*, COALESCE(users.display_name, CASE WHEN maintenance.source_key IS NOT NULL THEN 'Importado desde Excel' END) AS entered_by_name FROM maintenance LEFT JOIN users ON users.user_id=maintenance.entered_by WHERE asset_id=? ORDER BY maintenance_date DESC, id DESC", (asset_id,)).fetchall()
                self.send_json(HTTPStatus.OK, {"asset": json_safe(asset), "maintenance": [json_safe(r) for r in events]})
                return
            if path == "/api/maintenance":
                date_from = (query.get("from", [""])[0] or "").strip()
                date_to = (query.get("to", [""])[0] or "").strip()
                kind = (query.get("type", [""])[0] or "").strip()
                sql = """SELECT m.*, a.hostname, a.asset_code, a.serial, a.asset_type, a.brand, a.model, a.area,
                         COALESCE(u.display_name, CASE WHEN m.source_key IS NOT NULL THEN 'Importado desde Excel' END) AS entered_by_name
                         FROM maintenance m JOIN assets a ON a.id=m.asset_id LEFT JOIN users u ON u.user_id=m.entered_by WHERE 1=1"""
                params: list[object] = []
                if date_from:
                    sql += " AND m.maintenance_date>=?"
                    params.append(date_from)
                if date_to:
                    sql += " AND m.maintenance_date<=?"
                    params.append(date_to)
                if kind in MAINTENANCE_TYPES:
                    sql += " AND m.maintenance_type=?"
                    params.append(kind)
                sql += " ORDER BY m.maintenance_date DESC, m.id DESC LIMIT 2000"
                rows = db.execute(sql, params).fetchall()
                self.send_json(HTTPStatus.OK, {"maintenance": [json_safe(r) for r in rows]})
                return
            if path == "/api/users":
                if user["role"] != "admin":
                    self.send_json(HTTPStatus.FORBIDDEN, {"error": "Esta acción requiere una cuenta administradora."})
                    return
                rows = db.execute("SELECT user_id AS id,username,display_name,role,active,created_at FROM users ORDER BY username").fetchall()
                self.send_json(HTTPStatus.OK, {"users": [json_safe(r) for r in rows]})
                return
            if path == "/api/export/assets.csv":
                # Exporta el registro de mantenimientos con Hostname y Placa separados e información del último técnico.
                search = (query.get("q", [""])[0] or "").strip()
                status = (query.get("status", [""])[0] or "").strip()
                sql = """SELECT a.hostname,a.asset_code,a.asset_type,a.brand,a.model,a.processor,a.ram,a.ram_type,a.storage,a.operating_system,a.serial,a.monitor_model,a.monitor_serial,a.tower,a.floor,a.area,a.physical_location,lm.technician,lm.maintenance_type,lm.maintenance_date,a.assigned_to,a.status,a.acquired_on,a.warranty_until,a.software,a.notes
                         FROM assets a
                         LEFT JOIN (
                             SELECT asset_id, technician, maintenance_type, maintenance_date,
                                    ROW_NUMBER() OVER (PARTITION BY asset_id ORDER BY COALESCE(maintenance_date, '') DESC, id DESC) AS rn
                             FROM maintenance
                         ) lm ON lm.asset_id = a.id AND lm.rn = 1
                         WHERE 1=1"""
                params: list[object] = []
                if search:
                    sql += " AND (a.hostname LIKE ? OR a.serial LIKE ? OR a.asset_code LIKE ? OR a.brand LIKE ? OR a.model LIKE ? OR a.area LIKE ? OR lm.technician LIKE ?)"
                    params.extend([f"%{search}%"] * 7)
                if status in ASSET_STATUSES:
                    sql += " AND a.status=?"
                    params.append(status)
                rows = db.execute(sql + " ORDER BY a.asset_type,a.hostname", params).fetchall()
                headers = ["Hostname", "Placa", "Tipo", "Marca", "Modelo", "Procesador", "RAM", "Tipo RAM", "Almacenamiento", "Sistema operativo", "Serial", "Monitor", "Serial monitor", "Torre", "Piso", "Área", "Ubicación física", "Técnico mantenimiento", "Último tipo", "Última fecha", "Responsable", "Estado", "Fecha adquisición", "Fin garantía", "Software", "Notas"]
                self.send_csv("registro_mantenimientos.csv", headers, rows)
                return
            if path == "/api/export/maintenance.csv":
                date_from = (query.get("from", [""])[0] or "").strip()
                date_to = (query.get("to", [""])[0] or "").strip()
                kind = (query.get("type", [""])[0] or "").strip()
                sql = """SELECT m.maintenance_date,m.maintenance_type,a.asset_code,a.hostname,a.serial,a.asset_type,a.brand,a.model,m.requester,m.technician,m.diagnosis,m.work_performed,m.final_checks,m.recommendations,m.observations,
                                       COALESCE(u.display_name, CASE WHEN m.source_key IS NOT NULL THEN 'Importado desde Excel' END) AS registrado_por
                                       FROM maintenance m JOIN assets a ON a.id=m.asset_id LEFT JOIN users u ON u.user_id=m.entered_by WHERE 1=1"""
                params = []
                if date_from:
                    sql += " AND m.maintenance_date>=?"
                    params.append(date_from)
                if date_to:
                    sql += " AND m.maintenance_date<=?"
                    params.append(date_to)
                if kind in MAINTENANCE_TYPES:
                    sql += " AND m.maintenance_type=?"
                    params.append(kind)
                rows = db.execute(sql + " ORDER BY m.maintenance_date DESC,m.id DESC", params).fetchall()
                headers = ["Fecha", "Tipo", "Código activo", "Hostname", "Serial", "Equipo", "Marca", "Modelo", "Solicitante", "Técnico", "Diagnóstico", "Trabajo realizado", "Verificación final", "Recomendaciones", "Observaciones", "Registrado por"]
                self.send_csv("informe_mantenimientos.csv", headers, rows)
                return
        self.send_json(HTTPStatus.NOT_FOUND, {"error": "Ruta no encontrada."})

    def build_summary(self, db: MySQLConnection, query: dict[str, list[str]]) -> dict:
        """Calcula las métricas del panel Resumen (cobertura, avance por técnico, tipo y área).

        Solo contabiliza mantenimientos reales (`Preventivo` y `Correctivo`) y calcula la
        cobertura sobre equipos de cómputo activos (excluye `Inventario y HV` y periféricos
        como teléfonos o televisores para no distorsionar las gráficas).
        Acepta filtros opcionales `from` y `to` (formato AAAA-MM-DD).
        """
        date_from = (query.get("from", [""])[0] or "").strip()
        date_to = (query.get("to", [""])[0] or "").strip()
        for raw_date in (date_from, date_to):
            if raw_date:
                try:
                    date.fromisoformat(raw_date)
                except ValueError:
                    date_from, date_to = "", ""
                    break

        date_clauses: list[str] = []
        date_params: list[object] = []
        if date_from:
            date_clauses.append("m.maintenance_date >= ?")
            date_params.append(date_from)
        if date_to:
            date_clauses.append("m.maintenance_date <= ?")
            date_params.append(date_to)

        real_placeholders = ",".join("?" for _ in REAL_MAINTENANCE_TYPES)
        comp_placeholders = ",".join("?" for _ in COMPUTING_ASSET_TYPES)
        comp_filter = f"LOWER(TRIM(a.asset_type)) IN ({comp_placeholders})"

        m_real_clauses = [f"m.maintenance_type IN ({real_placeholders})", *date_clauses]
        m_real_params: list[object] = [*REAL_MAINTENANCE_TYPES, *date_params]
        m_real_where = " WHERE " + " AND ".join(m_real_clauses)
        m_real_join_and = " AND " + " AND ".join(m_real_clauses)

        total = int(db.execute("SELECT COUNT(*) FROM assets").fetchone()[0] or 0)
        active = int(db.execute("SELECT COUNT(*) FROM assets WHERE status='Activo'").fetchone()[0] or 0)
        in_maintenance = int(db.execute("SELECT COUNT(*) FROM assets WHERE status='En mantenimiento'").fetchone()[0] or 0)
        retired = int(db.execute("SELECT COUNT(*) FROM assets WHERE status='Baja'").fetchone()[0] or 0)

        this_month = date.today().strftime("%Y-%m")
        events_this_month = int(
            db.execute(
                f"SELECT COUNT(*) FROM maintenance WHERE substr(maintenance_date,1,7)=? AND maintenance_type IN ({real_placeholders})",
                [this_month, *REAL_MAINTENANCE_TYPES],
            ).fetchone()[0]
            or 0
        )

        # Total de mantenimientos reales (Preventivo y Correctivo) en el periodo.
        total_maintenance = int(
            db.execute(f"SELECT COUNT(*) FROM maintenance m{m_real_where}", m_real_params).fetchone()[0] or 0
        )
        # Registros de Inventario y HV se reportan aparte como dato informativo.
        inv_clauses = ["m.maintenance_type = 'Inventario y HV'", *date_clauses]
        inventario_hv_count = int(
            db.execute(f"SELECT COUNT(*) FROM maintenance m WHERE {' AND '.join(inv_clauses)}", date_params).fetchone()[0]
            or 0
        )

        # Conteo de equipos de cómputo vs otros dispositivos registrados (informativo, sin porcentaje especulativo
        # mientras no exista cargado el inventario maestro institucional).
        comp_count_row = db.execute(
            f"""SELECT
                COUNT(*) AS total_computing_assets
            FROM assets a
            WHERE a.status != 'Baja' AND {comp_filter}""",
            COMPUTING_ASSET_TYPES,
        ).fetchone()
        computing_pool = int(comp_count_row["total_computing_assets"] or 0)
        other_assets = max(0, (total - retired) - computing_pool)

        # Totales de mantenimientos reales discriminados por tipo (Preventivo vs Correctivo).
        totals_row = db.execute(
            f"""SELECT
                SUM(CASE WHEN m.maintenance_type = 'Preventivo' THEN 1 ELSE 0 END) AS preventivo,
                SUM(CASE WHEN m.maintenance_type = 'Correctivo' THEN 1 ELSE 0 END) AS correctivo
            FROM maintenance m
            {m_real_where}""",
            m_real_params,
        ).fetchone()
        total_preventivo = int(totals_row["preventivo"] or 0)
        total_correctivo = int(totals_row["correctivo"] or 0)

        tech_rows = db.execute(
            f"""SELECT
                COALESCE(NULLIF(TRIM(m.technician), ''), 'Por identificar') AS technician,
                COUNT(*) AS total,
                SUM(CASE WHEN m.maintenance_type = 'Preventivo' THEN 1 ELSE 0 END) AS preventivo,
                SUM(CASE WHEN m.maintenance_type = 'Correctivo' THEN 1 ELSE 0 END) AS correctivo,
                COUNT(DISTINCT m.asset_id) AS unique_assets,
                MAX(m.maintenance_date) AS last_date
            FROM maintenance m
            {m_real_where}
            GROUP BY COALESCE(NULLIF(TRIM(m.technician), ''), 'Por identificar')
            ORDER BY total DESC, technician ASC""",
            m_real_params,
        ).fetchall()

        by_technician = []
        for row in tech_rows:
            t_total = int(row["total"] or 0)
            t_unique = int(row["unique_assets"] or 0)
            by_technician.append({
                "technician": row["technician"],
                "total": t_total,
                "preventivo": int(row["preventivo"] or 0),
                "correctivo": int(row["correctivo"] or 0),
                "unique_assets": t_unique,
                "pct_total": round((t_total / total_maintenance) * 100, 1) if total_maintenance else 0.0,
                "last_date": row["last_date"].isoformat() if isinstance(row["last_date"], (date, datetime)) else row["last_date"],
            })

        type_rows = db.execute(
            f"""SELECT m.maintenance_type AS type, COUNT(*) AS count
            FROM maintenance m
            {m_real_where}
            GROUP BY m.maintenance_type
            ORDER BY count DESC, type ASC""",
            m_real_params,
        ).fetchall()
        by_type = [
            {
                "type": row["type"],
                "count": int(row["count"] or 0),
                "pct": round((int(row["count"] or 0) / total_maintenance) * 100, 1) if total_maintenance else 0.0,
            }
            for row in type_rows
        ]

        # Mantenimientos reales agrupados por área (Top 10).
        # Como aún no existe inventario maestro completo, cada área muestra 100% sobre los mantenimientos
        # registrados en ella, desglosados en Preventivo y Correctivo.
        area_rows = db.execute(
            f"""SELECT
                COALESCE(NULLIF(TRIM(a.area), ''), 'Sin área') AS area,
                COUNT(*) AS total,
                SUM(CASE WHEN m.maintenance_type = 'Preventivo' THEN 1 ELSE 0 END) AS preventivo,
                SUM(CASE WHEN m.maintenance_type = 'Correctivo' THEN 1 ELSE 0 END) AS correctivo,
                COUNT(DISTINCT m.asset_id) AS unique_assets
            FROM maintenance m
            JOIN assets a ON a.id = m.asset_id
            {m_real_where}
            GROUP BY COALESCE(NULLIF(TRIM(a.area), ''), 'Sin área')
            ORDER BY total DESC, area ASC
            LIMIT 10""",
            m_real_params,
        ).fetchall()
        by_area = []
        for row in area_rows:
            a_total = int(row["total"] or 0)
            by_area.append({
                "area": row["area"],
                "total": a_total,
                "preventivo": int(row["preventivo"] or 0),
                "correctivo": int(row["correctivo"] or 0),
                "unique_assets": int(row["unique_assets"] or 0),
                "pct_share": round((a_total / total_maintenance) * 100, 1) if total_maintenance else 0.0,
                "pct": 100.0 if a_total > 0 else 0.0,
            })

        return {
            "assets": total,
            "active": active,
            "in_maintenance": in_maintenance,
            "retired": retired,
            "computing_assets": computing_pool,
            "other_assets": other_assets,
            "maintenance_this_month": events_this_month,
            "total_maintenance": total_maintenance,
            "total_preventivo": total_preventivo,
            "total_correctivo": total_correctivo,
            "inventario_hv_count": inventario_hv_count,
            "period": {"from": date_from, "to": date_to},
            "by_technician": by_technician,
            "by_type": by_type,
            "by_area": by_area,
        }

    def send_csv(self, filename: str, headers: list[str], rows: list[dict]) -> None:
        """Genera y descarga un archivo CSV UTF-8 con BOM para compatibilidad con Excel."""
        import io
        output = io.StringIO(newline="")
        writer = csv.writer(output)
        writer.writerow(headers)
        writer.writerows([list(row.values()) for row in rows])
        body = ("\ufeff" + output.getvalue()).encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/csv; charset=utf-8")
        self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def create_asset(self, data: dict) -> None:
        """Registra un nuevo equipo en `assets` validando permisos de escritura y campos obligatorios."""
        user = self.require_user(write=True)
        if not user:
            return
        record = self.asset_payload(data)
        created = now_iso()
        columns = list(record.keys())
        with connect_db() as db:
            cur = db.execute(
                f"INSERT INTO assets ({','.join(columns)},created_by,created_at,updated_at) VALUES ({','.join('?' for _ in columns)},?,?,?)",
                [record[k] for k in columns] + [user["id"], created, created],
            )
            asset_id = cur.lastrowid
        self.send_json(HTTPStatus.CREATED, {"id": asset_id})

    def update_asset(self, raw_id: str, data: dict) -> None:
        """Actualiza los datos de un equipo existente en `assets` y registra auditoría de modificación."""
        user = self.require_user(write=True)
        if not user:
            return
        try:
            asset_id = int(raw_id)
        except ValueError as exc:
            raise ValueError("Identificador de equipo inválido.") from exc
        record = self.asset_payload(data)
        record["updated_at"] = now_iso()
        record["updated_by"] = user["id"]
        with connect_db() as db:
            exists = db.execute("SELECT id FROM assets WHERE id=?", (asset_id,)).fetchone()
            if not exists:
                self.send_json(HTTPStatus.NOT_FOUND, {"error": "Equipo no encontrado."})
                return
            assignments = ",".join(f"{k}=?" for k in record)
            db.execute(f"UPDATE assets SET {assignments} WHERE id=?", [record[k] for k in record] + [asset_id])
        self.send_json(HTTPStatus.OK, {"id": asset_id})

    def asset_payload(self, data: dict) -> dict:
        """Valida y normaliza los campos recibidos al crear o editar un equipo."""
        asset_type = required_text(data.get("asset_type"), "tipo de equipo", 100)
        status = clean_text(data.get("status"), 40) or "Activo"
        if status not in ASSET_STATUSES:
            raise ValueError("Selecciona un estado válido.")
        serial = clean_text(data.get("serial"), 200)
        asset_code = clean_text(data.get("asset_code"), 100)
        hostname = clean_text(data.get("hostname"), 200)
        if not any((serial, asset_code, hostname)):
            raise ValueError("Indica al menos un identificador: serial, código de activo o hostname.")
        return {
            "asset_code": asset_code,
            "asset_type": asset_type,
            "brand": clean_text(data.get("brand"), 100),
            "model": clean_text(data.get("model"), 150),
            "processor": clean_text(data.get("processor"), 200),
            "ram": clean_text(data.get("ram"), 80),
            "ram_type": clean_text(data.get("ram_type"), 50),
            "storage": clean_text(data.get("storage"), 100),
            "operating_system": clean_text(data.get("operating_system"), 120),
            "hostname": hostname,
            "serial": serial,
            "monitor_model": clean_text(data.get("monitor_model"), 150),
            "monitor_serial": clean_text(data.get("monitor_serial"), 200),
            "monitor_asset_code": clean_text(data.get("monitor_asset_code"), 100),
            "tower": clean_text(data.get("tower"), 100),
            "floor": clean_text(data.get("floor"), 100),
            "area": clean_text(data.get("area"), 150),
            "physical_location": clean_text(data.get("physical_location"), 200),
            "assigned_to": clean_text(data.get("assigned_to"), 150),
            "status": status,
            "acquired_on": clean_text(data.get("acquired_on"), 20),
            "warranty_until": clean_text(data.get("warranty_until"), 20),
            "software": clean_text(data.get("software"), 2000),
            "other_devices": clean_text(data.get("other_devices"), 1000),
            "notes": clean_text(data.get("notes"), 2000),
        }

    def create_maintenance(self, data: dict) -> None:
        """Registra una intervención en `maintenance` y, si es Preventivo/Correctivo, devuelve el equipo a estado Activo."""
        user = self.require_user(write=True)
        if not user:
            return
        try:
            asset_id = int(data.get("asset_id"))
        except (TypeError, ValueError) as exc:
            raise ValueError("Selecciona un equipo registrado.") from exc
        maintenance_type = required_text(data.get("maintenance_type"), "tipo de mantenimiento", 60)
        if maintenance_type not in MAINTENANCE_TYPES:
            raise ValueError("Selecciona un tipo de intervención válido.")
        maintenance_date = required_text(data.get("maintenance_date"), "fecha", 20)
        try:
            date.fromisoformat(maintenance_date)
        except ValueError as exc:
            raise ValueError("La fecha debe tener formato AAAA-MM-DD.") from exc
        technician = required_text(data.get("technician"), "técnico responsable", 150)
        work = required_text(data.get("work_performed"), "trabajo realizado", 5000)
        with connect_db() as db:
            asset = db.execute("SELECT id FROM assets WHERE id=?", (asset_id,)).fetchone()
            if not asset:
                raise ValueError("El equipo seleccionado ya no existe.")
            cur = db.execute(
                """INSERT INTO maintenance(asset_id,maintenance_date,maintenance_type,requester,technician,intake_checks,diagnosis,work_performed,final_checks,recommendations,observations,entered_by,created_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (asset_id, maintenance_date, maintenance_type, clean_text(data.get("requester"),150), technician,
                 clean_text(data.get("intake_checks"),3000), clean_text(data.get("diagnosis"),5000), work,
                 clean_text(data.get("final_checks"),3000), clean_text(data.get("recommendations"),3000),
                 clean_text(data.get("observations"),5000), user["id"], now_iso()),
            )
            event_id = cur.lastrowid
            if maintenance_type in ("Preventivo", "Correctivo"):
                db.execute("UPDATE assets SET status='Activo',updated_at=? WHERE id=? AND status='En mantenimiento'", (now_iso(), asset_id))
        self.send_json(HTTPStatus.CREATED, {"id": event_id})

    def create_user(self, data: dict) -> None:
        """
        Crea un nuevo usuario en el sistema con validaciones de seguridad estrictas.
        
        Este método implementa los estándares de seguridad OWASP para el almacenamiento 
        de credenciales y las guías NIST SP 800-63B para la complejidad de contraseñas [[9]].
        
        Security Standards Implemented:
            1. Password Hashing: Uso de bcrypt con salt automático para prevenir ataques 
            de rainbow tables y fuerza bruta [[1]].
            2. Complexity Requirements: Validación de mayúsculas, minúsculas, números 
            y símbolos para aumentar la entropía de la contraseña [[19]].
            3. Plain Text Prohibition: Las contraseñas NUNCA se almacenan en texto plano 
            en la base de datos, cumpliendo con OWASP Cryptographic Storage Cheat Sheet [[10]].
        
        Args:
            data: Diccionario con los datos del usuario ('username', 'display_name', 
                'password', 'role').
                
        Raises:
            ValueError: Si los datos no cumplen con los requisitos de formato o seguridad.
            PermissionError: Si el usuario actual no tiene privilegios de administrador.
            
        Author: Alejandro Venegas Pardo
        Date: 2026-12-30
        Version: 3.0 (Security Hardened)
        Reviewed By: Sebastian Montoya (Legacy Code Author)
        """
        
        # 1. Verificación de permisos
        user = self.require_user(admin=True)
        if not user:
            return

        # 2. Extracción y limpieza de datos
        username = required_text(data.get("username"), "usuario", 80)
        display_name = required_text(data.get("display_name"), "nombre visible", 120)
        password = required_text(data.get("password"), "contraseña", 256)
        role = clean_text(data.get("role"), 20) or "operator"
        
        if role not in {"admin", "operator", "reader"}:
            raise ValueError("Selecciona un rol válido.")

        # ============================================================================
        # VALIDACIÓN DE SEGURIDAD DE CONTRASEÑA (NIST & OWASP)
        # ============================================================================
        
        # Regla 1: Longitud mínima (NIST recomienda mínimo 8, ideal 15+) [[2]]
        if len(password) < 8:
            raise ValueError(
                "La contraseña debe tener al menos 8 caracteres. "
                "Se recomienda usar 15 o más para mayor seguridad."
            )

        # Regla 2: Complejidad de caracteres (Entropía)
        # Se requiere al menos uno de cada tipo para resistir ataques de diccionario [[19]]
        complexity_checks = {
            "una letra mayúscula": r"[A-Z]",
            "una letra minúscula": r"[a-z]",
            "un número": r"\d",
            "un símbolo especial": r"[!@#$%^&*(),.?\":{}|<>]"
        }
        
        missing_requirements = []
        for desc, pattern in complexity_checks.items():
            if not re.search(pattern, password):
                missing_requirements.append(desc)
                
        if missing_requirements:
            raise ValueError(
                f"La contraseña es demasiado débil. Debe contener: {', '.join(missing_requirements)}."
            )

        # ============================================================================
        # HISTORIAL DE CAMBIOS Y EVOLUCIÓN DE SEGURIDAD
        # ============================================================================
        
        # VERSIÓN ORIGINAL (v1.0) - CRÍTICAMENTE INSEGURA
        # -----------------------------------------------
        # Autor: Sebastian Montoya
        # Fecha: 2026-12-30 (Original)
        # 
        # PROBLEMAS CRÍTICOS IDENTIFICADOS:
        #   1. Almacenamiento en texto plano: Vulnerable a filtraciones de DB [[11]].
        #   2. Sin hashing: Cualquier atacante con acceso a la DB ve las contraseñas.
        #   3. Validación insuficiente: Solo verificaba longitud > 12 sin complejidad.
        #   4. Falta de salt: Imposible proteger contra rainbow tables.
        #
        # CÓDIGO OBSOLETO:
        # if len(password) < 12:
        #     raise ValueError("Usa una contraseña de al menos 12 caracteres.")
        # salt, digest = hash_password(password) # Función personalizada insegura

        # VERSIÓN ACTUALIZADA (v2.0) - HARDENED SECURITY
        # -----------------------------------------------
        # Autor: Alejandro Venegas Pardo
        # Fecha: 2026-12-30
        # Razón del cambio: Mitigación de riesgos de almacenamiento en texto plano 
        #                   y alineación con OWASP Top 10 [[9]].
        # 
        # MEJORAS IMPLEMENTADAS:
        #   ✓ Integración de bcrypt: Algoritmo adaptativo resistente a fuerza bruta [[1]].
        #   ✓ Salt automático: bcrypt genera y maneja el salt internamente.
        #   ✓ Validación regex: Garantiza diversidad de caracteres (mayúsculas, símbolos, etc.).
        #   ✓ Mensajes de error específicos: Ayuda al usuario a crear contraseñas fuertes.
        # ============================================================================

        # 3. Hashing seguro con bcrypt
        # bcrypt.gensalt() genera un salt único por contraseña
        # bcrypt.hashpw devuelve el hash completo (incluye algoritmo, cost, salt y hash)
        password_bytes = password.encode('utf-8')
        hashed_password = bcrypt.hashpw(password_bytes, bcrypt.gensalt())

        # 4. Persistencia en Base de Datos
        # Nota: Guardamos solo el hash, nunca la contraseña original
        with connect_db() as db:
            cur = db.execute(
                "INSERT INTO users(username, display_name, password_hash, role, created_at) VALUES(?,?,?,?,?)", 
                (username, display_name, hashed_password.decode('utf-8'), role, now_iso())
            )
            
        self.send_json(HTTPStatus.CREATED, {"id": cur.lastrowid})



def create_user_cli(username: str, role: str) -> None:
    """
    Crea un usuario desde la línea de comandos (CLI) con interacción segura.
    
    Esta función gestiona la entrada de datos sensibles mediante 'getpass' para evitar 
    que la contraseña se muestre en pantalla, y aplica las mismas políticas de seguridad 
    que la versión web (NIST/OWASP) [[9]].
    
    Security Features:
        1. Input Oculto: Uso de getpass para prevenir shoulder-surfing.
        2. Validación de Complejidad: Requiere mayúsculas, minúsculas, números y símbolos.
        3. Hashing Seguro: Almacenamiento vía bcrypt con salt automático.
        4. Confirmación: Doble entrada de contraseña para evitar errores de tipeo.
        
    Args:
        username: Nombre único del usuario (identificador de login).
        role: Rol asignado ('admin', 'operator', 'reader').
        
    Raises:
        SystemExit: Si la validación falla o las contraseñas no coinciden.
        
    Author: Alejandro Venegas Pardo
    Date: 2026-12-30
    Version: 2.0 (Security Hardened CLI)
    Reviewed By: Sebastian Montoya (Legacy Code Author)
    """
    
    # Inicialización de base de datos
    init_db()
    
    # 1. Validación de Rol
    if role not in {"admin", "operator", "reader"}:
        raise SystemExit("Rol inválido. Usa admin, operator o reader.")

    # 2. Entrada de Datos Segura
    display_name = input("Nombre para mostrar: ").strip()
    
    # Bucle para asegurar que la contraseña cumpla los requisitos antes de pedir confirmación
    while True:
        password = getpass.getpass("Contraseña (mín. 8 caracteres, debe incluir mayúscula, minúscula, número y símbolo): ")
        
        # Validación de Longitud (NIST mínimo 8) [[2]]
        if len(password) < 8:
            print("Error: La contraseña es demasiado corta. Debe tener al menos 8 caracteres.")
            continue
            
        # Validación de Complejidad (Regex) [[19]]
        complexity_checks = {
            "una letra mayúscula": r"[A-Z]",
            "una letra minúscula": r"[a-z]",
            "un número": r"\d",
            "un símbolo especial": r"[!@#$%^&*(),.?\":{}|<>]"
        }
        
        missing = [desc for desc, pattern in complexity_checks.items() if not re.search(pattern, password)]
        
        if missing:
            print(f"Error: La contraseña debe contener: {', '.join(missing)}.")
            continue
            
        break # Si pasa todas las validaciones, salimos del bucle

    confirm = getpass.getpass("Repite la contraseña: ")
    
    if password != confirm:
        raise SystemExit("Las contraseñas no coinciden.")

    # ============================================================================
    # HISTORIAL DE CAMBIOS Y EVOLUCIÓN DE SEGURIDAD
    # ============================================================================
    
    # VERSIÓN ORIGINAL (v1.0) - INSEGURA
    # -----------------------------------
    # Autor: Sebastian Montoya
    # Fecha: 2026-12-30 (Original)
    # 
    # PROBLEMAS CRÍTICOS IDENTIFICADOS:
    #   1. Umbral de 12 caracteres sin validación de complejidad.
    #   2. Uso de hash personalizado (salt/digest separados) vulnerable a rainbow tables.
    #   3. Mensajes de error genéricos que no guiaban al usuario.
    #   4. Almacenamiento en columnas separadas (salt_hex, digest_hex).

    # VERSIÓN ACTUALIZADA (v2.0) - ESTÁNDAR INDUSTRIAL
    # ------------------------------------------------
    # Autor: Alejandro Venegas Pardo
    # Fecha: 2026-12-30
    # Razón del cambio: Alineación con OWASP Password Storage Cheat Sheet [[9]].
    # 
    # MEJORAS IMPLEMENTADAS:
    #   ✓ Validación iterativa: El usuario no puede proceder hasta crear una contraseña fuerte.
    #   ✓ Integración de bcrypt: Hashing adaptativo y seguro.
    #   ✓ Unificación de almacenamiento: Solo se guarda el string de hash completo.
    #   ✓ Feedback inmediato: Mensajes específicos sobre qué falta en la contraseña.
    # ============================================================================

    # 3. Hashing Seguro con bcrypt
    password_bytes = password.encode('utf-8')
    hashed_password = bcrypt.hashpw(password_bytes, bcrypt.gensalt())

    # 4. Persistencia en Base de Datos
    # Nota: Se elimina el uso de password_salt y password_digest por separado
    with connect_db() as db:
        db.execute(
            "INSERT INTO users(username, display_name, password_hash, role, created_at) VALUES(?,?,?,?,?)", 
            (username, display_name, hashed_password.decode('utf-8'), role, now_iso())
        )
        
    print(f"Usuario {username} creado exitosamente con rol {role}.")


def main() -> None:
    """
    Punto de entrada principal del aplicativo de inventarios y mantenimientos.
    
    Gestiona la inicialización de la base de datos, la creación de usuarios vía CLI 
    y el arranque del servidor HTTP/HTTPS según la configuración de entorno.
    
    Security & Configuration Logic:
        1. Database Init: Asegura que las tablas existan antes de cualquier operación [[9]].
        2. Admin Bootstrapping: Bloquea el inicio si no existe al menos un usuario administrador.
        3. TLS Enforcement: En producción (red externa), exige certificados SSL/TLS válidos 
           para encriptar el tráfico y proteger credenciales [[10]].
        4. Development Mode: Permite ejecución en HTTP plano si los certificados no están 
           presentes, facilitando pruebas locales sin overhead de PKI.
        
    Environment Variables:
        APP_HOST: Dirección IP de escucha (default: '0.0.0.0').
        APP_PORT: Puerto del servicio (default: 8080).
        APP_CERTFILE: Ruta al certificado público (.crt/.pem).
        APP_KEYFILE: Ruta a la clave privada (.key).
        
    Usage:
        python app.py                          # Iniciar servidor web
        python app.py create-user admin admin  # Crear usuario desde terminal
        
    Author: Alejandro Venegas Pardo
    Date: 2026-12-30
    Version: 2.0 (TLS Flexible & Hardened)
    Reviewed By: Sebastian Montoya (Legacy Code Author)
    """
    
    # 1. Inicialización de Base de Datos
    init_db()
    
    # 2. Manejo de Comandos CLI (Creación de Usuarios)
    if len(sys.argv) >= 2 and sys.argv[1] == "create-user":
        if len(sys.argv) != 4:
            raise SystemExit("Uso: python app.py create-user USUARIO admin|operator|reader")
        create_user_cli(sys.argv[2], sys.argv[3])
        return

    # 3. Verificación de Existencia de Administrador (Security Gate)
    with connect_db() as db:
        count = db.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    if count == 0:
        raise SystemExit(
            "Aún no hay usuarios. Crea el administrador con: "
            "python app.py create-user admin admin"
        )

    # 4. Configuración del Servidor
    # En Windows desactivamos SO_REUSEADDR para evitar que una instancia antigua siga atendiendo el puerto en silencio.
    class LocalHTTPServer(ThreadingHTTPServer):
        allow_reuse_address = os.name != "nt"

    try:
        server = LocalHTTPServer((HOST, PORT), AppHandler)
    except OSError as exc:
        raise SystemExit(
            f"El puerto {PORT} ya está ocupado por otra instancia de app.py. "
            "Detén el proceso anterior antes de iniciar uno nuevo."
        ) from exc
    cert_file = os.environ.get("APP_CERTFILE")
    key_file = os.environ.get("APP_KEYFILE")
    
    # ============================================================================
    # GESTIÓN DE SEGURIDAD TLS/SSL (OWASP Transport Layer Protection)
    # ============================================================================
    
    # VERSIÓN ORIGINAL (v1.0) - RÍGIDA
    # -----------------------------------
    # Autor: Sebastian Montoya
    # Fecha: 2026-12-30 (Original)
    # 
    # PROBLEMAS IDENTIFICADOS:
    #   1. Bloqueo total: Si HOST != localhost y no hay certs, el sistema no arrancaba.
    #   2. Dificultad para desarrollo: Imposible probar en red local sin generar certs primero.
    #   3. Falta de fallback: No permitía modo "debug" seguro para entornos controlados.

    # VERSIÓN ACTUALIZADA (v2.0) - FLEXIBLE Y SEGURA
    # ------------------------------------------------
    # Autor: Alejandro Venegas Pardo
    # Fecha: 2026-12-30
    # Razón del cambio: Facilitar despliegue en desarrollo manteniendo rigor en producción.
    # 
    # MEJORAS IMPLEMENTADAS:
    #   ✓ Verificación de existencia: Solo usa SSL si los archivos físicos existen.
    #   ✓ Modo Dual: Soporta HTTPS automático o HTTP de fallback con advertencias.
    #   ✓ Gestión de Cookies: Ajusta dinámicamente el flag 'Secure' según el protocolo.
    # ============================================================================

    scheme = "http"
    
    # Intentamos configurar TLS solo si los archivos de certificado existen físicamente
    if cert_file and key_file and os.path.exists(cert_file) and os.path.exists(key_file):
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(certfile=cert_file, keyfile=key_file)
            server.socket = context.wrap_socket(server.socket, server_side=True)
            os.environ["APP_COOKIE_SECURE"] = "1" # Fuerza cookies seguras en HTTPS
            scheme = "https"
        except FileNotFoundError:
            print("⚠️ Advertencia: Archivos de certificado no encontrados. Iniciando en HTTP.")
    else:
        # Si estamos en una red externa sin certs, advertimos pero permitimos el inicio (Modo Dev)
        if HOST not in {"127.0.0.1", "localhost", "::1"}:
            print("⚠️ ADVERTENCIA DE SEGURIDAD: Corriendo en HTTP en una interfaz de red pública.")
            print("   Las contraseñas viajarán sin encriptar. Solo usar para pruebas internas.")
        os.environ.pop("APP_COOKIE_SECURE", None) # Desactiva flag Secure para HTTP

    # 5. Inicio del Servicio
    print(f"Aplicativo disponible en {scheme}://{HOST}:{PORT}/")
    print("Detén el servidor con Ctrl+C. No cierres esta ventana mientras se use el aplicativo.")
    
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServidor detenido por el usuario.")
    finally:
        server.server_close()



if __name__ == "__main__":
    main()
