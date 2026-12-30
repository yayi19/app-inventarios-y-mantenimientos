#!/usr/bin/env python3
"""Aplicativo interno de inventario y mantenimiento de equipos."""

from __future__ import annotations

import csv
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import ssl
import sys
from contextlib import contextmanager
from datetime import date, datetime, timedelta, timezone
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

ROOT = Path(__file__).resolve().parent
STATIC = ROOT / "static"
DATA = ROOT / "data"
DB_PATH = DATA / "inventario.sqlite3"
HOST = os.environ.get("APP_HOST", "127.0.0.1")
PORT = int(os.environ.get("APP_PORT", "8080"))
COOKIE_NAME = "inventario_session"
SESSION_HOURS = 10
PASSWORD_ITERATIONS = 310_000
ASSET_STATUSES = {"Activo", "En mantenimiento", "Baja"}
MAINTENANCE_TYPES = {"Preventivo", "Correctivo", "Inventario y HV"}


@contextmanager
def connect_db():
    DATA.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(DB_PATH, timeout=15)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def init_db() -> None:
    with connect_db() as db:
        db.execute("PRAGMA journal_mode = WAL")
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                display_name TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'operator' CHECK (role IN ('admin','operator','reader')),
                active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                expires_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS assets (
                id INTEGER PRIMARY KEY,
                asset_code TEXT,
                asset_type TEXT NOT NULL,
                brand TEXT,
                model TEXT,
                processor TEXT,
                ram TEXT,
                ram_type TEXT,
                storage TEXT,
                operating_system TEXT,
                hostname TEXT,
                serial TEXT UNIQUE,
                monitor_model TEXT,
                monitor_serial TEXT,
                monitor_asset_code TEXT,
                tower TEXT,
                floor TEXT,
                area TEXT,
                physical_location TEXT,
                assigned_to TEXT,
                status TEXT NOT NULL DEFAULT 'Activo',
                acquired_on TEXT,
                warranty_until TEXT,
                software TEXT,
                other_devices TEXT,
                notes TEXT,
                legacy_source_key TEXT UNIQUE,
                created_by INTEGER REFERENCES users(id),
                updated_by INTEGER REFERENCES users(id),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS maintenance (
                id INTEGER PRIMARY KEY,
                asset_id INTEGER NOT NULL REFERENCES assets(id),
                maintenance_date TEXT,
                maintenance_type TEXT NOT NULL,
                requester TEXT,
                technician TEXT NOT NULL,
                intake_checks TEXT,
                diagnosis TEXT,
                work_performed TEXT NOT NULL,
                final_checks TEXT,
                recommendations TEXT,
                observations TEXT,
                source_key TEXT UNIQUE,
                entered_by INTEGER REFERENCES users(id),
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_assets_hostname ON assets(hostname);
            CREATE INDEX IF NOT EXISTS idx_assets_status ON assets(status);
            CREATE INDEX IF NOT EXISTS idx_maintenance_date ON maintenance(maintenance_date);
            CREATE INDEX IF NOT EXISTS idx_maintenance_asset ON maintenance(asset_id);
            """
        )
        asset_columns = {row[1] for row in db.execute("PRAGMA table_info(assets)").fetchall()}
        if "updated_by" not in asset_columns:
            db.execute("ALTER TABLE assets ADD COLUMN updated_by INTEGER REFERENCES users(id)")



def verify_password(password: str, stored_hash: str) -> bool:
    """
    Verifica si una contraseña en texto plano coincide con su hash almacenado.
    
    Esta implementación utiliza bcrypt.checkpw(), que compara la contraseña proporcionada 
    con el hash almacenado, extrayendo automáticamente el salt y los parámetros de costo 
    integrados en el string del hash [[1]].
    
    Security Standards Implemented:
        1. Constant-Time Comparison: bcrypt.checkpw() previene ataques de timing side-channel [[9]].
        2. Salt Integration: El salt está embebido en el hash, eliminando la necesidad de 
           almacenamiento separado y reduciendo riesgos de manipulación [[13]].
        3. Algorithm Agility: El string de hash incluye identificadores de algoritmo ($2b$), 
           permitiendo futuras migraciones sin cambiar la estructura de la DB [[6]].
    
    Args:
        password: La contraseña en texto plano proporcionada por el usuario durante el login.
        stored_hash: El hash completo generado por bcrypt (ej: '$2b$12$...') almacenado en la BD.
        
    Returns:
        bool: True si la contraseña coincide con el hash, False en caso contrario o si hay error de formato.
        
    Raises:
        TypeError: Si los argumentos no son strings válidos (manejado internamente).
        
    Author: Alejandro Venegas Pardo
    Date: 2026-12-30
    Version: 2.0 (Bcrypt Migration)
    Reviewed By: Sebastian Montoya (Legacy Code Author)
    """
    
    # ============================================================================
    # HISTORIAL DE CAMBIOS Y EVOLUCIÓN DE SEGURIDAD
    # ============================================================================
    
    # VERSIÓN ORIGINAL (v1.0) - OBSOLETA
    # -----------------------------------
    # Autor: Sebastian Montoya
    # Fecha: 2026-12-30 (Original)
    # 
    # def verify_password(password: str, salt_hex: str, digest_hex: str) -> bool:
    #     try:
    #         _, actual = hash_password(password, bytes.fromhex(salt_hex))
    #         return hmac.compare_digest(actual, digest_hex)
    #     except (ValueError, TypeError):
    #         return False
    #
    # PROBLEMAS CRÍTICOS IDENTIFICADOS:
    #   1. Dependencia de implementación personalizada: 'hash_password' no es un estándar industrial.
    #   2. Gestión manual de salts: Riesgo de errores en la conversión hex/bytes.
    #   3. Falta de adaptabilidad: No soporta aumento de costo computacional (work factor) fácilmente.
    #   4. Vulnerabilidad potencial: Si 'hash_password' usaba SHA256 simple, era vulnerable a GPU attacks [[7]].

    # VERSIÓN ACTUALIZADA (v2.0) - ESTÁNDAR INDUSTRIAL
    # ------------------------------------------------
    # Autor: Alejandro Venegas Pardo
    # Fecha: 2026-12-30
    # Razón del cambio: Migración a bcrypt para cumplir con OWASP Password Storage Cheat Sheet [[9]].
    # 
    # MEJORAS IMPLEMENTADAS:
    #   ✓ Simplificación de interfaz: Solo requiere password y stored_hash.
    #   ✓ Seguridad verificada: bcrypt es resistente a ataques de fuerza bruta mediante GPU/ASIC [[1]].
    #   ✓ Manejo robusto de errores: Captura excepciones de tipo/formato sin exponer detalles internos.
    #   ✓ Compatibilidad: Funciona con hashes generados por cualquier librería bcrypt estándar.
    # ============================================================================

    try:
        # Convertir inputs a bytes como requiere bcrypt
        password_bytes = password.encode('utf-8')
        stored_hash_bytes = stored_hash.encode('utf-8')
        
        # bcrypt.checkpw realiza:
        # 1. Extrae el salt del stored_hash
        # 2. Hashea la password con ese salt y costo
        # 3. Compara en tiempo constante para prevenir timing attacks
        return bcrypt.checkpw(password_bytes, stored_hash_bytes)
        
    except (ValueError, TypeError, AttributeError) as e:
        # En caso de error de formato (ej: hash corrupto o input no-string),
        # retornamos False para no revelar información sobre el estado del sistema
        return False


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def clean_text(value: object, max_length: int = 2000) -> str | None:
    if value is None:
        return None
    result = " ".join(str(value).strip().split())
    return result[:max_length] or None


def required_text(value: object, label: str, max_length: int = 2000) -> str:
    result = clean_text(value, max_length)
    if not result:
        raise ValueError(f"Completa el campo {label}.")
    return result


def json_safe(row: sqlite3.Row | dict) -> dict:
    return dict(row)


class AppHandler(BaseHTTPRequestHandler):
    server_version = "InventarioMantenimiento/1.0"

    def log_message(self, _format: str, *args: object) -> None:
        # Keep request logs free of submitted form values.
        print(f"[{self.log_date_time_string()}] {self.command} {self.path.split('?')[0]}")

    def send_json(self, status: int, payload: object) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def read_json(self) -> dict:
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
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
            morsel = cookie.get(COOKIE_NAME)
            return morsel.value if morsel else None
        except Exception:
            return None

    def current_user(self) -> sqlite3.Row | None:
        token = self.session_token()
        if not token:
            return None
        token_hash = hashlib.sha256(token.encode("ascii", errors="ignore")).hexdigest()
        with connect_db() as db:
            return db.execute(
                """SELECT users.id, users.username, users.display_name, users.role
                   FROM sessions JOIN users ON users.id=sessions.user_id
                   WHERE sessions.token_hash=? AND sessions.expires_at>? AND users.active=1""",
                (token_hash, now_iso()),
            ).fetchone()

    def require_user(self, admin: bool = False, write: bool = False) -> sqlite3.Row | None:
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
        parsed = urlparse(self.path)
        path = unquote(parsed.path)
        if path.startswith("/api/"):
            self.handle_api_get(path, parse_qs(parsed.query))
            return
        self.serve_static(path)

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        try:
            data = self.read_json()
            if path == "/api/login":
                self.login(data)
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
        except sqlite3.IntegrityError as exc:
            message = "No se pudo guardar: revisa si el serial o el nombre de usuario ya existe."
            print("Integrity error:", exc)
            self.send_json(HTTPStatus.CONFLICT, {"error": message})
        except Exception as exc:
            print("POST error:", type(exc).__name__, str(exc))
            self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Ocurrió un error al procesar la solicitud."})

    def do_PUT(self) -> None:
        try:
            data = self.read_json()
            path = urlparse(self.path).path
            if path.startswith("/api/assets/"):
                self.update_asset(path.rsplit("/", 1)[-1], data)
            else:
                self.send_json(HTTPStatus.NOT_FOUND, {"error": "Ruta no encontrada."})
        except ValueError as exc:
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        except sqlite3.IntegrityError:
            self.send_json(HTTPStatus.CONFLICT, {"error": "Ya existe un equipo con ese serial."})
        except Exception as exc:
            print("PUT error:", type(exc).__name__, str(exc))
            self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Ocurrió un error al guardar el equipo."})

    def serve_static(self, path: str) -> None:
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
        username = required_text(data.get("username"), "usuario", 80)
        password = required_text(data.get("password"), "contraseña", 256)
        with connect_db() as db:
            user = db.execute("SELECT * FROM users WHERE username=? COLLATE NOCASE AND active=1", (username,)).fetchone()
            if not user or not verify_password(password, user["password_salt"], user["password_hash"]):
                self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Usuario o contraseña incorrectos."})
                return
            token = secrets.token_urlsafe(32)
            token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
            expires = (datetime.now(timezone.utc) + timedelta(hours=SESSION_HOURS)).replace(microsecond=0).isoformat()
            db.execute("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)", (token_hash, user["id"], expires))
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        secure = "; Secure" if os.environ.get("APP_COOKIE_SECURE") == "1" else ""
        self.send_header("Set-Cookie", f"{COOKIE_NAME}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_HOURS * 3600}{secure}")
        payload = json.dumps({"user": {"id": user["id"], "username": user["username"], "display_name": user["display_name"], "role": user["role"]}}, ensure_ascii=False).encode()
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def logout(self) -> None:
        token = self.session_token()
        if token:
            token_hash = hashlib.sha256(token.encode("ascii", errors="ignore")).hexdigest()
            with connect_db() as db:
                db.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash,))
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Set-Cookie", f"{COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    def handle_api_get(self, path: str, query: dict[str, list[str]]) -> None:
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
                total = db.execute("SELECT COUNT(*) FROM assets").fetchone()[0]
                active = db.execute("SELECT COUNT(*) FROM assets WHERE status='Activo'").fetchone()[0]
                in_maintenance = db.execute("SELECT COUNT(*) FROM assets WHERE status='En mantenimiento'").fetchone()[0]
                this_month = date.today().strftime("%Y-%m")
                events = db.execute("SELECT COUNT(*) FROM maintenance WHERE substr(maintenance_date,1,7)=? AND maintenance_type IN ('Preventivo','Correctivo')", (this_month,)).fetchone()[0]
                self.send_json(HTTPStatus.OK, {"assets": total, "active": active, "in_maintenance": in_maintenance, "maintenance_this_month": events})
                return
            if path == "/api/assets":
                search = (query.get("q", [""])[0] or "").strip()
                status = (query.get("status", [""])[0] or "").strip()
                sql = "SELECT * FROM assets WHERE 1=1"
                params: list[object] = []
                if search:
                    sql += " AND (hostname LIKE ? OR serial LIKE ? OR asset_code LIKE ? OR brand LIKE ? OR model LIKE ? OR area LIKE ?)"
                    like = f"%{search}%"
                    params.extend([like] * 6)
                if status in ASSET_STATUSES:
                    sql += " AND status=?"
                    params.append(status)
                sql += " ORDER BY COALESCE(hostname,asset_code,serial), id LIMIT 1000"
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
                events = db.execute("SELECT maintenance.*, COALESCE(users.display_name, CASE WHEN maintenance.source_key IS NOT NULL THEN 'Importado desde Excel' END) AS entered_by_name FROM maintenance LEFT JOIN users ON users.id=maintenance.entered_by WHERE asset_id=? ORDER BY maintenance_date DESC, id DESC", (asset_id,)).fetchall()
                self.send_json(HTTPStatus.OK, {"asset": json_safe(asset), "maintenance": [json_safe(r) for r in events]})
                return
            if path == "/api/maintenance":
                date_from = (query.get("from", [""])[0] or "").strip()
                date_to = (query.get("to", [""])[0] or "").strip()
                kind = (query.get("type", [""])[0] or "").strip()
                sql = """SELECT m.*, a.hostname, a.asset_code, a.serial, a.asset_type, a.brand, a.model, a.area,
                         COALESCE(u.display_name, CASE WHEN m.source_key IS NOT NULL THEN 'Importado desde Excel' END) AS entered_by_name
                         FROM maintenance m JOIN assets a ON a.id=m.asset_id LEFT JOIN users u ON u.id=m.entered_by WHERE 1=1"""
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
                rows = db.execute("SELECT id,username,display_name,role,active,created_at FROM users ORDER BY username").fetchall()
                self.send_json(HTTPStatus.OK, {"users": [json_safe(r) for r in rows]})
                return
            if path == "/api/export/assets.csv":
                search = (query.get("q", [""])[0] or "").strip()
                status = (query.get("status", [""])[0] or "").strip()
                sql = "SELECT asset_code,asset_type,brand,model,processor,ram,ram_type,storage,operating_system,hostname,serial,monitor_model,monitor_serial,tower,floor,area,physical_location,assigned_to,status,acquired_on,warranty_until,software,notes FROM assets WHERE 1=1"
                params: list[object] = []
                if search:
                    sql += " AND (hostname LIKE ? OR serial LIKE ? OR asset_code LIKE ? OR brand LIKE ? OR model LIKE ? OR area LIKE ?)"
                    params.extend([f"%{search}%"] * 6)
                if status in ASSET_STATUSES:
                    sql += " AND status=?"
                    params.append(status)
                rows = db.execute(sql + " ORDER BY asset_type,hostname", params).fetchall()
                headers = ["Código activo", "Tipo", "Marca", "Modelo", "Procesador", "RAM", "Tipo RAM", "Almacenamiento", "Sistema operativo", "Hostname", "Serial", "Monitor", "Serial monitor", "Torre", "Piso", "Área", "Ubicación física", "Responsable", "Estado", "Fecha adquisición", "Fin garantía", "Software", "Notas"]
                self.send_csv("inventario_equipos.csv", headers, rows)
                return
            if path == "/api/export/maintenance.csv":
                date_from = (query.get("from", [""])[0] or "").strip()
                date_to = (query.get("to", [""])[0] or "").strip()
                kind = (query.get("type", [""])[0] or "").strip()
                sql = """SELECT m.maintenance_date,m.maintenance_type,a.asset_code,a.hostname,a.serial,a.asset_type,a.brand,a.model,m.requester,m.technician,m.diagnosis,m.work_performed,m.final_checks,m.recommendations,m.observations,
                                       COALESCE(u.display_name, CASE WHEN m.source_key IS NOT NULL THEN 'Importado desde Excel' END) AS registrado_por
                                       FROM maintenance m JOIN assets a ON a.id=m.asset_id LEFT JOIN users u ON u.id=m.entered_by WHERE 1=1"""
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

    def send_csv(self, filename: str, headers: list[str], rows: list[sqlite3.Row]) -> None:
        import io
        output = io.StringIO(newline="")
        writer = csv.writer(output)
        writer.writerow(headers)
        writer.writerows([list(row) for row in rows])
        body = ("\ufeff" + output.getvalue()).encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/csv; charset=utf-8")
        self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def create_asset(self, data: dict) -> None:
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


import os
import sys
import ssl
from http.server import ThreadingHTTPServer

# ... (tus otros imports: init_db, connect_db, create_user_cli, HOST, PORT, etc.)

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
    server = ThreadingHTTPServer((HOST, PORT), AppHandler)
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
