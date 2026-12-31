"""Copia usuarios, activos e intervenciones desde el SQLite legado a MySQL.

Uso: python migrar_sqlite_mysql.py
Requiere las variables DB_HOST, DB_PORT, DB_NAME, DB_USER y DB_PASSWORD.
El origen se abre en modo solo lectura. No migra sesiones ni borra SQLite.
"""
from __future__ import annotations

import sqlite3
from datetime import date
from pathlib import Path

import app

SOURCE = Path(__file__).resolve().parent / "data" / "inventario.sqlite3"
ASSET_COLUMNS = [
    "id", "asset_code", "asset_type", "brand", "model", "processor", "ram",
    "ram_type", "storage", "operating_system", "hostname", "serial",
    "monitor_model", "monitor_serial", "monitor_asset_code", "tower", "floor",
    "area", "physical_location", "assigned_to", "status", "acquired_on",
    "warranty_until", "software", "other_devices", "notes", "legacy_source_key",
    "created_by", "updated_by", "created_at", "updated_at",
]
MAINTENANCE_COLUMNS = [
    "id", "asset_id", "maintenance_date", "maintenance_type", "requester",
    "technician", "intake_checks", "diagnosis", "work_performed", "final_checks",
    "recommendations", "observations", "source_key", "entered_by", "created_at",
]


def as_mysql_date(value):
    if value in (None, ""):
        return None
    if isinstance(value, date):
        return value
    return date.fromisoformat(str(value)[:10])


def main():
    if not SOURCE.is_file():
        raise SystemExit(f"No encuentro el respaldo SQLite: {SOURCE}")

    # Lectura de solo lectura para proteger el respaldo original.
    source = sqlite3.connect(SOURCE.as_uri() + "?mode=ro", uri=True)
    source.row_factory = sqlite3.Row
    try:
        source_users = source.execute("SELECT * FROM users ORDER BY id").fetchall()
        source_assets = source.execute("SELECT * FROM assets ORDER BY id").fetchall()
        source_maintenance = source.execute("SELECT * FROM maintenance ORDER BY id").fetchall()

        with app.connect_db() as target:
            assets_count = target.execute("SELECT COUNT(*) AS n FROM assets").fetchone()["n"]
            maintenance_count = target.execute("SELECT COUNT(*) AS n FROM maintenance").fetchone()["n"]
            if assets_count or maintenance_count:
                raise SystemExit(
                    "MySQL ya contiene activos o mantenimientos. Se canceló sin copiar nada "
                    "para evitar duplicados."
                )

            user_ids = {}
            for old in source_users:
                found = target.execute(
                    "SELECT user_id FROM users WHERE username=?", (old["username"],)
                ).fetchone()
                if found:
                    # Si ya se creó admin en MySQL, se conserva su clave nueva.
                    user_ids[old["id"]] = found["user_id"]
                    continue
                target.execute(
                    """INSERT INTO users(username,display_name,password_hash,role,active,created_at)
                       VALUES(?,?,?,?,?,?)""",
                    (old["username"], old["display_name"], old["password_hash"],
                     old["role"], old["active"], old["created_at"]),
                )
                created = target.execute(
                    "SELECT user_id FROM users WHERE username=?", (old["username"],)
                ).fetchone()
                user_ids[old["id"]] = created["user_id"]

            for old in source_assets:
                if any(name not in old.keys() for name in ASSET_COLUMNS):
                    missing = [name for name in ASSET_COLUMNS if name not in old.keys()]
                    raise SystemExit(f"Al respaldo SQLite le faltan columnas de assets: {missing}")
                values = [old[name] for name in ASSET_COLUMNS]
                values[ASSET_COLUMNS.index("acquired_on")] = as_mysql_date(old["acquired_on"])
                values[ASSET_COLUMNS.index("warranty_until")] = as_mysql_date(old["warranty_until"])
                for field in ("created_by", "updated_by"):
                    index = ASSET_COLUMNS.index(field)
                    values[index] = user_ids.get(old[field]) if old[field] is not None else None
                placeholders = ",".join("?" for _ in ASSET_COLUMNS)
                target.execute(
                    f"INSERT INTO assets({','.join(ASSET_COLUMNS)}) VALUES({placeholders})",
                    values,
                )

            for old in source_maintenance:
                if any(name not in old.keys() for name in MAINTENANCE_COLUMNS):
                    missing = [name for name in MAINTENANCE_COLUMNS if name not in old.keys()]
                    raise SystemExit(f"Al respaldo SQLite le faltan columnas de maintenance: {missing}")
                values = [old[name] for name in MAINTENANCE_COLUMNS]
                index = MAINTENANCE_COLUMNS.index("entered_by")
                values[index] = user_ids.get(old["entered_by"]) if old["entered_by"] is not None else None
                placeholders = ",".join("?" for _ in MAINTENANCE_COLUMNS)
                target.execute(
                    f"INSERT INTO maintenance({','.join(MAINTENANCE_COLUMNS)}) VALUES({placeholders})",
                    values,
                )

        print("Migración completada.")
        print(f"Usuarios de origen: {len(source_users)}; usuarios asociados en MySQL: {len(user_ids)}")
        print(f"Equipos copiados: {len(source_assets)}")
        print(f"Mantenimientos copiados: {len(source_maintenance)}")
        print("No se copiaron sesiones. El SQLite original permanece intacto.")
    finally:
        source.close()


if __name__ == "__main__":
    main()

