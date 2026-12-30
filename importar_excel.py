#!/usr/bin/env python3
"""Importa la hoja de registro heredada a inventario y actividades."""

from __future__ import annotations

import argparse
import re
from collections import defaultdict
from datetime import date, datetime
from pathlib import Path

try:
    import openpyxl
except ImportError as exc:
    raise SystemExit("Falta openpyxl. Instálalo con: python -m pip install -r requirements.txt") from exc

import app


def normalize_header(value: object) -> str:
    return re.sub(r"\s+", " ", str(value or "")).strip().casefold()


def value_or_none(value: object, max_length: int = 2000) -> str | None:
    text = app.clean_text(value, max_length)
    if not text or text.casefold() in {"na", "n/a", "none", "null", "-"}:
        return None
    return text


def parse_date(value: object) -> str | None:
    if isinstance(value, datetime):
        return value.date().isoformat()
    if isinstance(value, date):
        return value.isoformat()
    text = value_or_none(value, 60)
    if not text:
        return None
    for fmt in ("%d/%m/%Y", "%Y-%m-%d", "%m/%d/%Y", "%d-%m-%Y"):
        try:
            return datetime.strptime(text, fmt).date().isoformat()
        except ValueError:
            pass
    return None


def import_workbook(path: Path) -> dict[str, int]:
    app.init_db()
    workbook = openpyxl.load_workbook(path, read_only=True, data_only=True)
    if "Invent Mantenimiento Equipos" not in workbook.sheetnames:
        raise ValueError("No encontré la hoja 'Invent Mantenimiento Equipos'.")
    sheet = workbook["Invent Mantenimiento Equipos"]
    headers = [normalize_header(cell.value) for cell in next(sheet.iter_rows(min_row=1, max_row=1))]
    required = {"tipo de equipo", "hostname", "serial", "tipo de mantenimiento", "fecha de realizacion"}
    if not required.issubset(set(headers)):
        missing = ", ".join(sorted(required - set(headers)))
        raise ValueError(f"Faltan columnas necesarias: {missing}.")
    index = {name: i for i, name in enumerate(headers) if name}

    counts = {"assets_created": 0, "events_created": 0, "events_skipped": 0, "date_review": 0, "hostname_conflict_groups": 0}
    host_serials: dict[str, set[str]] = defaultdict(set)
    now = app.now_iso()
    source_file = path.name
    with app.connect_db() as db:
        for excel_row, values in enumerate(sheet.iter_rows(min_row=2, values_only=True), start=2):
            row = {name: values[pos] if pos < len(values) else None for name, pos in index.items()}
            if not any(v not in (None, "") for v in values):
                continue

            def get(name: str, max_length: int = 500) -> str | None:
                return value_or_none(row.get(name), max_length)

            serial = get("serial", 200)
            hostname = get("hostname", 200)
            if hostname and serial:
                host_serials[hostname.casefold()].add(serial.casefold())
            source_key = f"{source_file}:{excel_row}"
            existing_event = db.execute("SELECT id FROM maintenance WHERE source_key=?", (source_key,)).fetchone()
            if existing_event:
                counts["events_skipped"] += 1
                continue

            asset = db.execute("SELECT id FROM assets WHERE serial=?", (serial,)).fetchone() if serial else None
            if not asset:
                if not serial:
                    asset = db.execute("SELECT id FROM assets WHERE legacy_source_key=?", (source_key,)).fetchone()
                if not asset:
                    cursor = db.execute(
                        """INSERT INTO assets(asset_code,asset_type,brand,model,processor,ram,ram_type,storage,operating_system,hostname,serial,
                           monitor_model,monitor_serial,monitor_asset_code,tower,floor,area,physical_location,status,legacy_source_key,created_at,updated_at)
                           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'Activo',?,?,?)""",
                        (get("activo equipo", 100), get("tipo de equipo", 100) or "Sin clasificar", get("marca", 100), get("modelo", 150),
                         get("procesador", 200), get("ram", 80), get("tipo de ram", 50), get("almacenamiento", 100), get("so", 120), hostname,
                         serial, get("monitor", 150), get("serial monitor", 200), get("activo monitor", 100), get("ubicacion", 100), get("piso", 100), get("area", 150),
                         get("ubicacion fisica", 200), source_key if not serial else None, now, now),
                    )
                    asset_id = cursor.lastrowid
                    counts["assets_created"] += 1
                else:
                    asset_id = asset["id"]
            else:
                asset_id = asset["id"]

            kind = get("tipo de mantenimiento", 60)
            if not kind:
                counts["events_skipped"] += 1
                continue
            allowed = {k.casefold(): k for k in app.MAINTENANCE_TYPES}
            if kind.casefold() not in allowed:
                raise ValueError(f"Tipo de mantenimiento no reconocido en la fila {excel_row}; revisa esa categoría antes de importar.")
            kind = allowed[kind.casefold()]
            event_date = parse_date(row.get("fecha de realizacion"))
            if not event_date:
                counts["date_review"] += 1
            db.execute(
                """INSERT INTO maintenance(asset_id,maintenance_date,maintenance_type,technician,work_performed,observations,source_key,created_at)
                   VALUES(?,?,?,?,?,?,?,?)""",
                (asset_id, event_date, kind, get("tecnico encargado", 150) or "Por identificar",
                 "Registro histórico importado. Completa el detalle del trabajo si tienes el formato original.",
                 (f"Fecha del Excel requiere revisión. Valor original: {row.get('fecha de realizacion')}" if not event_date else "Importado del registro histórico."),
                 source_key, now),
            )
            counts["events_created"] += 1
    workbook.close()
    counts["hostname_conflict_groups"] = sum(1 for serials in host_serials.values() if len(serials) > 1)
    return counts


# recordar explicar por que esto no se hace (XD)
def main() -> None:
    parser = argparse.ArgumentParser(description="Importa el registro Excel a la base del aplicativo.")
    parser.add_argument("archivo", type=Path, help="Ruta al archivo Registro de Mantenimientos.xlsx")
    args = parser.parse_args()
    if not args.archivo.is_file():
        raise SystemExit(f"No existe el archivo: {args.archivo}")
    try:
        result = import_workbook(args.archivo)
    except Exception as exc:
        raise SystemExit(f"No se pudo importar: {exc}") from exc
    print("Importación terminada.")
    for key, value in result.items():
        print(f"{key}: {value}")
    if result["hostname_conflict_groups"]:
        print("Aviso: hay hostnames asociados a varios seriales. Se mantuvieron como equipos separados para revisión.")
    if result["date_review"]:
        print("Aviso: las fechas no interpretables quedaron vacías y con una observación para corregirlas en el historial.")


if __name__ == "__main__":
    main()
