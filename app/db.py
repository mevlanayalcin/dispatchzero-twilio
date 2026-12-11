"""SQLite persistence layer for DispatchZero municipal sectors, units, incidents, calls, and SMS."""

from __future__ import annotations

import json
import math
import re
import sqlite3
import threading
import time
import uuid
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.security import mask_call_sid, mask_phone

VALID_INCIDENT_RE = re.compile(r"^INC-[0-9A-F]{1,8}$", re.ASCII)
ALLOWED_HAZARD_TYPES = frozenset(
    {
        "downed_power_line",
        "downed_line",
        "fallen_pole",
        "gas_leak",
        "hazmat_leak",
        "power_outage",
        "transformer_fire",
        "fire",
        "water_main_break",
        "flooding",
        "tree_on_line",
        "medical_hazard",
        "utility_hazard",
    }
)
_INCIDENT_COLS = (
    "incident_id, sector, location, hazard_type, severity, status, "
    "injuries_reported, report_count, caller_phones_json, details, "
    "assigned_unit_id, is_simulator, created_at, updated_at"
)
_UNIT_COLS = (
    "unit_id, unit_type, callsign, sector, lat, lon, status, "
    "assigned_incident_id, eta_minutes, updated_at"
)
_SIM_CREWS: dict[str, tuple[str, str]] = {
    "electrical": ("SIM-ELEC-01", "Sim Line Crew-01"),
    "gas": ("SIM-GAS-01", "Sim HazMat Crew-01"),
    "medical": ("SIM-MED-01", "Sim EMS Triage-01"),
    "water": ("SIM-PW-01", "Sim Flood Crew-01"),
    "clearance": ("SIM-TREE-01", "Sim Storm Clearance-01"),
}


def _safe_finite_float(val: Any, default: float | None = None) -> float | None:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return default
    try:
        fval = float(val)
    except (OverflowError, ValueError, TypeError):
        return default
    return fval if math.isfinite(fval) else default

SECTORS: dict[str, dict[str, Any]] = {
    "Oakridge": {
        "aliases": ["oakridge", "elm street", "elm st", "sector 4", "oak"],
        "coords": (28, 34),
        "substations": ["Substation-East-4"],
    },
    "Harborview": {
        "aliases": ["harborview", "dock", "pier", "port", "bay"],
        "coords": (76, 72),
        "substations": ["Pump-Station-Harbor"],
    },
    "Northgate": {
        "aliases": ["northgate", "pine avenue", "pine ave", "north", "ridgeway"],
        "coords": (48, 18),
        "substations": ["Northgate-Feeder-2"],
    },
    "Midtown": {
        "aliases": ["midtown", "market", "central", "main street", "main st", "5th"],
        "coords": (50, 50),
        "substations": ["Central-Grid-Hub"],
    },
    "Riverside": {
        "aliases": ["riverside", "bridge", "waterfront", "river", "canal"],
        "coords": (22, 74),
        "substations": ["Riverside-Regulator"],
    },
}

DEFAULT_UNITS: list[tuple[str, str, str, str, float, float, str, str | None, int | None]] = [
    ("ELEC-11", "electrical", "Line Crew Alpha-11", "Midtown", 52.0, 48.0, "DISPATCHED", "INC-1041", 6),
    ("ELEC-14", "electrical", "High-Voltage Crew-14", "Northgate", 46.0, 22.0, "AVAILABLE", None, None),
    ("GAS-04", "gas", "HazMat Leak Response-04", "Riverside", 25.0, 68.0, "AVAILABLE", None, None),
    ("MED-02", "medical", "EMS Rapid Triage-02", "Midtown", 49.0, 53.0, "AVAILABLE", None, None),
    ("PW-07", "water", "Flood & Main Crew-07", "Harborview", 74.0, 70.0, "DISPATCHED", "INC-1042", 4),
    ("TREE-09", "clearance", "Storm Clearance-09", "Oakridge", 31.0, 39.0, "AVAILABLE", None, None),
]

DEFAULT_INCIDENTS: list[dict[str, Any]] = [
    {
        "incident_id": "INC-1041",
        "sector": "Oakridge",
        "location": "1420 Elm Street, Oakridge",
        "hazard_type": "downed_power_line",
        "severity": "CRITICAL",
        "status": "DISPATCHED",
        "injuries_reported": 0,
        "report_count": 3,
        "caller_phones": ["+15550101420"],
        "details": "Downed 13.8kV primary line sparking near oak tree; road blocked.",
        "assigned_unit_id": "ELEC-11",
    },
    {
        "incident_id": "INC-1042",
        "sector": "Harborview",
        "location": "Dock 4 Access Road, Harborview",
        "hazard_type": "water_main_break",
        "severity": "HIGH",
        "status": "DISPATCHED",
        "injuries_reported": 0,
        "report_count": 2,
        "caller_phones": ["+15550102204"],
        "details": "Stormwater backflow and 12-inch main break flooding access lane.",
        "assigned_unit_id": "PW-07",
    },
]


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def infer_sector(location: str) -> str:
    """Resolve a free-text street address or landmark to a canonical municipal sector."""
    low = (location or "").lower()
    for sector, info in SECTORS.items():
        if any(alias in low for alias in info["aliases"]):
            return sector
    return "Unknown"


class DispatchDB:
    """SQLite database repository managing incidents, crews, calls, and SMS receipts."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=5.0, check_same_thread=False, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _init_schema(self) -> None:
        with self._lock, closing(self._connect()) as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS units (
                    unit_id TEXT PRIMARY KEY,
                    unit_type TEXT NOT NULL,
                    callsign TEXT NOT NULL,
                    sector TEXT NOT NULL,
                    lat REAL NOT NULL,
                    lon REAL NOT NULL,
                    status TEXT NOT NULL,
                    assigned_incident_id TEXT,
                    eta_minutes INTEGER,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    sector TEXT NOT NULL,
                    location TEXT NOT NULL,
                    hazard_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT NOT NULL,
                    injuries_reported INTEGER NOT NULL DEFAULT 0,
                    report_count INTEGER NOT NULL DEFAULT 1,
                    caller_phones_json TEXT NOT NULL DEFAULT '[]',
                    details TEXT NOT NULL,
                    assigned_unit_id TEXT,
                    is_simulator INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS calls (
                    call_sid TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    caller_phone TEXT NOT NULL,
                    direction TEXT NOT NULL,
                    language TEXT NOT NULL DEFAULT 'en-US',
                    status TEXT NOT NULL,
                    barge_in_count INTEGER NOT NULL DEFAULT 0,
                    last_ttft_ms REAL,
                    incident_id TEXT,
                    is_simulator INTEGER NOT NULL DEFAULT 0,
                    started_at TEXT NOT NULL,
                    ended_at TEXT
                );

                CREATE TABLE IF NOT EXISTS call_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    call_sid TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS sms_receipts (
                    receipt_id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    call_sid TEXT NOT NULL DEFAULT '',
                    phone_number TEXT NOT NULL,
                    message TEXT NOT NULL,
                    delivery_mode TEXT NOT NULL,
                    twilio_sid TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS live_sms_slots (
                    reservation_id TEXT PRIMARY KEY,
                    call_sid TEXT NOT NULL,
                    incident_id TEXT NOT NULL,
                    phone_number TEXT NOT NULL,
                    date_utc TEXT NOT NULL,
                    created_ts REAL NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS sms_opt_ins (
                    phone_number TEXT PRIMARY KEY,
                    call_sid TEXT NOT NULL,
                    source TEXT NOT NULL,
                    recorded_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS outbound_calls (
                    call_sid TEXT PRIMARY KEY,
                    target_phone TEXT NOT NULL,
                    date_utc TEXT NOT NULL,
                    created_ts REAL NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS board_meta (
                    key TEXT PRIMARY KEY,
                    generation INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS twiml_handshakes (
                    call_sid TEXT PRIMARY KEY,
                    from_phone TEXT NOT NULL,
                    to_phone TEXT NOT NULL,
                    direction TEXT NOT NULL,
                    stir_verstat TEXT NOT NULL,
                    token_hash TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    consumed INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS transfer_slots (
                    transfer_id TEXT PRIMARY KEY,
                    caller_phone TEXT NOT NULL,
                    date_utc TEXT NOT NULL,
                    created_ts REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS inbound_calls (
                    call_id TEXT PRIMARY KEY,
                    from_phone TEXT NOT NULL,
                    date_utc TEXT NOT NULL,
                    created_ts REAL NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_incidents_updated_at ON incidents(updated_at DESC);
                CREATE INDEX IF NOT EXISTS idx_calls_started_at ON calls(started_at DESC);
                CREATE INDEX IF NOT EXISTS idx_call_events_id ON call_events(id DESC);

                INSERT OR IGNORE INTO board_meta (key, generation) VALUES ('board', 1);
                """
            )
            conn.execute("BEGIN IMMEDIATE")
            try:
                try:
                    conn.execute("ALTER TABLE calls ADD COLUMN is_simulator INTEGER NOT NULL DEFAULT 1")
                except sqlite3.OperationalError:
                    pass
                try:
                    conn.execute("ALTER TABLE sms_receipts ADD COLUMN call_sid TEXT NOT NULL DEFAULT ''")
                except sqlite3.OperationalError:
                    pass
                try:
                    conn.execute("ALTER TABLE incidents ADD COLUMN is_simulator INTEGER NOT NULL DEFAULT 0")
                except sqlite3.OperationalError:
                    pass
                unit_count = conn.execute("SELECT COUNT(*) FROM units").fetchone()[0]
                if unit_count == 0:
                    now = utc_now_iso()
                    conn.executemany(
                        """
                        INSERT INTO units (unit_id, unit_type, callsign, sector, lat, lon, status, assigned_incident_id, eta_minutes, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        [(*u, now) for u in DEFAULT_UNITS],
                    )
                    for inc in DEFAULT_INCIDENTS:
                        conn.execute(
                            """
                            INSERT INTO incidents (
                                incident_id, sector, location, hazard_type, severity, status,
                                injuries_reported, report_count, caller_phones_json, details,
                                assigned_unit_id, is_simulator, created_at, updated_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
                            """,
                            (
                                inc["incident_id"],
                                inc["sector"],
                                inc["location"],
                                inc["hazard_type"],
                                inc["severity"],
                                inc["status"],
                                inc["injuries_reported"],
                                inc["report_count"],
                                json.dumps(inc["caller_phones"]),
                                inc["details"],
                                inc["assigned_unit_id"],
                                now,
                                now,
                            ),
                        )
                conn.commit()
            except Exception:
                if conn.in_transaction:
                    conn.rollback()
                raise

    def get_board_generation(self) -> int:
        with self._lock, closing(self._connect()) as conn:
            row = conn.execute("SELECT generation FROM board_meta WHERE key = 'board'").fetchone()
        return int(row[0]) if row else 1

    def get_board_counts(self) -> tuple[int, int]:
        with self._lock, closing(self._connect()) as conn:
            inc_count = int(conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0])
            unit_count = int(conn.execute("SELECT COUNT(*) FROM units").fetchone()[0])
        return inc_count, unit_count

    def get_incident(
        self,
        incident_id: str,
        redact_phones: bool = False,
        *,
        is_simulator: bool | None = None,
    ) -> dict[str, Any] | None:
        with self._lock, closing(self._connect()) as conn:
            if is_simulator is None:
                row = conn.execute(
                    f"SELECT {_INCIDENT_COLS} FROM incidents WHERE incident_id = ?",
                    (incident_id,),
                ).fetchone()
            else:
                row = conn.execute(
                    f"SELECT {_INCIDENT_COLS} FROM incidents WHERE incident_id = ? AND is_simulator = ?",
                    (incident_id, 1 if is_simulator else 0),
                ).fetchone()
        if not row:
            return None
        phones = json.loads(row["caller_phones_json"] or "[]")
        return {
            "incident_id": str(row["incident_id"]),
            "sector": str(row["sector"]),
            "location": str(row["location"]),
            "hazard_type": str(row["hazard_type"]),
            "severity": str(row["severity"]),
            "status": str(row["status"]),
            "injuries_reported": bool(row["injuries_reported"]),
            "report_count": int(row["report_count"]),
            "caller_phones": [mask_phone(p) for p in phones] if redact_phones else phones,
            "details": str(row["details"] or "")[:240],
            "assigned_unit_id": row["assigned_unit_id"],
            "is_simulator": bool(row["is_simulator"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def list_incidents(
        self,
        redact_phones: bool = False,
        *,
        is_simulator: bool | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        safe_limit = max(1, min(200, int(limit)))
        with self._lock, closing(self._connect()) as conn:
            if is_simulator is None:
                rows = conn.execute(
                    f"SELECT {_INCIDENT_COLS} FROM incidents ORDER BY updated_at DESC, incident_id DESC LIMIT ?",
                    (safe_limit,),
                ).fetchall()
            else:
                rows = conn.execute(
                    f"SELECT {_INCIDENT_COLS} FROM incidents WHERE is_simulator = ? ORDER BY updated_at DESC, incident_id DESC LIMIT ?",
                    (1 if is_simulator else 0, safe_limit),
                ).fetchall()
        result: list[dict[str, Any]] = []
        for row in rows:
            phones = json.loads(row["caller_phones_json"] or "[]")
            result.append(
                {
                    "incident_id": str(row["incident_id"]),
                    "sector": str(row["sector"]),
                    "location": str(row["location"]),
                    "hazard_type": str(row["hazard_type"]),
                    "severity": str(row["severity"]),
                    "status": str(row["status"]),
                    "injuries_reported": bool(row["injuries_reported"]),
                    "report_count": int(row["report_count"]),
                    "caller_phones": [mask_phone(p) for p in phones] if redact_phones else phones,
                    "details": str(row["details"] or "")[:240],
                    "assigned_unit_id": row["assigned_unit_id"],
                    "is_simulator": bool(row["is_simulator"]),
                    "created_at": str(row["created_at"]),
                    "updated_at": str(row["updated_at"]),
                }
            )
        return result

    def list_units(self) -> list[dict[str, Any]]:
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT unit_id, unit_type, callsign, sector, lat, lon,
                       status, assigned_incident_id, eta_minutes, updated_at
                FROM units ORDER BY unit_id ASC
                """
            ).fetchall()
        return [
            {
                "unit_id": str(r["unit_id"]),
                "unit_type": str(r["unit_type"]),
                "callsign": str(r["callsign"]),
                "sector": str(r["sector"]),
                "lat": float(_safe_finite_float(r["lat"], 0.0) or 0.0),
                "lon": float(_safe_finite_float(r["lon"], 0.0) or 0.0),
                "status": str(r["status"]),
                "assigned_incident_id": r["assigned_incident_id"],
                "eta_minutes": r["eta_minutes"],
                "updated_at": str(r["updated_at"]),
            }
            for r in rows
        ]

    def list_calls(self, limit: int = 20, redact_phones: bool = False) -> list[dict[str, Any]]:
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT call_sid, session_id, caller_phone, direction, language, status,
                       barge_in_count, last_ttft_ms, incident_id, started_at, ended_at
                FROM calls ORDER BY started_at DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            {
                "call_sid": mask_call_sid(r["call_sid"]) if redact_phones else str(r["call_sid"]),
                "session_id": str(r["session_id"]),
                "caller_phone": mask_phone(r["caller_phone"]) if redact_phones else str(r["caller_phone"]),
                "direction": str(r["direction"]),
                "language": str(r["language"]),
                "status": str(r["status"]),
                "barge_in_count": int(r["barge_in_count"]),
                "last_ttft_ms": _safe_finite_float(r["last_ttft_ms"], None),
                "incident_id": r["incident_id"],
                "started_at": str(r["started_at"]),
                "ended_at": r["ended_at"],
            }
            for r in rows
        ]

    def list_sms_receipts(self, limit: int = 20, redact_phones: bool = False) -> list[dict[str, Any]]:
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT receipt_id, incident_id, phone_number, message, delivery_mode, twilio_sid, created_at
                FROM sms_receipts ORDER BY created_at DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        items: list[dict[str, Any]] = []
        for r in rows:
            item: dict[str, Any] = {
                "receipt_id": str(r["receipt_id"]),
                "incident_id": str(r["incident_id"]),
                "phone_number": mask_phone(r["phone_number"]) if redact_phones else str(r["phone_number"]),
                "message": str(r["message"] or "")[:240],
                "delivery_mode": str(r["delivery_mode"]),
                "created_at": str(r["created_at"]),
            }
            if not redact_phones:
                item["twilio_sid"] = r["twilio_sid"]
            items.append(item)
        return items

    def lookup_sector_outages(
        self,
        location: str,
        *,
        is_simulator: bool = False,
        caller_phone: str | None = None,
    ) -> dict[str, Any]:
        sector = infer_sector(location)
        sim_flag = 1 if is_simulator else 0
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute(
                f"SELECT {_INCIDENT_COLS} FROM incidents WHERE sector = ? AND status != 'CLOSED' AND is_simulator = ? ORDER BY updated_at DESC LIMIT 20",
                (sector, sim_flag),
            ).fetchall()
            units = conn.execute(
                "SELECT unit_id, unit_type, callsign, status, eta_minutes FROM units WHERE status = 'AVAILABLE' OR sector = ?",
                (sector,),
            ).fetchall()
        incidents = []
        for row in rows:
            phones = json.loads(row["caller_phones_json"] or "[]")
            is_owner = bool(caller_phone and isinstance(phones, list) and caller_phone in phones)
            entry: dict[str, Any] = {
                "incident_id": str(row["incident_id"]),
                "sector": str(row["sector"]),
                "hazard_type": str(row["hazard_type"]),
                "severity": str(row["severity"]),
                "status": str(row["status"]),
                "injuries_reported": bool(row["injuries_reported"]),
                "report_count": int(row["report_count"]),
                "assigned_unit_id": row["assigned_unit_id"],
                "is_simulator": bool(row["is_simulator"]),
                "owned_by_caller": is_owner,
            }
            if is_owner:
                entry["location"] = str(row["location"])
                entry["details"] = str(row["details"] or "")[:240]
            incidents.append(entry)
        return {
            "sector": sector,
            "active_incidents": incidents,
            "sector_units": [
                {
                    "unit_id": str(u["unit_id"]),
                    "unit_type": str(u["unit_type"]),
                    "callsign": str(u["callsign"]),
                    "status": str(u["status"]),
                    "eta_minutes": u["eta_minutes"],
                }
                for u in units
            ],
        }

    def create_or_merge_incident(
        self,
        caller_phone: str,
        location: str,
        hazard_type: str,
        severity: str,
        details: str,
        injuries_reported: bool = False,
        *,
        is_simulator: bool = False,
    ) -> dict[str, Any]:
        sector = infer_sector(location)
        raw_hazard = (hazard_type or "utility_hazard").strip().lower().replace(" ", "_")
        norm_hazard = raw_hazard if raw_hazard in ALLOWED_HAZARD_TYPES else "utility_hazard"
        norm_sev = (severity or "HIGH").strip().upper()
        if norm_sev not in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
            norm_sev = "HIGH"
        now = utc_now_iso()
        sim_flag = 1 if is_simulator else 0

        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                existing = None
                if sector != "Unknown":
                    existing = conn.execute(
                        f"""
                        SELECT {_INCIDENT_COLS} FROM incidents
                        WHERE sector = ? AND hazard_type = ? AND status != 'CLOSED' AND is_simulator = ?
                        ORDER BY updated_at DESC LIMIT 1
                        """,
                        (sector, norm_hazard, sim_flag),
                    ).fetchone()

                if existing:
                    phones: list[str] = json.loads(existing["caller_phones_json"])
                    is_new_caller = bool(caller_phone and caller_phone not in phones)
                    if is_new_caller:
                        phones.append(caller_phone)
                    sev_rank = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
                    merged_sev = (
                        norm_sev
                        if sev_rank[norm_sev] > sev_rank.get(existing["severity"], 1)
                        else existing["severity"]
                    )
                    merged_injuries = int(bool(existing["injuries_reported"]) or injuries_reported)
                    if merged_injuries:
                        merged_sev = "CRITICAL"
                    merged_details = f"{existing['details']} | Additional report ({location}): {details}"
                    new_count = int(existing["report_count"]) + (1 if is_new_caller else 0)
                    conn.execute(
                        """
                        UPDATE incidents
                        SET report_count = ?, caller_phones_json = ?, severity = ?,
                            injuries_reported = ?, details = ?, updated_at = ?
                        WHERE incident_id = ?
                        """,
                        (
                            new_count,
                            json.dumps(phones),
                            merged_sev,
                            merged_injuries,
                            merged_details[:900],
                            now,
                            existing["incident_id"],
                        ),
                    )
                    conn.commit()
                    return {
                        "ok": True,
                        "action": "MERGED_CLUSTER",
                        "incident_id": existing["incident_id"],
                        "sector": sector,
                        "hazard_type": norm_hazard,
                        "severity": merged_sev,
                        "report_count": new_count,
                        "assigned_unit_id": existing["assigned_unit_id"],
                        "status": existing["status"],
                    }

                incident_id = f"INC-{uuid.uuid4().hex[:6].upper()}"
                while conn.execute(
                    "SELECT 1 FROM incidents WHERE incident_id = ?", (incident_id,)
                ).fetchone():
                    incident_id = f"INC-{uuid.uuid4().hex[:6].upper()}"

                if injuries_reported:
                    norm_sev = "CRITICAL"

                conn.execute(
                    """
                    INSERT INTO incidents (
                        incident_id, sector, location, hazard_type, severity, status,
                        injuries_reported, report_count, caller_phones_json, details,
                        assigned_unit_id, is_simulator, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, 'OPEN', ?, 1, ?, ?, NULL, ?, ?, ?)
                    """,
                    (
                        incident_id,
                        sector,
                        location,
                        norm_hazard,
                        norm_sev,
                        int(injuries_reported),
                        json.dumps([caller_phone] if caller_phone else []),
                        details[:900],
                        sim_flag,
                        now,
                        now,
                    ),
                )
                if sim_flag == 1:
                    conn.execute(
                        """
                        DELETE FROM incidents
                        WHERE is_simulator = 1
                          AND incident_id NOT IN (
                              SELECT incident_id FROM incidents
                              WHERE is_simulator = 1
                              ORDER BY created_at DESC, incident_id DESC
                              LIMIT 12
                          )
                        """
                    )
                conn.commit()
                return {
                    "ok": True,
                    "action": "CREATED_NEW",
                    "incident_id": incident_id,
                    "sector": sector,
                    "hazard_type": norm_hazard,
                    "severity": norm_sev,
                    "report_count": 1,
                    "assigned_unit_id": None,
                    "status": "OPEN",
                }
            except Exception:
                if conn.in_transaction:
                    conn.rollback()
                raise

    def incident_belongs_to_caller(
        self,
        incident_id: str,
        caller_phone: str,
        *,
        is_simulator: bool,
    ) -> bool:
        if not caller_phone:
            return False
        sim_flag = 1 if is_simulator else 0
        with self._lock, closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT caller_phones_json, is_simulator FROM incidents WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
        if not row or int(row["is_simulator"]) != sim_flag:
            return False
        try:
            phones = json.loads(row["caller_phones_json"] or "[]")
        except (ValueError, TypeError):
            return False
        return isinstance(phones, list) and caller_phone in phones

    def _check_board_and_incident_in_tx(
        self,
        conn: sqlite3.Connection,
        incident_id: str | None,
        *,
        is_simulator: bool,
        caller_phone: str | None = None,
        expected_board_generation: int | None = None,
    ) -> tuple[sqlite3.Row | None, dict[str, Any] | None]:
        """Verify board generation and optional caller ownership inside an open BEGIN IMMEDIATE transaction."""
        if expected_board_generation is not None:
            meta = conn.execute("SELECT generation FROM board_meta WHERE key = 'board'").fetchone()
            cur_gen = int(meta["generation"]) if meta else 1
            if cur_gen != expected_board_generation:
                return None, {"ok": False, "stale_generation": True, "error": "Board was reset; stale mutation rejected"}
        if incident_id is None:
            return None, None
        sim_flag = 1 if is_simulator else 0
        inc = conn.execute(
            f"SELECT {_INCIDENT_COLS} FROM incidents WHERE incident_id = ?", (incident_id,)
        ).fetchone()
        if not inc or int(inc["is_simulator"]) != sim_flag:
            return None, {"ok": False, "error": f"Unknown incident_id {incident_id}"}
        if caller_phone is not None:
            try:
                phones = json.loads(inc["caller_phones_json"] or "[]")
            except (ValueError, TypeError):
                phones = []
            if not caller_phone or not isinstance(phones, list) or caller_phone not in phones:
                return None, {"ok": False, "error": "Incident does not belong to this caller"}
        return inc, None

    def dispatch_nearest_unit(
        self,
        incident_id: str,
        unit_type: str,
        *,
        is_simulator: bool = False,
        caller_phone: str | None = None,
        expected_board_generation: int | None = None,
        unit_release_ttl_sec: int = 1800,
    ) -> dict[str, Any]:
        now = utc_now_iso()
        req_type = (unit_type or "electrical").strip().lower()
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                inc, err = self._check_board_and_incident_in_tx(
                    conn,
                    incident_id,
                    is_simulator=is_simulator,
                    caller_phone=caller_phone,
                    expected_board_generation=expected_board_generation,
                )
                if err is not None:
                    conn.rollback()
                    return err
                assert inc is not None

                if not is_simulator and unit_release_ttl_sec > 0:
                    cutoff_iso = datetime.fromtimestamp(
                        time.time() - unit_release_ttl_sec, tz=timezone.utc
                    ).isoformat(timespec="seconds")
                    conn.execute(
                        """
                        UPDATE units
                        SET status = 'AVAILABLE', assigned_incident_id = NULL, eta_minutes = NULL, updated_at = ?
                        WHERE status = 'DISPATCHED' AND updated_at < ?
                        """,
                        (now, cutoff_iso),
                    )

                if is_simulator:
                    target_xy = SECTORS.get(inc["sector"], SECTORS["Midtown"])["coords"]
                    sim_unit_id, sim_callsign = _SIM_CREWS.get(req_type, _SIM_CREWS["electrical"])
                    eta = max(2, min(14, round((((50 - target_xy[0]) ** 2 + (50 - target_xy[1]) ** 2) ** 0.5) / 7.5) + 2))
                    if inc["assigned_unit_id"]:
                        conn.rollback()
                        return {
                            "ok": True,
                            "already_dispatched": True,
                            "simulated": True,
                            "incident_id": incident_id,
                            "unit_id": inc["assigned_unit_id"],
                            "callsign": sim_callsign,
                            "unit_type": req_type,
                            "eta_minutes": eta,
                        }
                    conn.execute(
                        """
                        UPDATE incidents
                        SET status = 'DISPATCHED', assigned_unit_id = ?, updated_at = ?
                        WHERE incident_id = ? AND is_simulator = 1
                        """,
                        (sim_unit_id, now, incident_id),
                    )
                    conn.commit()
                    return {
                        "ok": True,
                        "already_dispatched": False,
                        "simulated": True,
                        "incident_id": incident_id,
                        "unit_id": sim_unit_id,
                        "callsign": sim_callsign,
                        "unit_type": req_type,
                        "eta_minutes": eta,
                    }

                if inc["assigned_unit_id"]:
                    unit = conn.execute(
                        f"SELECT {_UNIT_COLS} FROM units WHERE unit_id = ?", (inc["assigned_unit_id"],)
                    ).fetchone()
                    if unit:
                        conn.rollback()
                        return {
                            "ok": True,
                            "already_dispatched": True,
                            "incident_id": incident_id,
                            "unit_id": unit["unit_id"],
                            "callsign": unit["callsign"],
                            "unit_type": unit["unit_type"],
                            "eta_minutes": unit["eta_minutes"] or 5,
                        }

                candidates = conn.execute(
                    f"SELECT {_UNIT_COLS} FROM units WHERE status = 'AVAILABLE' AND unit_type = ? ORDER BY unit_id ASC",
                    (req_type,),
                ).fetchall()
                if not candidates:
                    conn.execute(
                        "UPDATE incidents SET status = 'AWAITING_UNIT', updated_at = ? WHERE incident_id = ? AND status = 'OPEN'",
                        (now, incident_id),
                    )
                    conn.commit()
                    return {
                        "ok": False,
                        "queued": True,
                        "incident_id": incident_id,
                        "error": f"No available {req_type} unit right now; queued for priority standby.",
                    }

                target_xy = SECTORS.get(inc["sector"], SECTORS["Midtown"])["coords"]

                def _score(row: sqlite3.Row) -> float:
                    return ((row["lat"] - target_xy[0]) ** 2 + (row["lon"] - target_xy[1]) ** 2) ** 0.5

                chosen = min(candidates, key=_score)
                dist = _score(chosen)
                eta = max(2, min(14, round(dist / 7.5) + 2))

                cur = conn.execute(
                    """
                    UPDATE units
                    SET status = 'DISPATCHED', assigned_incident_id = ?, eta_minutes = ?, updated_at = ?
                    WHERE unit_id = ? AND status = 'AVAILABLE'
                    """,
                    (incident_id, eta, now, chosen["unit_id"]),
                )
                if cur.rowcount == 0:
                    conn.rollback()
                    return {"ok": False, "queued": True, "incident_id": incident_id, "error": "Selected unit became unavailable."}
                conn.execute(
                    """
                    UPDATE incidents
                    SET status = 'DISPATCHED', assigned_unit_id = ?, updated_at = ?
                    WHERE incident_id = ?
                    """,
                    (chosen["unit_id"], now, incident_id),
                )
                conn.commit()
                return {
                    "ok": True,
                    "already_dispatched": False,
                    "incident_id": incident_id,
                    "unit_id": chosen["unit_id"],
                    "callsign": chosen["callsign"],
                    "unit_type": chosen["unit_type"],
                    "eta_minutes": eta,
                }
            except Exception:
                if conn.in_transaction:
                    conn.rollback()
                raise

    def has_sms_receipt_for_call_incident(self, call_sid: str, incident_id: str) -> bool:
        if not call_sid:
            return False
        with self._lock, closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT 1 FROM sms_receipts WHERE call_sid = ? AND incident_id = ? LIMIT 1",
                (call_sid, incident_id),
            ).fetchone()
        return row is not None

    def reserve_live_sms_slot(
        self,
        call_sid: str,
        incident_id: str,
        phone_number: str,
        max_daily: int,
        cooldown_sec: int,
        *,
        caller_phone: str | None = None,
        is_simulator: bool = False,
        expected_board_generation: int | None = None,
    ) -> tuple[bool, str]:
        now_dt = datetime.now(timezone.utc)
        today = now_dt.strftime("%Y-%m-%d")
        now_ts = now_dt.timestamp()
        reservation_id = f"SMSRES-{uuid.uuid4().hex[:12]}"
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                if caller_phone is not None or expected_board_generation is not None:
                    _, err = self._check_board_and_incident_in_tx(
                        conn,
                        incident_id if caller_phone is not None else None,
                        is_simulator=is_simulator,
                        caller_phone=caller_phone,
                        expected_board_generation=expected_board_generation,
                    )
                    if err is not None:
                        conn.rollback()
                        return False, ("stale_board_generation" if err.get("stale_generation") else "ownership_mismatch")
                if call_sid:
                    dup_receipt = conn.execute(
                        "SELECT 1 FROM sms_receipts WHERE call_sid = ? AND incident_id = ? LIMIT 1",
                        (call_sid, incident_id),
                    ).fetchone()
                    dup_slot = conn.execute(
                        "SELECT 1 FROM live_sms_slots WHERE call_sid = ? AND incident_id = ? LIMIT 1",
                        (call_sid, incident_id),
                    ).fetchone()
                    if dup_receipt or dup_slot:
                        conn.rollback()
                        return False, "duplicate_call_incident"
                daily_count = int(
                    conn.execute("SELECT COUNT(*) FROM live_sms_slots WHERE date_utc = ?", (today,)).fetchone()[0]
                )
                if daily_count >= max_daily:
                    conn.rollback()
                    return False, "daily_cap"
                last_row = conn.execute(
                    "SELECT MAX(created_ts) AS ts FROM live_sms_slots WHERE phone_number = ?",
                    (phone_number,),
                ).fetchone()
                if last_row and last_row["ts"] is not None and (now_ts - float(last_row["ts"])) < cooldown_sec:
                    conn.rollback()
                    return False, "cooldown"
                conn.execute(
                    """
                    INSERT INTO live_sms_slots (reservation_id, call_sid, incident_id, phone_number, date_utc, created_ts, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (reservation_id, call_sid, incident_id, phone_number, today, now_ts, now_dt.isoformat(timespec="seconds")),
                )
                conn.commit()
            except Exception:
                if conn.in_transaction:
                    conn.rollback()
                raise
        return True, reservation_id

    def release_live_sms_slot(self, reservation_id: str) -> None:
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute("DELETE FROM live_sms_slots WHERE reservation_id = ?", (reservation_id,))
                conn.commit()
            except Exception:
                if conn.in_transaction:
                    conn.rollback()
                raise

    def record_sms_receipt(
        self,
        incident_id: str,
        phone_number: str,
        message: str,
        delivery_mode: str,
        twilio_sid: str | None = None,
        call_sid: str = "",
    ) -> dict[str, Any]:
        receipt_id = f"SMS-{uuid.uuid4().hex[:8].upper()}"
        now = utc_now_iso()
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    """
                    INSERT INTO sms_receipts (receipt_id, incident_id, call_sid, phone_number, message, delivery_mode, twilio_sid, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (receipt_id, incident_id, call_sid, phone_number, message, delivery_mode, twilio_sid, now),
                )
                if delivery_mode == "SIMULATED":
                    conn.execute(
                        """
                        DELETE FROM sms_receipts
                        WHERE delivery_mode = 'SIMULATED'
                          AND receipt_id NOT IN (
                              SELECT receipt_id FROM sms_receipts
                              WHERE delivery_mode = 'SIMULATED'
                              ORDER BY created_at DESC, receipt_id DESC
                              LIMIT 500
                          )
                        """
                    )
                conn.commit()
            except Exception:
                if conn.in_transaction:
                    conn.rollback()
                raise
        ok = not delivery_mode.startswith("FAILED_")
        return {
            "ok": ok,
            "receipt_id": receipt_id,
            "incident_id": incident_id,
            "phone_number": mask_phone(phone_number),
            "delivery_mode": delivery_mode,
        }

    def record_sms_opt_in(self, phone_number: str, call_sid: str, source: str) -> None:
        now = utc_now_iso()
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO sms_opt_ins (phone_number, call_sid, source, recorded_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (phone_number, call_sid, source[:64], now),
                )
                conn.commit()
            except Exception:
                if conn.in_transaction:
                    conn.rollback()
                raise

    def has_sms_opt_in(self, phone_number: str) -> bool:
        if not phone_number:
            return False
        with self._lock, closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT 1 FROM sms_opt_ins WHERE phone_number = ? LIMIT 1",
                (phone_number,),
            ).fetchone()
        return row is not None

    def escalate_incident(
        self,
        incident_id: str,
        reason: str,
        *,
        is_simulator: bool = False,
        caller_phone: str | None = None,
        expected_board_generation: int | None = None,
    ) -> dict[str, Any]:
        now = utc_now_iso()
        sim_flag = 1 if is_simulator else 0
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                _, err = self._check_board_and_incident_in_tx(
                    conn,
                    None if incident_id == "GENERAL" else incident_id,
                    is_simulator=is_simulator,
                    caller_phone=None if incident_id == "GENERAL" else caller_phone,
                    expected_board_generation=expected_board_generation,
                )
                if err is not None:
                    conn.rollback()
                    return err
                if incident_id != "GENERAL":
                    conn.execute(
                        "UPDATE incidents SET status = 'ESCALATED', updated_at = ? WHERE incident_id = ? AND is_simulator = ?",
                        (now, incident_id, sim_flag),
                    )
                conn.commit()
            except Exception:
                if conn.in_transaction:
                    conn.rollback()
                raise
        return {"ok": True, "incident_id": incident_id, "status": "ESCALATED", "reason": reason}

    def reset_demo_board(self) -> dict[str, Any]:
        """Reset seeded incidents, field units, and SMS receipts back to clean demo baseline."""
        now = utc_now_iso()
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute("UPDATE board_meta SET generation = generation + 1 WHERE key = 'board'")
                gen_row = conn.execute("SELECT generation FROM board_meta WHERE key = 'board'").fetchone()
                new_gen = int(gen_row[0]) if gen_row else 1
                conn.execute("DELETE FROM incidents")
                conn.execute("DELETE FROM units")
                conn.execute("DELETE FROM sms_receipts")
                conn.execute("UPDATE calls SET incident_id = NULL")
                conn.executemany(
                    """
                    INSERT INTO units (unit_id, unit_type, callsign, sector, lat, lon, status, assigned_incident_id, eta_minutes, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [(*u, now) for u in DEFAULT_UNITS],
                )
                for inc in DEFAULT_INCIDENTS:
                    conn.execute(
                        """
                        INSERT INTO incidents (
                            incident_id, sector, location, hazard_type, severity, status,
                            injuries_reported, report_count, caller_phones_json, details,
                            assigned_unit_id, is_simulator, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
                        """,
                        (
                            inc["incident_id"],
                            inc["sector"],
                            inc["location"],
                            inc["hazard_type"],
                            inc["severity"],
                            inc["status"],
                            inc["injuries_reported"],
                            inc["report_count"],
                            json.dumps(inc["caller_phones"]),
                            inc["details"],
                            inc["assigned_unit_id"],
                            now,
                            now,
                        ),
                    )
                conn.commit()
            except Exception:
                if conn.in_transaction:
                    conn.rollback()
                raise
        return {"ok": True, "units": len(DEFAULT_UNITS), "incidents": len(DEFAULT_INCIDENTS), "generation": new_gen}

    def upsert_call(
        self,
        call_sid: str,
        session_id: str,
        caller_phone: str,
        direction: str = "inbound",
        language: str = "en-US",
        status: str = "ACTIVE",
        is_simulator: bool = False,
    ) -> bool:
        now = utc_now_iso()
        sim_flag = 1 if (is_simulator or call_sid.startswith("SIM-")) else 0
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                existing = conn.execute(
                    "SELECT is_simulator FROM calls WHERE call_sid = ?", (call_sid,)
                ).fetchone()
                if existing is not None and sim_flag == 1 and int(existing["is_simulator"]) == 0:
                    conn.rollback()
                    return False
                conn.execute(
                    """
                    INSERT INTO calls (call_sid, session_id, caller_phone, direction, language, status, is_simulator, started_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(call_sid) DO UPDATE SET
                        session_id = excluded.session_id,
                        status = excluded.status,
                        language = excluded.language
                    """,
                    (call_sid, session_id, caller_phone, direction, language, status, sim_flag, now),
                )
                if sim_flag == 1:
                    conn.execute(
                        """
                        DELETE FROM calls
                        WHERE is_simulator = 1
                          AND call_sid NOT IN (
                              SELECT call_sid FROM calls
                              WHERE is_simulator = 1
                              ORDER BY started_at DESC, call_sid DESC
                              LIMIT 500
                          )
                        """
                    )
                conn.commit()
                return True
            except Exception:
                if conn.in_transaction:
                    conn.rollback()
                raise

    def get_call_status(self, call_sid: str) -> str | None:
        with self._lock, closing(self._connect()) as conn:
            row = conn.execute("SELECT status FROM calls WHERE call_sid = ?", (call_sid,)).fetchone()
        return str(row["status"]) if row else None

    def get_call(self, call_sid: str, include_simulator: bool = False) -> dict[str, Any] | None:
        with self._lock, closing(self._connect()) as conn:
            if include_simulator:
                row = conn.execute(
                    """
                    SELECT call_sid, session_id, caller_phone, direction, language, status,
                           barge_in_count, last_ttft_ms, incident_id, is_simulator, started_at, ended_at
                    FROM calls WHERE call_sid = ?
                    """,
                    (call_sid,),
                ).fetchone()
            else:
                row = conn.execute(
                    """
                    SELECT call_sid, session_id, caller_phone, direction, language, status,
                           barge_in_count, last_ttft_ms, incident_id, is_simulator, started_at, ended_at
                    FROM calls WHERE call_sid = ? AND is_simulator = 0 AND call_sid NOT LIKE 'SIM-%'
                    """,
                    (call_sid,),
                ).fetchone()
        if not row:
            return None
        return {
            "call_sid": str(row["call_sid"]),
            "session_id": str(row["session_id"]),
            "caller_phone": str(row["caller_phone"]),
            "direction": str(row["direction"]),
            "language": str(row["language"]),
            "status": str(row["status"]),
            "barge_in_count": int(row["barge_in_count"]),
            "last_ttft_ms": _safe_finite_float(row["last_ttft_ms"], None),
            "incident_id": row["incident_id"],
            "is_simulator": bool(row["is_simulator"]),
            "started_at": str(row["started_at"]),
            "ended_at": row["ended_at"],
        }

    def update_call_metrics(
        self,
        call_sid: str,
        *,
        language: str | None = None,
        status: str | None = None,
        barge_in_delta: int = 0,
        last_ttft_ms: float | None = None,
        incident_id: str | None = None,
        ended: bool = False,
    ) -> None:
        now = utc_now_iso()
        safe_ttft = _safe_finite_float(last_ttft_ms, None)
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                sets: list[str] = ["barge_in_count = barge_in_count + ?"]
                params: list[Any] = [barge_in_delta]
                if language is not None:
                    sets.append("language = ?")
                    params.append(language)
                if status is not None:
                    sets.append("status = ?")
                    params.append(status)
                if safe_ttft is not None:
                    sets.append("last_ttft_ms = ?")
                    params.append(round(safe_ttft, 1))
                if incident_id is not None:
                    sets.append("incident_id = ?")
                    params.append(incident_id)
                if ended:
                    sets.append("ended_at = ?")
                    params.append(now)
                params.append(call_sid)
                conn.execute(f"UPDATE calls SET {', '.join(sets)} WHERE call_sid = ?", params)
                conn.commit()
            except Exception:
                if conn.in_transaction:
                    conn.rollback()
                raise

    def log_call_event(self, call_sid: str, event_type: str, payload: dict[str, Any]) -> None:
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    "INSERT INTO call_events (call_sid, event_type, payload_json, created_at) VALUES (?, ?, ?, ?)",
                    (call_sid, event_type, json.dumps(payload), utc_now_iso()),
                )
                conn.execute(
                    "DELETE FROM call_events WHERE id NOT IN (SELECT id FROM call_events ORDER BY id DESC LIMIT 2000)"
                )
                conn.commit()
            except Exception:
                if conn.in_transaction:
                    conn.rollback()
                raise

    def store_twiml_handshake(
        self,
        call_sid: str,
        from_phone: str,
        to_phone: str,
        direction: str,
        stir_verstat: str,
        token_hash: str,
        expires_at: int,
    ) -> None:
        now = utc_now_iso()
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO twiml_handshakes
                        (call_sid, from_phone, to_phone, direction, stir_verstat, token_hash, expires_at, consumed, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
                    """,
                    (call_sid, from_phone, to_phone, direction, stir_verstat, token_hash, int(expires_at), now),
                )
                conn.commit()
            except Exception:
                if conn.in_transaction:
                    conn.rollback()
                raise

    def consume_twiml_handshake(self, call_sid: str, token_hash: str, now_ts: int) -> dict[str, Any] | None:
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute("DELETE FROM twiml_handshakes WHERE expires_at < ?", (int(now_ts) - 600,))
                cur = conn.execute(
                    """
                    UPDATE twiml_handshakes
                    SET consumed = 1
                    WHERE call_sid = ? AND token_hash = ? AND consumed = 0 AND expires_at >= ?
                    """,
                    (call_sid, token_hash, int(now_ts)),
                )
                if cur.rowcount != 1:
                    conn.rollback()
                    return None
                row = conn.execute(
                    "SELECT call_sid, from_phone, to_phone, direction, stir_verstat FROM twiml_handshakes WHERE call_sid = ?",
                    (call_sid,),
                ).fetchone()
                conn.commit()
            except Exception:
                if conn.in_transaction:
                    conn.rollback()
                raise
        if not row:
            return None
        return {
            "call_sid": str(row["call_sid"]),
            "from_phone": str(row["from_phone"]),
            "to_phone": str(row["to_phone"]),
            "direction": str(row["direction"]),
            "stir_verstat": str(row["stir_verstat"]),
        }

    def reserve_inbound_call(
        self, call_id: str, from_phone: str, max_daily: int = 120, cooldown_sec: int = 5
    ) -> tuple[bool, str]:
        now_dt = datetime.now(timezone.utc)
        today = now_dt.strftime("%Y-%m-%d")
        now_ts = now_dt.timestamp()
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute("DELETE FROM inbound_calls WHERE date_utc < ?", (today,))
                daily_count = int(
                    conn.execute("SELECT COUNT(*) FROM inbound_calls WHERE date_utc = ?", (today,)).fetchone()[0]
                )
                if daily_count >= max_daily:
                    conn.rollback()
                    return False, "daily_cap"
                if from_phone and cooldown_sec > 0:
                    last_row = conn.execute(
                        "SELECT MAX(created_ts) AS ts FROM inbound_calls WHERE from_phone = ?",
                        (from_phone,),
                    ).fetchone()
                    if last_row and last_row["ts"] is not None and (now_ts - float(last_row["ts"])) < cooldown_sec:
                        conn.rollback()
                        return False, "cooldown"
                conn.execute(
                    "INSERT OR REPLACE INTO inbound_calls (call_id, from_phone, date_utc, created_ts) VALUES (?, ?, ?, ?)",
                    (call_id, from_phone, today, now_ts),
                )
                conn.commit()
            except Exception:
                if conn.in_transaction:
                    conn.rollback()
                raise
        return True, call_id

    def reserve_transfer_slot(
        self, caller_phone: str, max_daily: int = 20, cooldown_sec: int = 60
    ) -> tuple[bool, str]:
        now_dt = datetime.now(timezone.utc)
        today = now_dt.strftime("%Y-%m-%d")
        now_ts = now_dt.timestamp()
        slot_id = f"XFER-{uuid.uuid4().hex[:12]}"
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute("DELETE FROM transfer_slots WHERE date_utc < ?", (today,))
                daily_count = int(
                    conn.execute("SELECT COUNT(*) FROM transfer_slots WHERE date_utc = ?", (today,)).fetchone()[0]
                )
                if daily_count >= max_daily:
                    conn.rollback()
                    return False, "daily_cap"
                if caller_phone and cooldown_sec > 0:
                    last_row = conn.execute(
                        "SELECT MAX(created_ts) AS ts FROM transfer_slots WHERE caller_phone = ?",
                        (caller_phone,),
                    ).fetchone()
                    if last_row and last_row["ts"] is not None and (now_ts - float(last_row["ts"])) < cooldown_sec:
                        conn.rollback()
                        return False, "cooldown"
                conn.execute(
                    "INSERT INTO transfer_slots (transfer_id, caller_phone, date_utc, created_ts) VALUES (?, ?, ?, ?)",
                    (slot_id, caller_phone, today, now_ts),
                )
                conn.commit()
            except Exception:
                if conn.in_transaction:
                    conn.rollback()
                raise
        return True, slot_id

    def record_outbound_call(self, call_sid: str, target_phone: str) -> None:
        now_dt = datetime.now(timezone.utc)
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO outbound_calls (call_sid, target_phone, date_utc, created_ts, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (call_sid, target_phone, now_dt.strftime("%Y-%m-%d"), now_dt.timestamp(), now_dt.isoformat(timespec="seconds")),
                )
                conn.commit()
            except Exception:
                if conn.in_transaction:
                    conn.rollback()
                raise

    def reserve_outbound_slot(self, target_phone: str, max_daily: int, cooldown_sec: int) -> tuple[bool, str]:
        now_dt = datetime.now(timezone.utc)
        today = now_dt.strftime("%Y-%m-%d")
        now_ts = now_dt.timestamp()
        reservation_id = f"PENDING-{uuid.uuid4().hex[:12]}"
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                daily_count = int(
                    conn.execute("SELECT COUNT(*) FROM outbound_calls WHERE date_utc = ?", (today,)).fetchone()[0]
                )
                if daily_count >= max_daily:
                    conn.rollback()
                    return False, "daily_cap"
                last_row = conn.execute(
                    "SELECT MAX(created_ts) AS ts FROM outbound_calls WHERE target_phone = ?",
                    (target_phone,),
                ).fetchone()
                if last_row and last_row["ts"] is not None and (now_ts - float(last_row["ts"])) < cooldown_sec:
                    conn.rollback()
                    return False, "cooldown"
                conn.execute(
                    """
                    INSERT INTO outbound_calls (call_sid, target_phone, date_utc, created_ts, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (reservation_id, target_phone, today, now_ts, now_dt.isoformat(timespec="seconds")),
                )
                conn.commit()
            except Exception:
                if conn.in_transaction:
                    conn.rollback()
                raise
        return True, reservation_id

    def finalize_outbound_slot(self, reservation_id: str, call_sid: str) -> None:
        if not call_sid:
            return
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute("UPDATE outbound_calls SET call_sid = ? WHERE call_sid = ?", (call_sid, reservation_id))
                conn.commit()
            except Exception:
                if conn.in_transaction:
                    conn.rollback()
                raise

    def release_outbound_slot(self, reservation_id: str) -> None:
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute("DELETE FROM outbound_calls WHERE call_sid = ?", (reservation_id,))
                conn.commit()
            except Exception:
                if conn.in_transaction:
                    conn.rollback()
                raise

    def resolve_outbound_target(self, call_sid: str) -> str | None:
        with self._lock, closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT target_phone FROM outbound_calls WHERE call_sid = ?", (call_sid,)
            ).fetchone()
        return str(row["target_phone"]) if row else None

    def count_outbound_today(self) -> int:
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        with self._lock, closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT COUNT(*) FROM outbound_calls WHERE date_utc = ?", (today,)
            ).fetchone()
        return int(row[0])

    def seconds_since_last_outbound(self, target_phone: str) -> float | None:
        now_ts = datetime.now(timezone.utc).timestamp()
        with self._lock, closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT MAX(created_ts) AS ts FROM outbound_calls WHERE target_phone = ?",
                (target_phone,),
            ).fetchone()
        if not row or row["ts"] is None:
            return None
        return max(0.0, now_ts - float(row["ts"]))
