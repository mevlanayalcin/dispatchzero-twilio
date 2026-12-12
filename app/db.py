"""SQLite persistence layer for DispatchZero municipal sectors, units, incidents, calls, and SMS."""

from __future__ import annotations

import hashlib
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
from typing import Any, Callable

from app.security import mask_call_sid, mask_phone, validate_call_sid, validate_e164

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
    "injuries_reported, report_count, primary_caller_phone, caller_phones_json, "
    "details, assigned_unit_id, is_simulator, board_generation, created_at, updated_at"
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

VALID_UNIT_TYPES = frozenset(_SIM_CREWS)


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
                    primary_caller_phone TEXT NOT NULL DEFAULT '',
                    caller_phones_json TEXT NOT NULL DEFAULT '[]',
                    details TEXT NOT NULL,
                    assigned_unit_id TEXT,
                    is_simulator INTEGER NOT NULL DEFAULT 0,
                    board_generation INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS incident_reports (
                    report_id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    caller_phone TEXT NOT NULL,
                    location TEXT NOT NULL,
                    details TEXT NOT NULL,
                    is_simulator INTEGER NOT NULL DEFAULT 0,
                    board_generation INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    UNIQUE(incident_id, caller_phone, board_generation)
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
                    board_generation INTEGER NOT NULL DEFAULT 1,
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
                    board_generation INTEGER NOT NULL DEFAULT 1,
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
                    phone_number TEXT NOT NULL,
                    call_sid TEXT NOT NULL,
                    source TEXT NOT NULL,
                    recorded_at TEXT NOT NULL,
                    PRIMARY KEY (phone_number, call_sid)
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

                CREATE TABLE IF NOT EXISTS admitted_call_digests (
                    digest BLOB PRIMARY KEY
                ) WITHOUT ROWID;
                CREATE TABLE IF NOT EXISTS twiml_handshakes (
                    account_sid TEXT NOT NULL DEFAULT '',
                    call_sid TEXT PRIMARY KEY,
                    from_phone TEXT NOT NULL,
                    to_phone TEXT NOT NULL,
                    direction TEXT NOT NULL,
                    stir_verstat TEXT NOT NULL,
                    token_hash TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    consumed INTEGER NOT NULL DEFAULT 0,
                    created_ts REAL NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS transfer_slots (
                    transfer_id TEXT PRIMARY KEY,
                    caller_phone TEXT NOT NULL,
                    date_utc TEXT NOT NULL,
                    created_ts REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS transfer_authorizations (
                    call_sid TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    reason_code TEXT NOT NULL,
                    target_phone TEXT NOT NULL,
                    board_generation INTEGER NOT NULL DEFAULT 1,
                    consumed INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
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
                # A reset may have advanced the legacy board well past generation 1.
                # Only current incidents and simulated receipts can be backfilled.
                legacy_generation = self._current_board_generation_in_tx(conn)
                for alter_stmt in (
                    "ALTER TABLE twiml_handshakes ADD COLUMN account_sid TEXT NOT NULL DEFAULT ''",
                    "ALTER TABLE calls ADD COLUMN is_simulator INTEGER NOT NULL DEFAULT 1",
                    "ALTER TABLE calls ADD COLUMN board_generation INTEGER NOT NULL DEFAULT 1",
                    "ALTER TABLE sms_receipts ADD COLUMN call_sid TEXT NOT NULL DEFAULT ''",
                    "ALTER TABLE sms_receipts ADD COLUMN board_generation INTEGER NOT NULL DEFAULT 1",
                    "ALTER TABLE sms_receipts ADD COLUMN legacy_duplicate INTEGER NOT NULL DEFAULT 0",
                    "ALTER TABLE incidents ADD COLUMN is_simulator INTEGER NOT NULL DEFAULT 0",
                    "ALTER TABLE incidents ADD COLUMN primary_caller_phone TEXT NOT NULL DEFAULT ''",
                    "ALTER TABLE incidents ADD COLUMN board_generation INTEGER NOT NULL DEFAULT 1",
                    "ALTER TABLE twiml_handshakes ADD COLUMN created_ts REAL NOT NULL DEFAULT 0",
                ):
                    try:
                        conn.execute(alter_stmt)
                    except sqlite3.OperationalError as exc:
                        if "duplicate column name" not in str(exc).lower():
                            raise
                    else:
                        if alter_stmt.startswith("ALTER TABLE incidents ADD COLUMN board_generation"):
                            conn.execute("UPDATE incidents SET board_generation = ?", (legacy_generation,))
                        elif alter_stmt.startswith("ALTER TABLE sms_receipts ADD COLUMN board_generation"):
                            conn.execute(
                                "UPDATE sms_receipts SET board_generation = ? WHERE delivery_mode = 'SIMULATED'",
                                (legacy_generation,),
                            )
                # Upgrade legacy single-column sms_opt_ins PK to (phone_number, call_sid) if present
                opt_pks = [r["name"] for r in conn.execute("PRAGMA table_info(sms_opt_ins)").fetchall() if int(r["pk"]) > 0]
                if opt_pks == ["phone_number"]:
                    conn.execute(
                        "CREATE TABLE IF NOT EXISTS sms_opt_ins_v2 (phone_number TEXT NOT NULL, call_sid TEXT NOT NULL, source TEXT NOT NULL, recorded_at TEXT NOT NULL, PRIMARY KEY (phone_number, call_sid))"
                    )
                    conn.execute(
                        "INSERT OR IGNORE INTO sms_opt_ins_v2 (phone_number, call_sid, source, recorded_at) SELECT phone_number, call_sid, source, recorded_at FROM sms_opt_ins"
                    )
                    conn.execute("DROP TABLE sms_opt_ins")
                    conn.execute("ALTER TABLE sms_opt_ins_v2 RENAME TO sms_opt_ins")
                # Only after schema upgrades. Legacy live SIDs may survive solely
                # in the calls or event/audit tables after handshake pruning.
                for old in conn.execute(
                    "SELECT call_sid FROM twiml_handshakes UNION SELECT call_id FROM inbound_calls "
                    "UNION SELECT call_sid FROM calls UNION SELECT call_sid FROM call_events "
                    "UNION SELECT call_sid FROM sms_receipts UNION SELECT call_sid FROM sms_opt_ins "
                    "UNION SELECT call_sid FROM live_sms_slots UNION SELECT call_sid FROM transfer_authorizations "
                    "UNION SELECT transfer_id FROM transfer_slots"
                ):
                    if validate_call_sid(old[0]):
                        conn.execute("INSERT OR IGNORE INTO admitted_call_digests VALUES (?)",
                                     (hashlib.sha256(old[0].strip().encode("utf-8")).digest(),))
                # Old databases can contain duplicate receipts. Retain their audit data
                # while keeping one canonical row for each idempotency key.
                if not conn.execute("SELECT 1 FROM sqlite_master WHERE name='idx_sms_receipts_call_inc_gen'").fetchone():
                    conn.execute("""
                        UPDATE sms_receipts SET legacy_duplicate = 1
                        WHERE call_sid != '' AND rowid NOT IN (
                            SELECT MIN(rowid) FROM sms_receipts GROUP BY call_sid, incident_id, board_generation
                        )
                    """)
                conn.execute(
                    "CREATE UNIQUE INDEX IF NOT EXISTS idx_sms_receipts_call_inc_gen ON sms_receipts(call_sid, incident_id, board_generation) WHERE call_sid != '' AND legacy_duplicate = 0"
                )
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
                        primary_phone = inc["caller_phones"][0] if inc["caller_phones"] else ""
                        conn.execute(
                            """
                            INSERT INTO incidents (
                                incident_id, sector, location, hazard_type, severity, status,
                                injuries_reported, report_count, primary_caller_phone, caller_phones_json, details,
                                assigned_unit_id, is_simulator, board_generation, created_at, updated_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 1, ?, ?)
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
                                primary_phone,
                                json.dumps(inc["caller_phones"]),
                                inc["details"],
                                inc["assigned_unit_id"],
                                now,
                                now,
                            ),
                        )
                        if primary_phone:
                            conn.execute(
                                """
                                INSERT OR IGNORE INTO incident_reports (
                                    report_id, incident_id, caller_phone, location, details, is_simulator, board_generation, created_at
                                ) VALUES (?, ?, ?, ?, ?, 0, 1, ?)
                                """,
                                (f"RPT-{uuid.uuid4().hex[:8].upper()}", inc["incident_id"], primary_phone, inc["location"], inc["details"], now),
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

    def _current_board_generation_in_tx(self, conn: sqlite3.Connection) -> int:
        row = conn.execute("SELECT generation FROM board_meta WHERE key = 'board'").fetchone()
        return int(row[0]) if row else 1

    def _incident_row_to_dict(
        self,
        row: sqlite3.Row,
        *,
        redact_phones: bool = False,
        operator_authorized: bool = True,
    ) -> dict[str, Any]:
        phones = json.loads(row["caller_phones_json"] or "[]")
        item: dict[str, Any] = {
            "incident_id": str(row["incident_id"]),
            "sector": str(row["sector"]),
            "location": str(row["location"]) if operator_authorized else f"{row['sector']} Sector",
            "hazard_type": str(row["hazard_type"]),
            "severity": str(row["severity"]),
            "status": str(row["status"]),
            "injuries_reported": bool(row["injuries_reported"]),
            "report_count": int(row["report_count"]),
            "caller_phones": [mask_phone(p) for p in phones] if redact_phones else phones,
            "assigned_unit_id": row["assigned_unit_id"],
            "is_simulator": bool(row["is_simulator"]),
            "board_generation": int(row["board_generation"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }
        if operator_authorized:
            item["details"] = str(row["details"] or "")[:240]
        return item

    def get_incident(
        self,
        incident_id: str,
        redact_phones: bool = False,
        *,
        is_simulator: bool | None = None,
        expected_board_generation: int | None = None,
    ) -> dict[str, Any] | None:
        with self._lock, closing(self._connect()) as conn:
            cur_gen = self._current_board_generation_in_tx(conn)
            if expected_board_generation is not None and cur_gen != expected_board_generation:
                return None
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
        if not row or (expected_board_generation is not None and int(row["board_generation"]) != expected_board_generation):
            return None
        return self._incident_row_to_dict(row, redact_phones=redact_phones, operator_authorized=True)

    def list_incidents(
        self,
        redact_phones: bool = False,
        *,
        is_simulator: bool | None = None,
        limit: int = 50,
        operator_authorized: bool = True,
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
        return [
            self._incident_row_to_dict(row, redact_phones=redact_phones, operator_authorized=operator_authorized)
            for row in rows
        ]

    def get_board_snapshot(self, *, operator_authorized: bool = False, limit: int = 50) -> dict[str, Any]:
        """Return an atomic single-transaction board snapshot with generation watermark."""
        safe_limit = max(1, min(200, int(limit)))
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN")
            try:
                cur_gen = self._current_board_generation_in_tx(conn)
                inc_rows = conn.execute(
                    f"SELECT {_INCIDENT_COLS} FROM incidents WHERE board_generation = ? ORDER BY updated_at DESC, incident_id DESC LIMIT ?",
                    (cur_gen, safe_limit),
                ).fetchall()
                unit_rows = conn.execute(
                    f"SELECT {_UNIT_COLS} FROM units ORDER BY unit_id ASC"
                ).fetchall()
                call_rows = conn.execute(
                    """
                    SELECT call_sid, session_id, caller_phone, direction, language, status,
                           barge_in_count, last_ttft_ms, incident_id, started_at, ended_at
                    FROM calls ORDER BY started_at DESC LIMIT 20
                    """
                ).fetchall()
                sms_rows = conn.execute(
                    """
                    SELECT receipt_id, incident_id, phone_number, message, delivery_mode, twilio_sid, created_at
                    FROM sms_receipts WHERE board_generation = ? ORDER BY created_at DESC LIMIT 20
                    """,
                    (cur_gen,),
                ).fetchall()
                conn.commit()
            except Exception:
                if conn.in_transaction:
                    conn.rollback()
                raise

        incidents = [
            self._incident_row_to_dict(r, redact_phones=not operator_authorized, operator_authorized=operator_authorized)
            for r in inc_rows
        ]
        units = [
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
            for r in unit_rows
        ]
        calls = [
            {
                "call_sid": mask_call_sid(r["call_sid"]) if not operator_authorized else str(r["call_sid"]),
                "caller_phone": mask_phone(r["caller_phone"]) if not operator_authorized else str(r["caller_phone"]),
                "direction": str(r["direction"]),
                "language": str(r["language"]),
                "status": str(r["status"]),
                "barge_in_count": int(r["barge_in_count"]),
                "last_ttft_ms": _safe_finite_float(r["last_ttft_ms"], None),
                "incident_id": r["incident_id"],
                "started_at": str(r["started_at"]),
                "ended_at": r["ended_at"],
                **({"session_id": str(r["session_id"])} if operator_authorized else {}),
            }
            for r in call_rows
        ]
        receipts: list[dict[str, Any]] = []
        for r in sms_rows:
            item: dict[str, Any] = {
                "receipt_id": str(r["receipt_id"]),
                "incident_id": str(r["incident_id"]),
                "phone_number": mask_phone(r["phone_number"]) if not operator_authorized else str(r["phone_number"]),
                "delivery_mode": str(r["delivery_mode"]),
                "created_at": str(r["created_at"]),
            }
            if operator_authorized:
                item["message"] = str(r["message"] or "")[:240]
                item["twilio_sid"] = r["twilio_sid"]
            receipts.append(item)
        return {
            "generation": cur_gen,
            "incidents": incidents,
            "units": units,
            "calls": calls,
            "receipts": receipts,
        }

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
            cur_gen = self._current_board_generation_in_tx(conn)
            rows = conn.execute(
                f"SELECT {_INCIDENT_COLS} FROM incidents WHERE sector = ? AND status != 'CLOSED' AND is_simulator = ? AND board_generation = ? ORDER BY updated_at DESC LIMIT 20",
                (sector, sim_flag, cur_gen),
            ).fetchall()
            own_reports: dict[str, sqlite3.Row] = {}
            if caller_phone:
                rep_rows = conn.execute(
                    """
                    SELECT incident_id, location, details
                    FROM incident_reports
                    WHERE caller_phone = ? AND is_simulator = ? AND board_generation = ?
                    """,
                    (caller_phone, sim_flag, cur_gen),
                ).fetchall()
                own_reports = {str(r["incident_id"]): r for r in rep_rows}
            units = conn.execute(
                "SELECT unit_id, unit_type, callsign, status, eta_minutes FROM units WHERE status = 'AVAILABLE' OR sector = ?",
                (sector,),
            ).fetchall()
        incidents = []
        for row in rows:
            inc_id = str(row["incident_id"])
            is_owner = bool(caller_phone and str(row["primary_caller_phone"]) == caller_phone)
            own_rep = own_reports.get(inc_id)
            entry: dict[str, Any] = {
                "incident_id": inc_id,
                "sector": str(row["sector"]),
                "hazard_type": str(row["hazard_type"]),
                "severity": str(row["severity"]),
                "status": str(row["status"]),
                "injuries_reported": bool(row["injuries_reported"]),
                "report_count": int(row["report_count"]),
                "assigned_unit_id": row["assigned_unit_id"],
                "is_simulator": bool(row["is_simulator"]),
                "owned_by_caller": is_owner,
                "reported_by_caller": own_rep is not None,
            }
            if own_rep is not None:
                entry["location"] = str(own_rep["location"])
                entry["details"] = str(own_rep["details"] or "")[:240]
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
        expected_board_generation: int | None = None,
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
                cur_gen = self._current_board_generation_in_tx(conn)
                if expected_board_generation is not None and cur_gen != expected_board_generation:
                    conn.rollback()
                    return {"ok": False, "stale_generation": True, "error": "Board was reset; stale report rejected"}

                existing = None
                if sector != "Unknown":
                    existing = conn.execute(
                        f"""
                        SELECT {_INCIDENT_COLS} FROM incidents
                        WHERE sector = ? AND hazard_type = ? AND status != 'CLOSED'
                          AND is_simulator = ? AND board_generation = ?
                        ORDER BY updated_at DESC LIMIT 1
                        """,
                        (sector, norm_hazard, sim_flag, cur_gen),
                    ).fetchone()

                if existing:
                    phones: list[str] = json.loads(existing["caller_phones_json"])
                    existing_rep = (
                        conn.execute(
                            """
                            SELECT report_id FROM incident_reports
                            WHERE incident_id = ? AND caller_phone = ? AND board_generation = ?
                            """,
                            (existing["incident_id"], caller_phone, cur_gen),
                        ).fetchone()
                        if caller_phone
                        else None
                    )
                    is_new_caller = bool(caller_phone and existing_rep is None and caller_phone not in phones)
                    if caller_phone and caller_phone not in phones:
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
                    new_count = int(existing["report_count"]) + (1 if is_new_caller else 0)
                    conn.execute(
                        """
                        UPDATE incidents
                        SET report_count = ?, caller_phones_json = ?, severity = ?,
                            injuries_reported = ?, updated_at = ?
                        WHERE incident_id = ?
                        """,
                        (
                            new_count,
                            json.dumps(phones),
                            merged_sev,
                            merged_injuries,
                            now,
                            existing["incident_id"],
                        ),
                    )
                    if caller_phone:
                        conn.execute(
                            """
                            INSERT INTO incident_reports (
                                report_id, incident_id, caller_phone, location, details,
                                is_simulator, board_generation, created_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                            ON CONFLICT(incident_id, caller_phone, board_generation) DO UPDATE SET
                                location = excluded.location,
                                details = excluded.details
                            """,
                            (
                                f"RPT-{uuid.uuid4().hex[:8].upper()}",
                                existing["incident_id"],
                                caller_phone,
                                location,
                                details[:900],
                                sim_flag,
                                cur_gen,
                                now,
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
                        "owned_by_caller": bool(caller_phone and existing["primary_caller_phone"] == caller_phone),
                        "board_generation": cur_gen,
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
                        injuries_reported, report_count, primary_caller_phone, caller_phones_json, details,
                        assigned_unit_id, is_simulator, board_generation, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, 'OPEN', ?, 1, ?, ?, ?, NULL, ?, ?, ?, ?)
                    """,
                    (
                        incident_id,
                        sector,
                        location,
                        norm_hazard,
                        norm_sev,
                        int(injuries_reported),
                        caller_phone or "",
                        json.dumps([caller_phone] if caller_phone else []),
                        details[:900],
                        sim_flag,
                        cur_gen,
                        now,
                        now,
                    ),
                )
                if caller_phone:
                    conn.execute(
                        """
                        INSERT INTO incident_reports (
                            report_id, incident_id, caller_phone, location, details,
                            is_simulator, board_generation, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            f"RPT-{uuid.uuid4().hex[:8].upper()}",
                            incident_id,
                            caller_phone,
                            location,
                            details[:900],
                            sim_flag,
                            cur_gen,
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
                    "owned_by_caller": True,
                    "board_generation": cur_gen,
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
        allow_reporter: bool = False,
    ) -> bool:
        if not caller_phone:
            return False
        sim_flag = 1 if is_simulator else 0
        with self._lock, closing(self._connect()) as conn:
            cur_gen = self._current_board_generation_in_tx(conn)
            row = conn.execute(
                "SELECT primary_caller_phone, is_simulator, board_generation FROM incidents WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
            if not row or int(row["is_simulator"]) != sim_flag or int(row["board_generation"]) != cur_gen:
                return False
            if str(row["primary_caller_phone"]) == caller_phone:
                return True
            if not allow_reporter:
                return False
            rep = conn.execute(
                """
                SELECT 1 FROM incident_reports
                WHERE incident_id = ? AND caller_phone = ? AND is_simulator = ? AND board_generation = ?
                LIMIT 1
                """,
                (incident_id, caller_phone, sim_flag, cur_gen),
            ).fetchone()
            return rep is not None

    def _check_board_and_incident_in_tx(
        self,
        conn: sqlite3.Connection,
        incident_id: str | None,
        *,
        is_simulator: bool,
        caller_phone: str | None = None,
        expected_board_generation: int | None = None,
        require_primary_owner: bool = True,
    ) -> tuple[sqlite3.Row | None, dict[str, Any] | None]:
        """Verify board generation and optional caller/reporter ownership inside an open BEGIN IMMEDIATE transaction."""
        cur_gen = self._current_board_generation_in_tx(conn)
        if expected_board_generation is not None and cur_gen != expected_board_generation:
            return None, {"ok": False, "stale_generation": True, "error": "Board was reset; stale mutation rejected"}
        if incident_id is None:
            return None, None
        sim_flag = 1 if is_simulator else 0
        inc = conn.execute(
            f"SELECT {_INCIDENT_COLS} FROM incidents WHERE incident_id = ?", (incident_id,)
        ).fetchone()
        if not inc or int(inc["is_simulator"]) != sim_flag or int(inc["board_generation"]) != cur_gen:
            return None, {"ok": False, "error": f"Unknown incident_id {incident_id}"}
        if caller_phone is not None:
            if not caller_phone:
                return None, {"ok": False, "error": "Incident does not belong to this caller"}
            if str(inc["primary_caller_phone"]) != caller_phone:
                if require_primary_owner:
                    return None, {"ok": False, "error": "Incident does not belong to this caller"}
                rep = conn.execute(
                    """
                    SELECT 1 FROM incident_reports
                    WHERE incident_id = ? AND caller_phone = ? AND is_simulator = ? AND board_generation = ?
                    LIMIT 1
                    """,
                    (incident_id, caller_phone, sim_flag, cur_gen),
                ).fetchone()
                if rep is None:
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
        req_type = unit_type.strip().lower() if isinstance(unit_type, str) else ""
        if req_type not in VALID_UNIT_TYPES:
            return {"ok": False, "error": "Unsupported crew type"}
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
                    stale_rows = conn.execute(
                        "SELECT unit_id, assigned_incident_id FROM units WHERE status = 'DISPATCHED' AND updated_at < ?",
                        (cutoff_iso,),
                    ).fetchall()
                    if stale_rows:
                        stale_unit_ids = [str(r["unit_id"]) for r in stale_rows]
                        placeholders = ",".join("?" * len(stale_unit_ids))
                        conn.execute(
                            f"""
                            UPDATE units
                            SET status = 'AVAILABLE', assigned_incident_id = NULL, eta_minutes = NULL, updated_at = ?
                            WHERE unit_id IN ({placeholders})
                            """,
                            (now, *stale_unit_ids),
                        )
                        conn.execute(
                            f"""
                            UPDATE incidents
                            SET assigned_unit_id = NULL,
                                status = CASE WHEN status = 'DISPATCHED' THEN 'OPEN' ELSE status END,
                                updated_at = ?
                            WHERE assigned_unit_id IN ({placeholders})
                            """,
                            (now, *stale_unit_ids),
                        )
                        inc = conn.execute(
                            f"SELECT {_INCIDENT_COLS} FROM incidents WHERE incident_id = ?", (incident_id,)
                        ).fetchone()
                        assert inc is not None

                if is_simulator:
                    target_xy = SECTORS.get(inc["sector"], SECTORS["Midtown"])["coords"]
                    sim_unit_id, sim_callsign = _SIM_CREWS[req_type]
                    eta = max(2, min(14, round((((50 - target_xy[0]) ** 2 + (50 - target_xy[1]) ** 2) ** 0.5) / 7.5) + 2))
                    if inc["assigned_unit_id"]:
                        conn.rollback()
                        assigned = next(
                            ({"unit_type": kind, "callsign": name}
                             for kind, (unit, name) in _SIM_CREWS.items() if unit == inc["assigned_unit_id"]),
                            {},
                        )
                        return {
                            "ok": True,
                            "already_dispatched": True,
                            "simulated": True,
                            "incident_id": incident_id,
                            "unit_id": inc["assigned_unit_id"],
                            **assigned,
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
                        f"SELECT {_UNIT_COLS} FROM units WHERE unit_id = ? AND status = 'DISPATCHED' AND assigned_incident_id = ?",
                        (inc["assigned_unit_id"], incident_id),
                    ).fetchone()
                    if unit:
                        conn.commit()
                        return {
                            "ok": True,
                            "already_dispatched": True,
                            "incident_id": incident_id,
                            "unit_id": unit["unit_id"],
                            "callsign": unit["callsign"],
                            "unit_type": unit["unit_type"],
                            "eta_minutes": unit["eta_minutes"] or 5,
                        }
                    # Clear dangling unit reference before reassigning
                    conn.execute(
                        "UPDATE incidents SET assigned_unit_id = NULL, status = CASE WHEN status = 'DISPATCHED' THEN 'OPEN' ELSE status END, updated_at = ? WHERE incident_id = ?",
                        (now, incident_id),
                    )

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

    def sms_outcome(self, call_sid: str, incident_id: str, *, expected_board_generation: int | None = None) -> dict[str, Any] | None:
        """Return the original outcome without exposing the message or provider ID."""
        if not call_sid:
            return None
        with self._lock, closing(self._connect()) as conn:
            generation = expected_board_generation if expected_board_generation is not None else self._current_board_generation_in_tx(conn)
            return self._prior_sms(conn, call_sid, incident_id, generation)

    @staticmethod
    def _prior_sms(conn: sqlite3.Connection, call_sid: str, incident_id: str, generation: int) -> dict[str, Any] | None:
        row = conn.execute(
                "SELECT receipt_id, delivery_mode FROM sms_receipts WHERE call_sid = ? AND incident_id = ? "
                "AND board_generation = ? AND legacy_duplicate = 0 LIMIT 1", (call_sid, incident_id, generation),
            ).fetchone()
        if row is None:
            return None
        return {"ok": False, "duplicate": True, "receipt_id": row["receipt_id"], "incident_id": incident_id,
                "delivery_mode": row["delivery_mode"], "error": "Prior outcome recorded. No new SMS requested."}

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
        caller_attested: bool = False,
    ) -> tuple[bool, str]:
        now_dt = datetime.now(timezone.utc)
        today = now_dt.strftime("%Y-%m-%d")
        now_ts = now_dt.timestamp()
        reservation_id = f"SMSRES-{uuid.uuid4().hex[:12]}"
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                cur_gen = self._current_board_generation_in_tx(conn)
                if caller_phone is not None or expected_board_generation is not None:
                    _, err = self._check_board_and_incident_in_tx(
                        conn,
                        incident_id if caller_phone is not None else None,
                        is_simulator=is_simulator,
                        caller_phone=caller_phone,
                        expected_board_generation=expected_board_generation,
                        require_primary_owner=False,
                    )
                    if err is not None:
                        conn.rollback()
                        return False, ("stale_board_generation" if err.get("stale_generation") else "ownership_mismatch")
                if not caller_attested or is_simulator or caller_phone != phone_number:
                    conn.rollback()
                    return False, "unattested_caller"
                if not call_sid:
                    conn.rollback()
                    return False, "missing_call_sid"
                opt_row = conn.execute(
                    """
                    SELECT source FROM sms_opt_ins
                    WHERE phone_number = ? AND call_sid = ?
                      AND source IN ('dtmf_2_caller_opt_in', 'outbound_operator_sms_consent', 'outbound_explicit_sms_consent')
                    LIMIT 1
                    """,
                    (phone_number, call_sid),
                ).fetchone()
                if opt_row is None:
                    conn.rollback()
                    return False, "missing_call_opt_in"
                dup_receipt = conn.execute(
                    "SELECT 1 FROM sms_receipts WHERE call_sid = ? AND incident_id = ? AND board_generation = ? LIMIT 1",
                    (call_sid, incident_id, cur_gen),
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
        *,
        expected_board_generation: int | None = None,
        keep_audit_on_stale: bool = False,
    ) -> dict[str, Any]:
        receipt_id = f"SMS-{uuid.uuid4().hex[:8].upper()}"
        now = utc_now_iso()
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                cur_gen = self._current_board_generation_in_tx(conn)
                if expected_board_generation is not None and cur_gen != expected_board_generation:
                    if not keep_audit_on_stale:
                        conn.rollback()
                        return {"ok": False, "stale_generation": True, "error": "Board was reset; stale SMS receipt rejected"}
                    target_gen = int(expected_board_generation)
                else:
                    target_gen = cur_gen
                try:
                    conn.execute(
                        """
                        INSERT INTO sms_receipts (receipt_id, incident_id, call_sid, phone_number, message, delivery_mode, twilio_sid, board_generation, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (receipt_id, incident_id, call_sid, phone_number, message, delivery_mode, twilio_sid, target_gen, now),
                    )
                except sqlite3.IntegrityError:
                    conn.rollback()
                    return self._prior_sms(conn, call_sid, incident_id, target_gen) or {
                        "ok": False, "error": "Unable to record SMS outcome"}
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
        ok = not (delivery_mode.startswith("FAILED_") or delivery_mode.startswith("UNKNOWN_"))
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

    def has_sms_opt_in(self, phone_number: str, call_sid: str | None = None) -> bool:
        if not phone_number:
            return False
        with self._lock, closing(self._connect()) as conn:
            if call_sid is not None:
                row = conn.execute(
                    """
                    SELECT 1 FROM sms_opt_ins
                    WHERE phone_number = ? AND call_sid = ?
                      AND source IN ('dtmf_2_caller_opt_in', 'outbound_operator_sms_consent', 'outbound_explicit_sms_consent')
                    LIMIT 1
                    """,
                    (phone_number, call_sid),
                ).fetchone()
            else:
                row = conn.execute(
                    """
                    SELECT 1 FROM sms_opt_ins
                    WHERE phone_number = ?
                      AND source IN ('dtmf_2_caller_opt_in', 'outbound_operator_sms_consent', 'outbound_explicit_sms_consent')
                    LIMIT 1
                    """,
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
        """Reset seeded incidents, field units, and simulated receipts back to clean demo baseline."""
        now = utc_now_iso()
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute("UPDATE board_meta SET generation = generation + 1 WHERE key = 'board'")
                gen_row = conn.execute("SELECT generation FROM board_meta WHERE key = 'board'").fetchone()
                new_gen = int(gen_row[0]) if gen_row else 1
                conn.execute("DELETE FROM incidents")
                conn.execute("DELETE FROM incident_reports")
                conn.execute("DELETE FROM units")
                conn.execute("DELETE FROM sms_receipts WHERE delivery_mode = 'SIMULATED'")
                conn.execute("DELETE FROM transfer_authorizations WHERE consumed = 0")
                conn.execute("UPDATE calls SET incident_id = NULL")
                conn.executemany(
                    """
                    INSERT INTO units (unit_id, unit_type, callsign, sector, lat, lon, status, assigned_incident_id, eta_minutes, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [(*u, now) for u in DEFAULT_UNITS],
                )
                for inc in DEFAULT_INCIDENTS:
                    primary_phone = inc["caller_phones"][0] if inc["caller_phones"] else ""
                    conn.execute(
                        """
                        INSERT INTO incidents (
                            incident_id, sector, location, hazard_type, severity, status,
                            injuries_reported, report_count, primary_caller_phone, caller_phones_json, details,
                            assigned_unit_id, is_simulator, board_generation, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)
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
                            primary_phone,
                            json.dumps(inc["caller_phones"]),
                            inc["details"],
                            inc["assigned_unit_id"],
                            new_gen,
                            now,
                            now,
                        ),
                    )
                    if primary_phone:
                        conn.execute(
                            """
                            INSERT OR IGNORE INTO incident_reports (
                                report_id, incident_id, caller_phone, location, details,
                                is_simulator, board_generation, created_at
                            ) VALUES (?, ?, ?, ?, ?, 0, ?, ?)
                            """,
                            (
                                f"RPT-{uuid.uuid4().hex[:8].upper()}",
                                inc["incident_id"],
                                primary_phone,
                                inc["location"],
                                inc["details"],
                                new_gen,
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
                cur_gen = self._current_board_generation_in_tx(conn)
                existing = conn.execute(
                    "SELECT is_simulator FROM calls WHERE call_sid = ?", (call_sid,)
                ).fetchone()
                if existing is not None and sim_flag == 1 and int(existing["is_simulator"]) == 0:
                    conn.rollback()
                    return False
                conn.execute(
                    """
                    INSERT INTO calls (call_sid, session_id, caller_phone, direction, language, status, is_simulator, board_generation, started_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(call_sid) DO UPDATE SET
                        session_id = excluded.session_id,
                        status = excluded.status,
                        language = excluded.language
                    """,
                    (call_sid, session_id, caller_phone, direction, language, status, sim_flag, cur_gen, now),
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
                           barge_in_count, last_ttft_ms, incident_id, is_simulator, board_generation, started_at, ended_at
                    FROM calls WHERE call_sid = ?
                    """,
                    (call_sid,),
                ).fetchone()
            else:
                row = conn.execute(
                    """
                    SELECT call_sid, session_id, caller_phone, direction, language, status,
                           barge_in_count, last_ttft_ms, incident_id, is_simulator, board_generation, started_at, ended_at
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
            "board_generation": int(row["board_generation"]),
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
        expected_board_generation: int | None = None,
        turn_is_current: Callable[[], bool] | None = None,
    ) -> bool:
        now = utc_now_iso()
        safe_ttft = _safe_finite_float(last_ttft_ms, None)
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                cur_gen = self._current_board_generation_in_tx(conn)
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
                    gen_ok = expected_board_generation is None or cur_gen == expected_board_generation
                    inc_row = conn.execute(
                        "SELECT 1 FROM incidents WHERE incident_id = ? AND board_generation = ?",
                        (incident_id, cur_gen),
                    ).fetchone()
                    call_row = conn.execute(
                        "SELECT board_generation FROM calls WHERE call_sid = ?",
                        (call_sid,),
                    ).fetchone()
                    # Check the turn after obtaining the SQLite writer lock. A queued
                    # worker from a cancelled turn must never overwrite a newer link.
                    if (not gen_ok or inc_row is None or call_row is None
                            or int(call_row["board_generation"]) != cur_gen
                            or (turn_is_current is not None and not turn_is_current())):
                        conn.rollback()
                        return False
                    sets.append("incident_id = ?")
                    params.append(incident_id)
                if ended:
                    sets.append("ended_at = ?")
                    params.append(now)
                params.append(call_sid)
                changed = conn.execute(f"UPDATE calls SET {', '.join(sets)} WHERE call_sid = ?", params)
                conn.commit()
                return changed.rowcount == 1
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

    def admit_and_issue_twiml_handshake(
        self,
        call_sid: str,
        from_phone: str,
        to_phone: str,
        direction: str,
        stir_verstat: str,
        token_hash: str,
        expires_at: int,
        now_ts: int,
        *,
        service_phone: str = "", account_sid: str = "",
        max_daily: int = 120,
        cooldown_sec: int = 5,
        replay_horizon_sec: int = 86400,
    ) -> tuple[bool, str, int]:
        """Atomically admit an inbound/outbound TwiML CallSid and issue or reuse an unconsumed setup handshake."""
        if not validate_call_sid(call_sid):
            return False, "invalid_sid", 0
        now_dt = datetime.fromtimestamp(float(now_ts), tz=timezone.utc)
        today = now_dt.strftime("%Y-%m-%d")
        now_iso = now_dt.isoformat(timespec="seconds")
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    "DELETE FROM twiml_handshakes WHERE created_ts > 0 AND created_ts < ?",
                    (float(now_ts) - float(replay_horizon_sec),),
                )
                existing = conn.execute(
                    "SELECT expires_at, consumed, from_phone, to_phone, direction, stir_verstat, account_sid FROM twiml_handshakes WHERE call_sid = ?",
                    (call_sid,),
                ).fetchone()
                if existing is not None:
                    if tuple(existing[2:]) != (from_phone, to_phone, direction, stir_verstat, account_sid):
                        conn.rollback()
                        return False, "binding_changed", 0
                    if int(existing["consumed"]) != 0:
                        conn.rollback()
                        return False, "already_consumed", 0
                    stored_exp = int(existing["expires_at"])
                    if stored_exp >= int(now_ts):
                        conn.commit()
                        return True, "reused", stored_exp
                    conn.rollback()
                    return False, "expired", 0

                conn.execute("DELETE FROM inbound_calls WHERE date_utc < ?", (today,))
                daily_count = int(
                    conn.execute("SELECT COUNT(*) FROM inbound_calls WHERE date_utc = ?", (today,)).fetchone()[0]
                )
                if daily_count >= max_daily:
                    conn.rollback()
                    return False, "daily_cap", 0
                is_inbound = direction.lower().startswith("inbound") and (not service_phone or from_phone != service_phone)
                if is_inbound and from_phone and cooldown_sec > 0:
                    last_row = conn.execute(
                        "SELECT MAX(created_ts) AS ts FROM inbound_calls WHERE from_phone = ?",
                        (from_phone,),
                    ).fetchone()
                    if last_row and last_row["ts"] is not None and (float(now_ts) - float(last_row["ts"])) < cooldown_sec:
                        conn.rollback()
                        return False, "cooldown", 0
                if not conn.execute(
                    "INSERT OR IGNORE INTO admitted_call_digests VALUES (?)",
                    (hashlib.sha256(call_sid.encode("utf-8")).digest(),),
                ).rowcount:
                    conn.rollback()
                    return False, "already_admitted", 0
                conn.execute(
                    "INSERT INTO inbound_calls (call_id, from_phone, date_utc, created_ts) VALUES (?, ?, ?, ?)",
                    (call_sid, from_phone, today, float(now_ts)),
                )
                conn.execute(
                    """
                    INSERT INTO twiml_handshakes
                        (call_sid, from_phone, to_phone, direction, stir_verstat, token_hash, expires_at, consumed, created_ts, created_at, account_sid)
                    VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)
                    """,
                    (call_sid, from_phone, to_phone, direction, stir_verstat, token_hash, int(expires_at), float(now_ts), now_iso, account_sid),
                )
                conn.commit()
                return True, "created", int(expires_at)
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
        expires_at: int, *, account_sid: str = "",
    ) -> None:
        self.admit_and_issue_twiml_handshake(
            call_sid, from_phone, to_phone, direction, stir_verstat, token_hash, expires_at, int(time.time()),
            max_daily=1_000_000, cooldown_sec=0, account_sid=account_sid,
        )

    def consume_twiml_handshake(self, call_sid: str, token_hash: str, now_ts: int) -> dict[str, Any] | None:
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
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
                    "SELECT call_sid, from_phone, to_phone, direction, stir_verstat, account_sid FROM twiml_handshakes WHERE call_sid = ?",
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
            "account_sid": str(row["account_sid"]),
        }

    def grant_transfer_authorization(
        self, call_sid: str, incident_id: str, reason_code: str, target_phone: str, *,
        expected_board_generation: int | None = None, max_daily: int = 20, cooldown_sec: int = 60,
    ) -> bool:
        """Reserve capacity and commit the exact handoff in one write transaction."""
        if not validate_call_sid(call_sid) or not validate_e164(target_phone):
            return False
        if reason_code not in {"supervisor-escalation", "dtmf-supervisor-handoff"}:
            return False
        now = datetime.now(timezone.utc)
        today, ts = now.date().isoformat(), now.timestamp()
        with self._lock, closing(self._connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            generation = self._current_board_generation_in_tx(conn)
            if expected_board_generation is not None and generation != expected_board_generation:
                return False
            call = conn.execute(
                """SELECT caller_phone, incident_id FROM calls
                   WHERE call_sid = ? AND is_simulator = 0 AND board_generation = ?
                     AND status = 'ACTIVE' AND ended_at IS NULL
                     AND NOT EXISTS (SELECT 1 FROM transfer_authorizations WHERE call_sid = ?)""",
                (call_sid, generation, call_sid),
            ).fetchone()
            if not call or (call["incident_id"] or "GENERAL") != incident_id:
                return False
            if incident_id != "GENERAL" and not conn.execute(
                "SELECT 1 FROM incidents WHERE incident_id = ? AND board_generation = ? AND is_simulator = 0",
                (incident_id, generation),
            ).fetchone():
                return False
            conn.execute("DELETE FROM transfer_slots WHERE date_utc < ? AND created_ts <= ?", (today, ts - max(86400, cooldown_sec)))
            count = conn.execute("SELECT COUNT(*) FROM transfer_slots WHERE date_utc = ?", (today,)).fetchone()[0]
            if count >= max_daily or conn.execute(
                "SELECT 1 FROM transfer_slots WHERE caller_phone = ? AND created_ts > ?",
                (call["caller_phone"], ts - cooldown_sec),
            ).fetchone():
                return False
            conn.execute(
                "INSERT INTO transfer_slots (transfer_id, caller_phone, date_utc, created_ts) VALUES (?, ?, ?, ?)",
                (call_sid, call["caller_phone"], today, ts),
            )
            conn.execute(
                """INSERT INTO transfer_authorizations
                   (call_sid, incident_id, reason_code, target_phone, board_generation, created_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (call_sid, incident_id, reason_code, target_phone, generation, now.isoformat()),
            )
            conn.execute("UPDATE calls SET status = 'HANDED_OFF', ended_at = ? WHERE call_sid = ?",
                         (now.isoformat(), call_sid))
            return True

    def consume_transfer_authorization(
        self, call_sid: str, reason_code: str, incident_id: str, target_phone: str,
    ) -> bool:
        """Only the first matching callback for a committed handoff may dial."""
        with self._lock, closing(self._connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            changed = conn.execute(
                """UPDATE transfer_authorizations AS a SET consumed = 1
                   WHERE a.call_sid = ? AND a.reason_code = ? AND a.incident_id = ?
                     AND a.target_phone = ? AND a.consumed = 0 AND a.board_generation = ?
                     AND EXISTS (SELECT 1 FROM transfer_slots WHERE transfer_id = a.call_sid)
                     AND EXISTS (
                         SELECT 1 FROM calls c WHERE c.call_sid = a.call_sid
                           AND c.status = 'HANDED_OFF' AND c.is_simulator = 0
                           AND c.board_generation = a.board_generation
                           AND COALESCE(c.incident_id, 'GENERAL') = a.incident_id
                     )""",
                (call_sid, reason_code, incident_id or "GENERAL", target_phone,
                 self._current_board_generation_in_tx(conn)),
            )
            return changed.rowcount == 1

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
