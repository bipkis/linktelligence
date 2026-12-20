"""Receive passive interface counters independently from inventory reports."""
from contextlib import closing
import time
from typing import Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress

from cve_researcher.api import _require_key, require_admin
from cve_researcher.schemas import InterfaceReading, NetworkSample
from .storage import _connect

router = APIRouter(prefix="/telemetry")
DAY = 86400
WINDOWS = {"15m": (900, 1), "1h": (3600, 1), "24h": (DAY, 300),
           "7d": (7 * DAY, 3600), "30d": (30 * DAY, 3600)}


class TelemetryReading(InterfaceReading):
    mac_address: str = Field(default="", pattern=r"^$|^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
    physical: bool = Field(default=False, strict=True)


class TelemetrySample(NetworkSample):
    interfaces: list[TelemetryReading] = Field(min_length=1, max_length=128)


class Report(BaseModel):
    model_config = ConfigDict(extra="forbid")
    machine_id: str = Field(pattern=r"^[a-f0-9]{32}$")
    hostname: str = Field(min_length=1, max_length=255)
    primary_ip: IPvAnyAddress | None = None
    sample: TelemetrySample


def writer(x_api_key: str | None = Header(default=None, alias="X-API-Key")):
    _require_key("TELEMETRY_API_KEY", x_api_key)


def database():
    db = _connect()
    db.executescript("""
        CREATE TABLE IF NOT EXISTS telemetry_hosts(
          id INTEGER PRIMARY KEY, machine TEXT UNIQUE, hostname TEXT, ip TEXT, ts INTEGER, sample TEXT);
        CREATE TABLE IF NOT EXISTS telemetry_rates(
          host INTEGER, name TEXT, ts INTEGER, rx REAL, tx REAL, duration REAL,
          PRIMARY KEY(host,name,ts)) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS telemetry_expiry ON telemetry_rates(ts);
        CREATE TABLE IF NOT EXISTS telemetry_hours(
          host INTEGER, name TEXT, ts INTEGER, rx_total REAL, rx_time REAL, tx_total REAL, tx_time REAL,
          PRIMARY KEY(host,name,ts)) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS telemetry_hour_expiry ON telemetry_hours(ts);
    """)
    return db


def prune(db, now):
    db.execute("DELETE FROM telemetry_rates WHERE ts < ?", (now - DAY,))
    db.execute("DELETE FROM telemetry_hours WHERE ts < ?", (now - 30 * DAY,))
    db.execute("DELETE FROM telemetry_hosts WHERE ts < ?", (now - 30 * DAY,))


@router.post("", dependencies=[Depends(writer)])
def record(report: Report):
    now = int(time.time())
    ts = int(report.sample.observed_at.timestamp())
    if not now - 120 <= ts <= now + 30:
        raise HTTPException(422, "Check telemetry host clock")
    rows = report.sample.interfaces
    if len({r.name for r in rows}) != len(rows):
        raise HTTPException(422, "Duplicate interface")
    ip = str(report.primary_ip) if report.primary_ip else ""
    with closing(database()) as db, db:
        db.execute("BEGIN IMMEDIATE")
        prune(db, now)
        existing = db.execute("SELECT id,ts FROM telemetry_hosts WHERE machine=?",
                              (report.machine_id,)).fetchone()
        if existing and existing["ts"] >= ts:
            return {"accepted": False}
        db.execute("""INSERT INTO telemetry_hosts(machine,hostname,ip,ts,sample) VALUES(?,?,?,?,?)
            ON CONFLICT(machine) DO UPDATE SET hostname=excluded.hostname,ip=excluded.ip,
            ts=excluded.ts,sample=excluded.sample""",
            (report.machine_id, report.hostname, ip, ts, report.sample.model_dump_json()))
        host = db.execute("SELECT id FROM telemetry_hosts WHERE machine=?", (report.machine_id,)).fetchone()[0]
        # Only promote an address already associated with this exact machine.
        if ip:
            db.execute("""UPDATE assets SET primary_ip=? WHERE asset_key IN (
                SELECT m.asset_key FROM asset_aliases m JOIN asset_aliases i USING(asset_key)
                WHERE m.alias_type='machine_id' AND m.alias_value=? AND i.alias_type='ip' AND i.alias_value=?
            )""", (ip, report.machine_id, ip))
        for row in rows:
            rx, tx, duration = row.rx_mbps, row.tx_mbps, row.sample_seconds
            db.execute("INSERT INTO telemetry_rates VALUES(?,?,?,?,?,?)",
                       (host, row.name, ts, rx, tx, duration))
            if duration and (rx is not None or tx is not None):
                db.execute("""INSERT INTO telemetry_hours VALUES(?,?,?,?,?,?,?)
                    ON CONFLICT(host,name,ts) DO UPDATE SET
                    rx_total=rx_total+excluded.rx_total,rx_time=rx_time+excluded.rx_time,
                    tx_total=tx_total+excluded.tx_total,tx_time=tx_time+excluded.tx_time""",
                    (host, row.name, ts // 3600 * 3600, (rx or 0)*duration,
                     duration if rx is not None else 0, (tx or 0)*duration, duration if tx is not None else 0))
    return {"accepted": True}


@router.get("", dependencies=[Depends(require_admin)])
def series(host: int | None = None, interface: str = Query("", max_length=15),
           window: Literal["15m", "1h", "24h", "7d", "30d"] = "1h"):
    now = int(time.time())
    span, step = WINDOWS[window]
    with closing(database()) as db, db:
        prune(db, now)
        hosts = [dict(r) for r in db.execute("SELECT id,hostname,ip,ts FROM telemetry_hosts ORDER BY hostname,id")]
        if not hosts:
            return {"hosts": []}
        if host not in {h["id"] for h in hosts}:
            host, interface = hosts[0]["id"], ""
        sample = TelemetrySample.model_validate_json(
            db.execute("SELECT sample FROM telemetry_hosts WHERE id=?", (host,)).fetchone()[0])
        if interface not in {r.name for r in sample.interfaces}:
            interface = next((r.name for r in sample.interfaces if r.kind != "virtual" and r.state == "up"),
                             sample.interfaces[0].name)
        start = now - span
        if step == 3600:
            points = db.execute("""SELECT ts,rx_total/nullif(rx_time,0) rx,tx_total/nullif(tx_time,0) tx
                FROM telemetry_hours WHERE host=? AND name=? AND ts>=? ORDER BY ts""", (host, interface, start))
        else:
            points = db.execute("""SELECT ts / ? * ? AS bucket,
                sum(rx*duration)/sum(CASE WHEN rx IS NOT NULL THEN duration END) rx,
                sum(tx*duration)/sum(CASE WHEN tx IS NOT NULL THEN duration END) tx
                FROM telemetry_rates WHERE host=? AND name=? AND ts>=? GROUP BY bucket ORDER BY bucket""",
                (step, step, host, interface, start))
        return dict(hosts=hosts, host=host, sample=sample, interface=interface, step=step,
                    start=start, end=now, points=[list(p) for p in points])
