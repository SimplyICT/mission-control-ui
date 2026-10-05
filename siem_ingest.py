"""SIEM — Security Information & Event Management.

Multi-source log ingestion, normalization, storage, and query.
Supports HTTP POST (JSON, syslog, CEF) and syslog UDP receiver.

Architecture:
    HTTP/Syslog → normalize → store → query via /api/siem/*
"""
import json
import logging
import os
import re
import socket
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger("siem")

SIEM_STORE = Path(__file__).parent / "siem_logs.json"
SIEM_CASES = Path(__file__).parent / "siem_cases.json"

# ── Log Schema ──────────────────────────────────────────────────────────────
# Normalized log format:
# {
#   "id": "unique-id",
#   "timestamp": "2026-07-21T12:00:00Z",
#   "source": "firewall|windows|cloud|wazuh|custom",
#   "source_name": "FortiGate-01",
#   "event_type": "connection|auth|process|file|dns",
#   "severity": "info|low|medium|high|critical",
#   "message": "raw log text",
#   "ip_src": "", "ip_dst": "",
#   "port_src": 0, "port_dst": 0,
#   "user": "",
#   "hostname": "",
#   "protocol": "",
#   "action": "allow|deny|block|alert",
#   "raw": {},
# }

# ═══════════════════════════════════════════════════════
#  Storage
# ═══════════════════════════════════════════════════════

def _load() -> list[dict]:
    global _cache, _cache_mtime
    try:
        if SIEM_STORE.exists():
            mtime = SIEM_STORE.stat().st_mtime
            if _cache is not None and _cache_mtime == mtime:
                return _cache
            data = json.loads(SIEM_STORE.read_text(encoding="utf-8"))
            _cache = data
            _cache_mtime = mtime
            return data
    except Exception:
        pass
    return []


def _save(logs: list[dict]):
    global _cache, _cache_mtime
    try:
        import os as _os, tempfile as _tf
        fd, tmp = _tf.mkstemp(dir=str(SIEM_STORE.parent), suffix=".tmp")
        with _os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(logs, f, indent=2, default=str)
        _os.replace(tmp, str(SIEM_STORE))
        _cache = logs
        _cache_mtime = SIEM_STORE.stat().st_mtime
    except Exception as e:
        logger.warning("Failed to save SIEM logs: %s", e)


_cache: list | None = None
_cache_mtime = 0.0
_last_store_time = 0
STORE_CAP = 2000

def _is_junk_event(ev) -> bool:
    """Broken-agent signature: unfilled event struct (Event_? placeholder, empty
    message/timestamp) — flooded the collector ~2/s from multiple Windows agents
    (2026-09-03 supernova fix). Rejected at the store choke point (HTTP + syslog)."""
    if not isinstance(ev, dict):
        return True
    etype = str(ev.get("event_type") or ev.get("type") or ev.get("event") or "").strip()
    msg = str(ev.get("message") or ev.get("msg") or ev.get("log") or "").strip()
    return etype == "Event_?" or (etype == "" and msg == "")

# ── Ingest rate limiting ────────────────────────────────────────────────
# /api/siem/ingest is reachable without a login, so a single misbehaving sender can
# saturate the collector: one Windows host running an unthrottled event-log forwarder
# was opening ~34 connections/second and posting 103-event batches, which starved agent
# registration and made the whole fleet look offline. Limit per source, and count what
# we reject so the next flood is visible instead of silent.
INGEST_MAX_REQ_PER_MIN = int(os.getenv("SOC_INGEST_MAX_REQ_PER_MIN", "60"))
INGEST_MAX_EVENTS_PER_MIN = int(os.getenv("SOC_INGEST_MAX_EVENTS_PER_MIN", "6000"))
INGEST_MAX_BATCH = int(os.getenv("SOC_INGEST_MAX_BATCH", "500"))
_rate: dict = {}
_rate_lock = threading.Lock()
_rate_stats = {"rejected": 0, "top_senders": {}}


def check_ingest_rate(client: str, events: int = 1) -> tuple[bool, str]:
    """Token bucket per source. Returns (allowed, reason). Never raises."""
    try:
        now = time.time()
        key = client or "unknown"
        with _rate_lock:
            bucket = _rate.setdefault(key, {"req": [], "events": [], "warned": 0.0})
            for name in ("req", "events"):
                cutoff = now - 60
                bucket[name] = [t for t in bucket[name] if t > cutoff]
            if len(bucket["req"]) >= INGEST_MAX_REQ_PER_MIN:
                reason = f"request rate {len(bucket['req'])}/min exceeds {INGEST_MAX_REQ_PER_MIN}"
            elif sum(bucket["events"]) + events > INGEST_MAX_EVENTS_PER_MIN:
                reason = f"event rate exceeds {INGEST_MAX_EVENTS_PER_MIN}/min"
            else:
                bucket["req"].append(now)
                bucket["events"].append(events)
                return True, ""
            _rate_stats["rejected"] += 1
            _rate_stats["top_senders"][key] = _rate_stats["top_senders"].get(key, 0) + 1
            if now - bucket["warned"] > 60:            # one line per minute per source
                bucket["warned"] = now
                logger.warning("ingest rate limited from %s: %s (%d rejected so far)",
                               key, reason, _rate_stats["rejected"])
            return False, reason
    except Exception as e:                              # never block ingest on limiter bugs
        logger.warning("ingest rate limiter failed: %s", e)
        return True, ""


def ingest_stats() -> dict:
    with _rate_lock:
        top = sorted(_rate_stats["top_senders"].items(), key=lambda kv: -kv[1])[:5]
    return {"rejected": _rate_stats["rejected"], "top_senders": dict(top),
            "limits": {"requests_per_min": INGEST_MAX_REQ_PER_MIN,
                       "events_per_min": INGEST_MAX_EVENTS_PER_MIN,
                       "max_batch": INGEST_MAX_BATCH}}


def store_logs(new_logs: list[dict]):
    """Merge new logs into store (dedup by id). Rate-limited to once per 3 seconds."""
    import time as _time
    global _last_store_time

    new_logs = [l for l in new_logs if not _is_junk_event(l)]
    if not new_logs:
        return

    existing = _load()
    existing_ids = {e.get("id", "") for e in existing}
    merged = existing[:]
    for log in new_logs:
        lid = log.get("id", "")
        if lid and lid not in existing_ids:
            merged.insert(0, log)
            existing_ids.add(lid)
    if len(merged) > STORE_CAP:
        merged = merged[:STORE_CAP]

    # Only write to disk if enough time has passed or incoming events are large
    now = _time.time()
    if now - _last_store_time > 30 or len(new_logs) > 50:
        _save(merged)
        _last_store_time = now
    else:
        # Return without saving — avoids overwhelming disk
        pass


def query_logs(filters: dict | None = None, limit: int = 200, offset: int = 0) -> tuple[list[dict], int]:
    """Query logs with optional filters. Returns (logs, total_count)."""
    logs = _load()
    total = len(logs)

    if filters:
        for key, value in filters.items():
            if value and key in ("source", "severity", "event_type", "action"):
                logs = [l for l in logs if l.get(key) == value]
            elif value and key == "q":
                q = value.lower()
                logs = [l for l in logs if q in (l.get("message", "") or "").lower() or
                        q in (l.get("source_name", "") or "").lower() or
                        q in (l.get("hostname", "") or "").lower()]
            elif value and key == "since":
                logs = [l for l in logs if (l.get("timestamp") or "") >= value]
            elif value and key == "until":
                logs = [l for l in logs if (l.get("timestamp") or "") <= value]

    return logs[offset:offset+limit], total


# ═══════════════════════════════════════════════════════
#  Ingestion
# ═══════════════════════════════════════════════════════

_counter = 0


def _next_id() -> str:
    global _counter
    _counter += 1
    return f"siem-{int(time.time())}-{_counter}"




def ingest_json(body: dict) -> dict:
    """Ingest a single JSON log event. Returns the normalized log."""
    return _normalize(body, "json")


def ingest_batch(events: list[dict]) -> list[dict]:
    """Ingest a batch of JSON log events."""
    normalized = []
    for ev in events:
        if _is_junk_event(ev):
            continue
        try:
            n = _normalize(ev, "json")
            normalized.append(n)
        except Exception as e:
            logger.warning("Failed to normalize event: %s", e)
    store_logs(normalized)
    return normalized


# ═══════════════════════════════════════════════════════
#  Normalization
# ═══════════════════════════════════════════════════════

def _normalize(event: dict, source_type: str = "json") -> dict:
    """Normalize a raw event into the SIEM schema."""
    ts = event.get("timestamp") or event.get("time") or event.get("@timestamp") or \
         event.get("date") or event.get("datetime") or datetime.now(timezone.utc).isoformat()

    return {
        "id": event.get("id") or _next_id(),
        "timestamp": ts,
        "source": event.get("source") or event.get("logsource") or source_type,
        "source_name": event.get("source_name") or event.get("hostname") or event.get("host") or "",
        "event_type": event.get("event_type") or event.get("type") or event.get("event") or "unknown",
        "severity": event.get("severity") or event.get("level") or event.get("priority") or "info",
        "message": event.get("message") or event.get("msg") or event.get("log") or json.dumps(event),
        "ip_src": event.get("ip_src") or event.get("src_ip") or event.get("source_ip") or "",
        "ip_dst": event.get("ip_dst") or event.get("dst_ip") or event.get("dest_ip") or "",
        "port_src": event.get("port_src") or event.get("src_port") or 0,
        "port_dst": event.get("port_dst") or event.get("dst_port") or 0,
        "user": event.get("user") or event.get("username") or event.get("user_name") or "",
        "hostname": event.get("hostname") or event.get("host") or event.get("computer") or "",
        "protocol": event.get("protocol") or event.get("proto") or "",
        "action": event.get("action") or event.get("result") or event.get("decision") or "",
        "raw": event,
    }


# ═══════════════════════════════════════════════════════
#  Syslog UDP Receiver (background thread)
# ═══════════════════════════════════════════════════════

SYSLOG_PORT = int(os.getenv("SIEM_SYSLOG_PORT", "0"))


def _parse_syslog(line: str) -> dict:
    """Parse a syslog line into a normalized event."""
    # RFC 5424: <PRI>VERSION TIMESTAMP HOSTNAME APP PID MSGID STRUCTURED-DATA MSG
    # Also handle common syslog formats
    line = line.strip()
    if not line:
        return {}

    # Extract priority
    pri_match = re.match(r"<(\d+)>", line)
    pri = int(pri_match.group(1)) if pri_match else 13
    if pri_match:
        line = line[pri_match.end():]

    severity = pri % 8
    sev_map = {0: "emergency", 1: "alert", 2: "critical", 3: "error",
               4: "warning", 5: "notice", 6: "info", 7: "debug"}

    # Extract timestamp and hostname (RFC 3164 format: "TIMESTAMP HOSTNAME APP:")
    ts_match = re.match(r"(\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(\S+):?\s*(.*)", line)
    if ts_match:
        return {
            "id": _next_id(),
            "timestamp": ts_match.group(1),
            "source_name": ts_match.group(2),
            "event_type": ts_match.group(3),
            "message": ts_match.group(4),
            "severity": sev_map.get(severity, "info"),
            "source": "syslog",
            "hostname": ts_match.group(2),
            "raw": {"raw_syslog": line},
        }

    return {
        "id": _next_id(),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "message": line[:500],
        "severity": sev_map.get(severity, "info"),
        "source": "syslog",
        "raw": {"raw_syslog": line},
    }


def _syslog_listener():
    """Background thread that listens for syslog UDP messages."""
    if not SYSLOG_PORT:
        return
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind(("0.0.0.0", SYSLOG_PORT))
        logger.info("Syslog UDP listener started on port %d", SYSLOG_PORT)
        while True:
            try:
                data, addr = sock.recvfrom(65535)
                line = data.decode("utf-8", errors="replace")
                parsed = _parse_syslog(line)
                if parsed:
                    store_logs([parsed])
            except Exception as e:
                logger.warning("Syslog parse error: %s", e)
    except Exception as e:
        logger.warning("Syslog listener failed on port %d: %s", SYSLOG_PORT, e)


def start_syslog_listener():
    """Start the syslog UDP listener in a background thread."""
    if SYSLOG_PORT:
        t = threading.Thread(target=_syslog_listener, daemon=True)
        t.start()
        return True
    return False


# ═══════════════════════════════════════════════════════
#  Summary
# ═══════════════════════════════════════════════════════

def get_summary() -> dict:
    """Get SIEM dashboard summary."""
    _stats = ingest_stats()
    logs = _load()
    total = len(logs)
    by_source = {}
    by_severity = {}
    for log in logs:
        src = log.get("source", "unknown")
        by_source[src] = by_source.get(src, 0) + 1
        sev = log.get("severity", "info")
        by_severity[sev] = by_severity.get(sev, 0) + 1

    return {
        "total_logs": total,
        "by_source": by_source,
        "by_severity": by_severity,
        "syslog_port": SYSLOG_PORT,
        "syslog_active": SYSLOG_PORT > 0,
        # Rejected-flood counters, so a sender hammering ingest is visible on the dashboard
        # instead of only in journalctl (the last flood was invisible from the UI).
        "ingest": _stats,
    }
