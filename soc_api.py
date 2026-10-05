"""SOC API — route layer for the Wazuh SOC SPA.

Wires the existing (previously route-less) SOC domain modules into the
REST/WebSocket surface the React SPA expects:

  agents      : agent_telemetry.json (existing) + WS command outbox (soc_store)
  SIEM        : siem_ingest  (siem_logs.json)
  ITDR        : itdr_poller + itdr_detections (itdr_events.json / itdr_cases.json)
  EDR         : edr_actions  (SSH) + WS agent channel
  FIM         : fim_store    (fim_config.json / fim_events.json)
  VULN        : vuln_store   (cve_cache.json / vuln_results.json)
  Rules       : rule_engine  (custom_rules.json)
  Queue       : soc_queue    (soc_queue.json / soc_queue_notes.json)
  Threat intel: threat_intel (otx/cache)
  MITRE       : mitre_mapping
  Compliance  : compliance_mapping
  Playbooks   : playbook_engine
  Reports     : report_generator
  Settings    : settings_store
  Platform    : platform_core
  Autopilot   : ai_resolver / ai_cases.json (mirrors app.py /wazuh-api/autopilot/*)

Registered from app.py via include_router(). Auth: app.py middleware gates
/api/* except the public agent/SIEM-ingest paths.
"""

import concurrent.futures
import asyncio
import base64
import hashlib
import hmac
import json
import logging
import os
import re
import socket
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests
from fastapi import APIRouter, Request, WebSocket, WebSocketDisconnect
from pydantic import BaseModel
from fastapi.responses import HTMLResponse, JSONResponse, Response, StreamingResponse

import soc_queue
import rule_engine
import siem_ingest
import itdr_poller
import itdr_detections
import fim_store
import vuln_store
import threat_intel
import mitre_mapping
import compliance_mapping
import report_generator
import playbook_engine
import settings_store
import platform_core
import skills_lib

from soc_store import (
    enqueue_command, pending_commands, command_result,
    get_command, latest_commands, rules_get,
    record_response, list_responses, get_response_by_cmd, set_response_meta,
)

BASE_DIR = Path(__file__).resolve().parent
logger = logging.getLogger("soc_api")

router = APIRouter(tags=["soc-api"])

AGENT_TELEMETRY_FILE = BASE_DIR / "agent_telemetry.json"
AGENT_SOURCE_FILE = BASE_DIR / "agent_unified.py"
AGENT_EXE_FILE = BASE_DIR / "SOCAgent.exe"
AGENT_EXE_META = BASE_DIR / "SOCAgent.exe.meta.json"

# The published agent version is whatever agent_unified.py declares — bump the
# agent file and the server follows. No second constant to keep in sync.
_agent_meta_cache: dict = {}


def agent_meta() -> dict:
    """Version + sha256 of the agent script we publish (cached by file mtime)."""
    try:
        st = AGENT_SOURCE_FILE.stat()
    except OSError:
        return {"version": "0.0.0", "sha256": "", "bytes": 0}
    if _agent_meta_cache.get("mtime") != st.st_mtime:
        raw = AGENT_SOURCE_FILE.read_bytes()
        m = re.search(rb'^AGENT_VERSION\s*=\s*"([^"]+)"', raw, re.M)
        _agent_meta_cache.update({
            "mtime": st.st_mtime,
            "version": m.group(1).decode() if m else "0.0.0",
            "sha256": hashlib.sha256(raw).hexdigest(),
            "bytes": len(raw),
        })
    return {"version": _agent_meta_cache["version"],
            "sha256": _agent_meta_cache["sha256"],
            "bytes": _agent_meta_cache["bytes"]}


def exe_meta() -> dict:
    """Version + sha256 of the packaged Windows agent (PyInstaller build).

    Falls back to the script's version when no sidecar exists, so an exe uploaded
    by an older build script still compares sensibly.
    """
    if not AGENT_EXE_FILE.exists():
        return {"version": "", "sha256": "", "bytes": 0}
    try:
        st = AGENT_EXE_FILE.stat()
    except OSError:
        return {"version": "", "sha256": "", "bytes": 0}
    if _agent_meta_cache.get("exe_mtime") != st.st_mtime:
        side: dict = {}
        try:
            side = json.loads(AGENT_EXE_META.read_text())
        except Exception:
            side = {}
        _agent_meta_cache.update({
            "exe_mtime": st.st_mtime,
            "exe_version": side.get("version") or agent_meta()["version"],
            "exe_sha256": side.get("sha256") or hashlib.sha256(AGENT_EXE_FILE.read_bytes()).hexdigest(),
            "exe_bytes": st.st_size,
        })
    return {"version": _agent_meta_cache["exe_version"],
            "sha256": _agent_meta_cache["exe_sha256"],
            "bytes": _agent_meta_cache["exe_bytes"]}


def agent_build_kind(sysinfo: dict) -> str:
    """'exe' for a frozen (PyInstaller) agent, else 'script'."""
    build = str((sysinfo or {}).get("build", "")).lower()
    return "exe" if build in ("exe", "frozen") else "script"


def published_meta(kind: str = "script") -> dict:
    """What we publish for that agent kind (exe falls back to the script)."""
    if kind == "exe":
        meta = exe_meta()
        if meta["version"] and meta["sha256"]:
            return meta
    return agent_meta()


def download_path(kind: str, platform_name: str = "windows") -> str:
    return "/api/agent/download/exe" if kind == "exe" else f"/api/agent/download/agent?platform={platform_name}"


def _version_tuple(v) -> tuple:
    return tuple(int(n) for n in re.findall(r"\d+", str(v or ""))[:3]) or (0,)


def needs_update(agent_version, kind: str = "script") -> bool:
    """True when the agent reports an older version than the one we publish."""
    return _version_tuple(agent_version) < _version_tuple(published_meta(kind)["version"])


def update_state_for(info: dict) -> str:
    """UI state for an agent's update: '' | 'updating' | 'updated' | 'failed'.

    A current agent is never 'updating' — a request goes stale the moment the
    agent reports the published version — and an old request is not shown at all,
    so a no-op push cannot leave the row spinning forever.
    """
    system = (info.get("data") or {}).get("system") or {}
    kind = agent_build_kind(system)
    ver = system.get("agent_version")
    last = info.get("update") or {}
    req = str(info.get("update_requested_at") or "")
    reported = str(last.get("at") or "")
    if req and req > reported:
        if not needs_update(ver, kind):
            return ""
        try:
            age = (datetime.now(timezone.utc)
                   - datetime.fromisoformat(req.replace("Z", "+00:00"))).total_seconds()
        except Exception:
            age = 0
        return "updating" if age < 1800 else ""
    age_of_report = 1e9
    if reported:
        try:
            age_of_report = (datetime.now(timezone.utc)
                             - datetime.fromisoformat(reported.replace("Z", "+00:00"))).total_seconds()
        except Exception:
            pass
    if last.get("success") is True:
        # "updated" is a confirmation, not a permanent label.
        return "updated" if (not needs_update(ver, kind) and age_of_report < 7200) else ""
    if last.get("success") is False and age_of_report < 86400:
        return "failed"
    return ""


def _ws_base_url(ws) -> str:
    """http(s)://host the agent actually reached us on (mesh, LAN or public)."""
    host = ws.headers.get("host") or ws.headers.get("x-forwarded-host") or ""
    if not host:
        return ""
    scheme = "https" if (ws.headers.get("x-forwarded-proto") or "").lower() == "https" else "http"
    return f"{scheme}://{host}"

# Dedicated pool for slow agent-result persistence (OSV lookups etc.) so it
# can never starve the event loop or the sync-endpoint threadpool.
_scan_executor = concurrent.futures.ThreadPoolExecutor(max_workers=4, thread_name_prefix="socscan")


# ── Shared helpers ────────────────────────────────────────────────────────

def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _load_telemetry() -> dict:
    try:
        if AGENT_TELEMETRY_FILE.exists():
            return json.loads(AGENT_TELEMETRY_FILE.read_text())
    except Exception:
        pass
    return {}


def _save_telemetry(data: dict) -> None:
    try:
        # Atomic write — the systemd service runs 2 uvicorn workers that all
        # update this file; non-atomic writes truncate it under concurrency.
        import os as _os, tempfile as _tf
        fd, tmp = _tf.mkstemp(dir=str(AGENT_TELEMETRY_FILE.parent), suffix=".tmp")
        with _os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, default=str)
        _os.replace(tmp, str(AGENT_TELEMETRY_FILE))
    except Exception as e:
        logger.warning("telemetry save failed: %s", e)


def _agent_key(sysinfo: dict) -> str:
    platform = sysinfo.get("platform", "unknown")
    hostname = sysinfo.get("hostname", "unknown")
    return f"{platform}-{hostname}"


def _client_ip(request: Request) -> str:
    xff = request.headers.get("X-Forwarded-For", "")
    if xff:
        return xff.split(",")[0].strip()
    return (request.client.host if request.client else "")


def _agent_list() -> list[dict]:
    """Flat agent list from telemetry (shape used by /api/agents/all)."""
    telemetry = _load_telemetry()
    agents = []
    for key, info in telemetry.items():
        data = info.get("data", {}) if isinstance(info.get("data"), dict) else {}
        system = data.get("system", {}) if isinstance(data, dict) else {}
        default_host = key.split("-", 1)[-1] if "-" in key else key
        kind = agent_build_kind(system)
        latest = published_meta(kind)["version"]
        agents.append({
            "id": key,
            "name": system.get("hostname", system.get("host_name", default_host)),
            "hostname": system.get("hostname", default_host),
            "platform": system.get("platform", key.split("-")[0] if "-" in key else "unknown"),
            "version": system.get("agent_version", "?"),
            "build": kind,
            "needs_update": needs_update(system.get("agent_version"), kind),
            "latest_version": latest,
            "update": info.get("update") or {},
            "update_state": update_state_for(info),
            "update_requested_at": info.get("update_requested_at", ""),
            "ip": data.get("ip", info.get("ip", "")),
            "last_seen": info.get("last_seen", ""),
            "status": "online" if info.get("data", {}).get("status") == "online" else "offline",
            "os": {"platform": system.get("platform", "unknown")},
        })
    return agents


def _online_agent_ids() -> set:
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=10)
    out = set()
    for key, info in _load_telemetry().items():
        try:
            last = datetime.fromisoformat(str(info.get("last_seen", "")).replace("Z", "+00:00"))
            if last >= cutoff and info.get("data", {}).get("status") == "online":
                out.add(key)
        except Exception:
            continue
    out |= connected_agents()
    return out


# ── WS agent registry ─────────────────────────────────────────────────────

_ws_connections: dict[str, WebSocket] = {}
_ws_loops: dict[str, asyncio.AbstractEventLoop] = {}
_ws_connected: set[str] = set()


def connected_agents() -> set[str]:
    """Agent keys with a currently-open WS connection."""
    return set(_ws_connected)


def _deliver_sync(agent_key: str, cmd: dict) -> bool:
    """Try to push a command to a connected WS agent (safe from sync handlers)."""
    ws = _ws_connections.get(agent_key)
    loop = _ws_loops.get(agent_key)
    if ws is None or loop is None:
        return False
    try:
        fut = asyncio.run_coroutine_threadsafe(ws.send_json({
            "type": "command",
            "id": cmd["id"],
            "command": cmd["command"],
            "args": json.loads(cmd.get("args") or "{}"),
        }), loop)
        # Fire-and-forget: the command is marked sent so the drain loop stops
        # re-sending it; it is re-delivered on the next reconnect if no result
        # ever arrives (see pending_commands(include_sent=True)).
        fut.add_done_callback(lambda f: None if not f.exception()
                              else logger.warning("WS send error: %s", f.exception()))
        try:
            from soc_store import mark_command_sent
            mark_command_sent(cmd["id"])
        except Exception:
            pass
        return True
    except Exception as e:
        logger.warning("WS deliver failed: %s", e)
        return False


def _drain_loop() -> None:
    """Deliver pending commands to agents connected to THIS worker.

    With multiple uvicorn workers, an enqueue may land on a different worker
    than the agent's WebSocket.  This loop re-attempts delivery every few
    seconds, so cross-worker commands reach their agent promptly.
    """
    while True:
        try:
            for key in tuple(_ws_connected):
                for cmd in pending_commands(key)[:5]:
                    if _deliver_sync(key, cmd):
                        break  # delivered; next batch on next tick
        except Exception as e:
            logger.warning("drain error: %s", e)
        time.sleep(5)


import threading as _threading
_threading.Thread(target=_drain_loop, daemon=True, name="cmd-drain").start()


_EDR_WS_KEY = os.getenv("EDR_WS_KEY", "").strip()


async def _agent_ws_loop(ws: WebSocket, legacy: bool = False):
    # Device-auth gate: when EDR_WS_KEY is configured, the agent's
    # X-EDR-Key handshake header must match (agents send it via --key).
    # Reject BEFORE accept so the upgrade fails (403) instead of hanging.
    supplied = ws.headers.get("x-edr-key", "") or ""
    if _EDR_WS_KEY and not hmac.compare_digest(supplied, _EDR_WS_KEY):
        logger.warning("WS handshake rejected: missing/mismatched X-EDR-Key")
        await ws.close(code=1008)
        return
    await ws.accept()
    agent_key = None
    try:
        while True:
            msg = await ws.receive_json()
            kind = msg.get("type", "")
            if kind == "register":
                sysinfo = msg.get("data", {})
                agent_key = _agent_key(sysinfo)
                _ws_connections[agent_key] = ws
                _ws_loops[agent_key] = asyncio.get_running_loop()
                _ws_connected.add(agent_key)
                telemetry = _load_telemetry()
                entry = telemetry.setdefault(agent_key, {"data": {}})
                entry["data"] = {"system": sysinfo, "status": "online"}
                entry["last_seen"] = _now()
                platform = sysinfo.get("platform", "unknown")
                kind = agent_build_kind(sysinfo)
                meta = published_meta(kind)
                outdated = needs_update(sysinfo.get("agent_version"), kind)
                entry["latest_version"] = meta["version"]
                entry["update_needed"] = outdated
                if not outdated:
                    # Current: drop the pending-request marker and any queued update
                    # so nothing keeps spinning in the UI or in the outbox.
                    entry.pop("update_requested_at", None)
                    try:
                        from soc_store import clear_commands
                        clear_commands(agent_key, "self_update")
                    except Exception:
                        pass
                _save_telemetry(telemetry)
                # Registration ack FIRST (client's auto-update window). The download
                # URL is built from the address the agent reached us on, so mesh, LAN
                # and public agents all get a URL they can actually fetch, and a
                # packaged (exe) agent is handed the exe rather than the script.
                base = _ws_base_url(ws)
                await ws.send_json({
                    "type": "registered",
                    "agent_id": sysinfo.get("agent_id", agent_key),
                    "latest_version": meta["version"],
                    "agent_sha256": meta["sha256"],
                    "download_url": f"{base}{download_path(kind, platform)}" if base else "",
                    "needs_update": outdated,
                })
                # Drain the outbox — re-deliver anything still unanswered, so a
                # command queued while the agent was away lands on reconnect.
                for cmd in pending_commands(agent_key, include_sent=True):
                    await ws.send_json({
                        "type": "command",
                        "id": cmd["id"],
                        "command": cmd["command"],
                        "args": json.loads(cmd.get("args") or "{}"),
                    })
            elif kind == "result" and agent_key:
                cmd_id = msg.get("id", "")
                command_result(cmd_id, msg.get("result", {}))
                loop_local = asyncio.get_running_loop()
                loop_local.run_in_executor(_scan_executor, _persist_agent_result,
                                           agent_key, msg.get("command", ""), msg.get("result", {}))
                loop_local.run_in_executor(_scan_executor, _response_result_hook,
                                           cmd_id, msg.get("result", {}))
            elif kind == "update" and agent_key:
                info = msg.get("data", {}) or {}
                telemetry = _load_telemetry()
                entry = telemetry.setdefault(agent_key, {"data": {}})
                entry["update"] = {
                    "at": _now(),
                    "from": str(info.get("from", ""))[:20],
                    "to": str(info.get("to", ""))[:20],
                    "success": bool(info.get("success")),
                    "error": str(info.get("error", ""))[:200],
                }
                entry["update_needed"] = not info.get("success")
                _save_telemetry(telemetry)
            elif kind == "telemetry" and agent_key:
                telemetry = _load_telemetry()
                entry = telemetry.setdefault(agent_key, {"data": {}})
                entry["data"] = {
                    "system": entry["data"].get("system", {}),
                    "status": "online",
                    "telemetry": msg.get("data", {}),
                }
                entry["last_seen"] = _now()
                _save_telemetry(telemetry)
                if msg.get("id"):
                    command_result(msg["id"], {"success": True, "telemetry": True})
    except WebSocketDisconnect:
        pass
    except Exception as e:
        logger.warning("WS agent error: %s", e)
    finally:
        if agent_key:
            _ws_connections.pop(agent_key, None)
            _ws_loops.pop(agent_key, None)
            _ws_connected.discard(agent_key)
            telemetry = _load_telemetry()
            if agent_key in telemetry and isinstance(telemetry[agent_key].get("data"), dict):
                telemetry[agent_key]["data"]["status"] = "offline"
                _save_telemetry(telemetry)


@router.websocket("/api/agent/ws")
async def agent_ws(ws: WebSocket):
    await _agent_ws_loop(ws)


# Legacy EDR agent endpoint (edr_agent.py) — same envelope, same loop.
@router.websocket("/api/edr/agent/ws")
async def edr_agent_ws(ws: WebSocket):
    await _agent_ws_loop(ws, legacy=True)


# ── Agent result persisters (FIM / vuln) ──────────────────────────────────

FIM_BASELINE_FILE = BASE_DIR / "fim_baselines.json"
VULN_RESULTS_FILE = BASE_DIR / "vuln_results.json"


def _load_fim_baselines() -> dict:
    try:
        if FIM_BASELINE_FILE.exists():
            return json.loads(FIM_BASELINE_FILE.read_text())
    except Exception:
        pass
    return {}


def _save_fim_baselines(data: dict) -> None:
    try:
        import tempfile as _tf
        fd, tmp = _tf.mkstemp(dir=str(FIM_BASELINE_FILE.parent), suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, default=str)
        os.replace(tmp, str(FIM_BASELINE_FILE))
    except Exception:
        pass


def _persist_fim_result(agent_key: str, result: dict) -> None:
    """Baseline + diff a fim_scan result into fim_store events."""
    files = result.get("files", [])
    if not files:
        return
    baselines = _load_fim_baselines()
    baseline = baselines.get(agent_key, {})
    events = []
    changed = False
    for f in files:
        path = f.get("path", "")
        if not path:
            continue
        if f.get("exists"):
            new_hash = f.get("hash", "")
            if path in baseline and baseline[path] != new_hash:
                events.append({"agent": agent_key, "path": path, "action": "modified",
                               "timestamp": _now(), "severity": "high"})
            baseline[path] = new_hash
        elif path in baseline:
            events.append({"agent": agent_key, "path": path, "action": "deleted",
                           "timestamp": _now(), "severity": "critical"})
            baseline.pop(path, None)
        else:
            baseline[path] = ""
    if events:
        fim_store.store_events_batch(events)
    baselines[agent_key] = baseline
    _save_fim_baselines(baselines)


def _osv_ecosystem(source: str) -> str:
    return {"dpkg": "Debian", "rpm": "Rocky Linux", "pip": "PyPI",
            "wmic": "Windows", "pkgutil": "macOS"}.get(source, "Debian")


def _osv_severity(vuln: dict) -> str:
    sev = (vuln.get("database_specific") or {}).get("severity", "")
    if sev:
        return sev.lower()
    # CVSS v3 base vector → rough severity band.
    for s in vuln.get("severity", []):
        vec = s.get("score", "")
        if vec.startswith("CVSS:3"):
            try:
                base = float(vec.split("CVSS:3.1/")[-1].split("/AV")[0]) if "AV" in vec else 0.0
            except Exception:
                base = 0.0
            # Score not in vector itself; fall back to attack-vector heuristic.
            base = 9.8 if "AV:N" in vec and "PR:N" in vec else 7.5 if "AV:N" in vec else 5.0
            if base >= 9.0: return "critical"
            if base >= 7.0: return "high"
            if base >= 4.0: return "medium"
            return "low"
    return "medium"


def _osv_find(packages: list[dict]) -> list[dict]:
    """Query the OSV API for known vulnerabilities in the package set."""
    packages = packages[:300]
    if not packages:
        return []
    findings = []
    batch = []
    for p in packages:
        q = {"package": {"name": p.get("name", ""),
                         "ecosystem": _osv_ecosystem(p.get("source", ""))}}
        if p.get("version"):
            q["version"] = p["version"]
        if q["package"]["name"]:
            batch.append(q)
    if not batch:
        return []
    try:
        r = requests.post("https://api.osv.dev/v1/querybatch",
                          json={"queries": batch}, timeout=15)
        if r.ok:
            for query, resp in zip(batch, r.json().get("results", [])):
                pkg_name = query["package"]["name"]
                version = next((p.get("version", "") for p in packages if p.get("name") == pkg_name), "")
                for vuln in resp.get("vulns", [])[:10]:
                    findings.append({
                        "cve_id": vuln.get("id", ""),
                        "severity": _osv_severity(vuln),
                        "score": 0,
                        "package_name": pkg_name,
                        "package_version": version,
                        "description": (vuln.get("summary") or vuln.get("details", ""))[:500],
                        "published": vuln.get("published", ""),
                        "source": "osv",
                    })
    except Exception as e:
        logger.warning("OSV lookup failed: %s", e)
    seen = set()
    deduped = []
    for f in findings:
        k = (f["cve_id"], f["package_name"], f["package_version"])
        if k not in seen:
            seen.add(k)
            deduped.append(f)
    return deduped[:500]


def _persist_vuln_result(agent_key: str, result: dict) -> None:
    packages = result.get("packages", [])
    if not packages:
        return
    vuln_store.store_packages(agent_key, packages)
    findings = _osv_find(packages)
    results = {}
    if VULN_RESULTS_FILE.exists():
        try:
            results = json.loads(VULN_RESULTS_FILE.read_text())
        except Exception:
            pass
    results[agent_key] = {
        "findings": findings,
        "total_packages": len(packages),
        "vulnerable_count": len(findings),
        "scanned_at": _now(),
    }
    import tempfile as _tf
    fd, tmp = _tf.mkstemp(dir=str(VULN_RESULTS_FILE.parent), suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, default=str)
    os.replace(tmp, str(VULN_RESULTS_FILE))


def _persist_agent_result(agent_key: str, command: str, result: dict) -> None:
    if command == "fim_scan":
        _persist_fim_result(agent_key, result)
    elif command in ("packages", "vuln_packages", "collect"):
        _persist_vuln_result(agent_key, result)


def _enqueue_to_online(command: str, args: dict | None = None, limit: int = 20) -> dict:
    agents = sorted(_online_agent_ids())[:limit]
    queued = 0
    for key in agents:
        try:
            from soc_store import get_command
            cmd_id = enqueue_command(key, command, args or {})
            cmd = get_command(cmd_id)
            _deliver_sync(key, cmd)
            queued += 1
        except Exception:
            continue
    return {"queued": queued, "agents": agents}


@router.post("/api/fim/scan")
async def api_fim_scan():
    return _enqueue_to_online("fim_scan", {"paths": []})


@router.post("/api/vuln/scan")
async def api_vuln_scan():
    return _enqueue_to_online("vuln_packages", {})


# ── SCA (security configuration assessment) ───────────────────────────────

@router.get("/api/sca/overview")
def api_sca_overview():
    try:
        scores = compliance_mapping.get_framework_scores()
    except Exception:
        scores = {}
    policies = []
    for key, fw in scores.items():
        policies.append({
            "id": key, "name": fw.get("name", key),
            "framework": key, "score": fw.get("overall_score", 0),
            "status": fw.get("status", "needs_work"),
        })
    avg = round(sum(p["score"] for p in policies) / len(policies)) if policies else 0
    return {
        "total_policies": len(policies),
        "avg_score": avg,
        "status": "compliant" if avg >= 80 else "needs_work" if avg >= 50 else "non_compliant",
        "policies": policies,
    }


@router.get("/api/sca/policies")
def api_sca_policies():
    try:
        scores = compliance_mapping.get_framework_scores()
    except Exception:
        scores = {}
    out = []
    for key, fw in scores.items():
        try:
            detail = compliance_mapping.get_framework_detail(key) or {}
            requirements = []
            for req in detail.get("requirements", [])[:20]:
                requirements.append({
                    "id": req.get("id", ""), "title": req.get("description", ""),
                    "score": req.get("score", 0),
                    "passed": (req.get("score", 0) or 0) >= 80,
                })
            out.append({
                "id": key, "name": fw.get("name", key), "score": fw.get("overall_score", 0),
                "status": fw.get("status", "needs_work"),
                "description": fw.get("description", ""),
                "checks": requirements,
            })
        except Exception:
            continue
    return {"policies": out}

@router.get("/api/agents")
def api_agents_list(request: Request, limit: int = 500, select: str = ""):
    """Wazuh-style agent list (used by EDR deploy tabs)."""
    agents = _agent_list()[:limit]
    if select:
        fields = [f.strip() for f in select.split(",") if f.strip()]
        out = []
        for a in agents:
            row = {}
            for f in fields:
                if f == "os.platform":
                    row["os"] = {"platform": a.get("platform", "unknown")}
                else:
                    row[f] = a.get(f)
            out.append(row)
        return {"affected_items": out}
    return {"affected_items": [{"id": a["id"], "name": a["name"], "ip": a["ip"],
                                "os": {"platform": a["platform"]}, "status": a["status"],
                                "version": a["version"]} for a in agents]}


@router.get("/api/agents/needs-hands")
def api_agents_needs_hands():
    """Hosts the automatic convergence cannot fix, with the captured reason.

    Written by trmm-converge-agents.py after each maintenance run (agent_converge.json):
    a host still behind after its installer retries, or one whose RMM record is offline
    while its agent keeps checking in. Enriched here with the agent's live state so the
    Agents page can show version, staleness and the installer output side by side.
    """
    snap_file = BASE_DIR / "agent_converge.json"
    if not snap_file.exists():
        return {"count": 0, "items": [], "generated_at": "", "published": {},
                "note": "no convergence run recorded yet"}
    try:
        snap = json.loads(snap_file.read_text(encoding="utf-8"))
    except Exception as e:
        return {"count": 0, "items": [], "error": f"unreadable snapshot: {e}"}

    telemetry = _load_telemetry()
    online = _online_agent_ids()
    by_host = {}
    for key, info in telemetry.items():
        by_host[key.split("-", 1)[-1].lower()] = (key, info)
    items = []
    for it in snap.get("items", []):
        key, info = by_host.get(str(it.get("host", "")).lower(), (None, {}))
        system = ((info.get("data") or {}).get("system") or {}) if isinstance(info.get("data"), dict) else {}
        kind = agent_build_kind(system)
        items.append({
            **it,
            "key": key or "",
            "reported_version": system.get("agent_version", ""),
            "build": kind,
            "platform": system.get("platform", ""),
            "last_seen": info.get("last_seen", ""),
            "online": bool(key and key in online),
            "latest_version": published_meta(kind)["version"],
            "still_behind": needs_update(system.get("agent_version"), kind),
        })
    return {"count": len(items), "items": items,
            "generated_at": snap.get("generated_at", ""), "published": snap.get("published", {}),
            # the address agents must actually reach (never the browser's Host)
            "collector": agent_update_base()}


@router.get("/api/agents/{agent_id}/telemetry")
def api_agent_telemetry(agent_id: str):
    telemetry = _load_telemetry()
    info = telemetry.get(agent_id) or {}
    # UI reads tel.data?.data then telemetry?.data?.system (double nesting tolerated).
    return {"data": {"data": info.get("data", {})}}


@router.get("/api/agent/download/agent")
def api_agent_download_agent(platform: str = "windows"):
    """Publish the unified agent script.

    Every platform runs the same file, so one artifact serves Windows, Linux and
    macOS. Version/sha256 travel as headers for the agent's integrity check.
    """
    if not AGENT_SOURCE_FILE.exists():
        return JSONResponse({"error": "agent source not found"}, status_code=404)
    meta = agent_meta()
    return Response(
        content=AGENT_SOURCE_FILE.read_bytes(),
        media_type="text/x-python",
        headers={
            "X-Agent-Version": meta["version"],
            "X-Agent-Sha256": meta["sha256"],
            "Cache-Control": "no-store",
            "Content-Disposition": 'attachment; filename="agent.py"',
        },
    )


def agent_update_base() -> str:
    """Base URL *agents* can reach for downloads.

    Never derived from the operator's request Host: the dashboard is browsed
    through the Cloudflare-fronted domain, and agents pointed at that domain get
    the Access login page instead of the artifact (an update then fails on the
    checksum, or worse, would install an HTML file). Agents reach the collector
    at this address, so publishes use it unconditionally.
    """
    base = os.getenv("SOC_AGENT_BASE", "").strip()
    if base:
        return base.rstrip("/")
    host = os.getenv("SOC_SERVER", "173.208.232.91:8095").strip()
    return f"http://{host}"


@router.post("/api/agents/update")
async def api_agents_update(request: Request):
    """Ask agents to self-update. Targets: explicit ids, all, or only outdated."""
    body = await request.json()
    agent_ids = list(body.get("agent_ids") or [])
    telemetry = _load_telemetry()
    if body.get("all") or body.get("outdated"):
        for key, info in telemetry.items():
            system = (info.get("data") or {}).get("system") or {}
            if body.get("outdated") and not needs_update(system.get("agent_version"),
                                                          agent_build_kind(system)):
                continue
            agent_ids.append(key)
    agent_ids = sorted(set(agent_ids))

    base = agent_update_base()

    updated, failed, skipped, errors = 0, 0, [], []
    for aid in agent_ids:
        try:
            from soc_store import get_command
            system = (telemetry.get(aid, {}).get("data") or {}).get("system") or {}
            platform = system.get("platform", "windows")
            kind = agent_build_kind(system)
            meta = published_meta(kind)
            if not needs_update(system.get("agent_version"), kind):
                # Already on the published build: queueing an update would just
                # make the agent refuse and leave a stuck "updating" state.
                skipped.append(aid)
                entry = telemetry.setdefault(aid, {"data": {}})
                entry.pop("update_requested_at", None)
                continue
            cmd_id = enqueue_command(aid, "self_update", {
                "server": base.split("//", 1)[-1],
                "url": f"{base}{download_path(kind, platform)}",
                "sha256": meta["sha256"],
                "version": meta["version"],
            })
            cmd = get_command(cmd_id)
            _deliver_sync(aid, cmd)
            entry = telemetry.setdefault(aid, {"data": {}})
            entry["update_requested_at"] = _now()
            entry["update_needed"] = True
            updated += 1
        except Exception as e:
            failed += 1
            errors.append(f"{aid}: {e}")
    if agent_ids:
        _save_telemetry(telemetry)
    return {"updated": updated, "failed": failed, "skipped": len(skipped),
            "skipped_ids": skipped[:10], "errors": errors[:5],
            "targets": len(agent_ids), "latest_version": agent_meta()["version"],
            "latest_exe_version": exe_meta()["version"]}


@router.post("/api/agent/{agent_id}/result")
async def api_agent_result(agent_id: str, request: Request):
    try:
        body = await request.json()
        command_result(body.get("id", ""), body.get("result", {}))
        _persist_agent_result(agent_id, body.get("command", ""), body.get("result", {}))
        _response_result_hook(body.get("id", ""), body.get("result", {}))
    except Exception:
        pass
    return {}


@router.get("/api/agent/install/windows-batch")
def api_agent_install_batch():
    f = BASE_DIR / "install_windows.cmd"
    if f.exists():
        return HTMLResponse(f.read_text(errors="replace"), status_code=200)
    return JSONResponse({"error": "installer not found"}, status_code=404)


@router.get("/api/agent/tools/agent-repair.ps1")
def api_tool_agent_repair():
    """Diagnose (and with -Fix, repair) a Windows host whose agent will not run."""
    f = BASE_DIR / "agent-repair.ps1"
    if f.exists():
        return Response(f.read_bytes(), media_type="text/plain",
                        headers={"Cache-Control": "no-store"})
    return JSONResponse({"error": "tool not found"}, status_code=404)


@router.get("/api/agent/tools/wazuh-remove.ps1")
def api_tool_wazuh_remove_ps1():
    """Wazuh/OSSEC remover for Windows endpoints (fetched by TRMM as SYSTEM)."""
    f = BASE_DIR / "wazuh-remove.ps1"
    if f.exists():
        return Response(f.read_bytes(), media_type="text/plain",
                        headers={"Cache-Control": "no-store"})
    return JSONResponse({"error": "tool not found"}, status_code=404)


@router.get("/api/agent/tools/wazuh-remove.sh")
def api_tool_wazuh_remove_sh():
    """Wazuh/OSSEC remover for Linux endpoints."""
    f = BASE_DIR / "wazuh-remove.sh"
    if f.exists():
        return Response(f.read_bytes(), media_type="text/x-shellscript",
                        headers={"Cache-Control": "no-store"})
    return JSONResponse({"error": "tool not found"}, status_code=404)


@router.get("/api/agent/install/windows-exe")
def api_agent_install_exe():
    """Installer for the packaged agent (no Python needed on the target)."""
    f = BASE_DIR / "install_windows_exe.cmd"
    if f.exists():
        return HTMLResponse(f.read_text(errors="replace"), status_code=200)
    return JSONResponse({"error": "installer not found"}, status_code=404)


@router.get("/api/agent/install/windows-oneliner")
def api_agent_install_oneliner():
    f = BASE_DIR / "install_windows_oneliner.ps1"
    if f.exists():
        return HTMLResponse(f.read_text(errors="replace"), status_code=200)
    return JSONResponse({"error": "installer not found"}, status_code=404)


# ── Dashboard ─────────────────────────────────────────────────────────────

@router.get("/api/dashboard")
def api_dashboard():
    agents = _agent_list()
    online_ids = _online_agent_ids()
    online = len(online_ids)
    by_platform: dict[str, int] = {}
    for a in agents:
        by_platform[a["platform"]] = by_platform.get(a["platform"], 0) + 1

    siem = siem_ingest.get_summary()
    itdr = itdr_poller.get_summary()

    queue_items = soc_queue.get_queue(None)
    queue_sum = _queue_summary(queue_items)

    detections = []
    for item in queue_items[:8]:
        detections.append({
            "severity": item.get("severity", "medium"),
            "title": item.get("title", ""),
            "user": item.get("agent_name") or item.get("source", ""),
            "timestamp": item.get("created_at", ""),
        })

    try:
        from ai_resolver import get_stats, list_cases
        stats = get_stats()
        cases = list_cases()
    except Exception:
        stats, cases = {}, []

    return {
        "agents": {
            "total": len(agents),
            "online": online,
            "offline": max(0, len(agents) - online),
            "by_platform": by_platform,
        },
        "siem": {"total_logs": siem.get("total_logs", 0), "by_source": siem.get("by_source", {})},
        "itdr": {"critical": itdr.get("critical", 0), "high": itdr.get("high", 0),
                 "total_events": itdr.get("total_events", 0),
                 "sources_configured": bool(itdr.get("sources_configured"))},
        "queue": queue_sum,
        "detections": detections,
        "detection_count": len(queue_items),
        "cases": {
            "open": sum(1 for c in cases if c.get("status") == "open"),
            "awaiting_approval": sum(1 for c in cases if c.get("status") == "awaiting_approval"),
            "auto_resolved": sum(1 for c in cases if c.get("status") in ("resolved", "auto_resolved")),
            "last_24h": stats.get("last_24h", 0),
        },
    }


def _queue_summary(items: list[dict]) -> dict:
    by_status: dict[str, int] = {}
    by_severity: dict[str, int] = {}
    unassigned = 0
    breached = 0
    for it in items:
        if it.get("status") not in ("resolved", "closed"):
            by_severity[it.get("severity", "low")] = by_severity.get(it.get("severity", "low"), 0) + 1
        by_status[it.get("status", "new")] = by_status.get(it.get("status", "new"), 0) + 1
        if not it.get("assigned_to"):
            unassigned += 1
        if it.get("sla_breached"):
            breached += 1
    return {
        "total": sum(1 for it in items if it.get("status") not in ("resolved", "closed")),
        "unassigned": unassigned,
        "sla_breached": breached,
        "by_severity": by_severity,
        "by_status": by_status,
    }


# ── SIEM ──────────────────────────────────────────────────────────────────

@router.get("/api/siem/summary")
def api_siem_summary():
    return siem_ingest.get_summary()


@router.get("/api/siem/logs")
def api_siem_logs(limit: int = 200, severity: str = "", q: str = "", source: str = ""):
    filters = {}
    if severity:
        filters["severity"] = severity
    if source:
        filters["source"] = source
    logs, total = siem_ingest.query_logs(filters or None, limit=limit)
    if q:
        ql = q.lower()
        logs = [l for l in logs if ql in str(l.get("message", "")).lower()
                or ql in str(l.get("source_name", "")).lower()
                or ql in str(l.get("ip_src", "")).lower()]
        total = len(logs)
    return {"logs": logs, "total": total}


@router.post("/api/siem/ingest")
async def api_siem_ingest(request: Request):
    """Accept log events from agents and external shippers.

    This path is public (see _PUBLIC_PATHS) and had no limits, so one misbehaving sender
    could saturate the collector - a single Windows host with an unthrottled event-log
    forwarder pushed ~34 connections/second and made the whole fleet look offline. Now
    bounded per source, with rejections counted so the next flood is visible.
    """
    try:
        body = await request.json()
    except Exception:
        return {"status": "error", "message": "invalid JSON"}
    forwarded = (request.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
    client = forwarded or (request.client.host if request.client else "unknown")
    events = len(body) if isinstance(body, list) else 1
    if events > siem_ingest.INGEST_MAX_BATCH:
        siem_ingest.check_ingest_rate(client, events)
        return JSONResponse({"status": "error",
                             "message": f"batch of {events} exceeds {siem_ingest.INGEST_MAX_BATCH} events"},
                            status_code=413)
    allowed, reason = siem_ingest.check_ingest_rate(client, events)
    if not allowed:
        return JSONResponse({"status": "rate_limited", "message": reason}, status_code=429)
    if isinstance(body, list):
        await asyncio.get_running_loop().run_in_executor(
            _scan_executor, siem_ingest.ingest_batch, body)
        return {"status": "ok", "ingested": len(body)}
    return await asyncio.get_running_loop().run_in_executor(
        _scan_executor, siem_ingest.ingest_json, body)


# ── ITDR ──────────────────────────────────────────────────────────────────

def _itdr_event_out(ev: dict) -> dict:
    return {
        "id": ev.get("id", ""),
        "created_at": ev.get("created_at") or ev.get("timestamp") or ev.get("ts", ""),
        "source": ev.get("source", "unknown"),
        "user": ev.get("user", ev.get("userId", "")),
        "activity": ev.get("activity", ""),
        "risk_type": ev.get("risk_type", ""),
        "ip_address": ev.get("ip_address", ev.get("ip", "")),
        "risk_level": ev.get("risk_level", ev.get("risk", "")),
        "status": ev.get("status", ev.get("severity", "medium")),
        "severity": ev.get("severity", "medium"),
        "tenant_id": ev.get("tenant_id", "default"),
        "tenant_name": ev.get("tenant_name", ev.get("tenant_id", "default")),
        "country": ev.get("country", ""),
        "location": ev.get("location", ""),
        "app": ev.get("app", ""),
        "soc_status": ev.get("soc_status", ""),
        "actioned": itdr_detections.is_soc_actioned(ev),
    }


def _is_endpoint_event(e: dict) -> bool:
    """Defender-for-Endpoint alert: tagged at ingest, or inferred from stored events.

    Events ingested before the flag existed only carry `service_source`, so infer
    from that too — otherwise historical MDE alerts never show on the Endpoint tab.
    """
    return (e.get("source") == "mdeAlert" or bool(e.get("endpoint"))
            or e.get("service_source") == "microsoftDefenderForEndpoint")


@router.get("/api/defender/summary")
def api_defender_summary(hours: int = 720):
    """M365 Defender rollup: XDR alerts, incidents, endpoint alerts, cases, queue."""
    # Counts are over everything stored (alerts keep arriving for old activity),
    # with a 24 h overlay for "what happened today".
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
    events = [e for e in itdr_poller.get_events(limit=5000)
              if str(e.get("source", "")).startswith(("defender", "mde"))]
    by_source = {}
    sev = {}
    recent = {"alerts": 0, "incidents": 0, "endpoint_alerts": 0}
    recent_key = {"defenderAlert": "alerts", "defenderIncident": "incidents", "mdeAlert": "endpoint_alerts"}
    endpoint_count = 0
    for e in events:
        src = e.get("source", "unknown")
        is_endpoint = _is_endpoint_event(e)
        if is_endpoint:
            endpoint_count += 1
        else:
            by_source[src] = by_source.get(src, 0) + 1
        sev[e.get("severity", "unknown")] = sev.get(e.get("severity", "unknown"), 0) + 1
        ts = e.get("created_at") or e.get("timestamp") or ""
        if ts >= cutoff:
            if is_endpoint:
                recent["endpoint_alerts"] += 1
            elif src in recent_key:
                recent[recent_key[src]] += 1
    cases = [c for c in itdr_poller.get_cases()
             if str(c.get("detection_type", "")).startswith(("defender_", "mde_"))]
    open_cases = [c for c in cases if c.get("status") in ("open", "investigating")]
    try:
        import soc_queue
        queue_items = [q for q in soc_queue.get_queue() if q.get("source") == "m365-defender"]
    except Exception:
        queue_items = []
    tenants = []
    for t in itdr_poller.get_tenants():
        perms = itdr_poller.graph_permissions(t)
        mde = itdr_poller.mde_permissions(t)
        tenants.append({
            "id": t.get("id"), "name": t.get("name"),
            "configured": itdr_poller.is_configured(t),
            "identity": perms.get("identity", ""), "xdr": perms.get("defender", ""),
            "endpoint": mde.get("status", ""),
            "endpoint_via": mde.get("via", ""), "endpoint_note": mde.get("note", ""),
            "xdr_missing_roles": perms.get("defender_missing_roles", []),
            "endpoint_missing_roles": mde.get("missing_roles", []),
            "last_poll": t.get("last_poll"), "last_counts": t.get("last_counts") or {},
        })
    tenant0 = (itdr_poller.get_tenants() or [None])[0]
    write_caps = itdr_poller.write_capabilities(tenant0) if tenant0 else {}
    return {"window_hours": hours,
            "write_capabilities": write_caps,
            "alerts": by_source.get("defenderAlert", 0),
            "incidents": by_source.get("defenderIncident", 0),
            "endpoint_alerts": endpoint_count,
            "endpoint_via": itdr_poller.write_capabilities(tenant0).get("endpoint_via") if tenant0 else "",
            "last_24h": recent,
            "by_source": by_source, "by_severity": sev,
            "cases": len(cases), "open_cases": len(open_cases),
            "queue_items": len(queue_items),
            "queue_open": sum(1 for q in queue_items if q.get("status") in ("new", "investigating", "escalated")),
            "tenants": tenants,
            "roles_required": {"xdr": list(itdr_poller.DEFENDER_ROLES),
                               "endpoint": list(itdr_poller.MDE_ROLES)}}


def _defender_event_out(e: dict) -> dict:
    return {
        "id": e.get("id", ""),
        "source": e.get("source", ""),
        "timestamp": e.get("created_at") or e.get("timestamp") or "",
        "title": e.get("title", ""),
        "severity": e.get("severity", ""),
        "status": e.get("status", ""),
        "user": e.get("user", ""),
        "device": e.get("device", ""),
        "category": e.get("category", ""),
        "service_source": e.get("service_source", ""),
        "endpoint": _is_endpoint_event(e),
        "soc_status": e.get("soc_status", ""),
        "actioned": itdr_detections.is_soc_actioned(e),
        "mitre": e.get("mitre") or [],
        "description": e.get("description", ""),
        "incident_id": e.get("incident_id", ""),
        "alert_web_url": e.get("alert_web_url", ""),
        "tenant_id": e.get("tenant_id", ""),
        "tenant_name": e.get("tenant_name", ""),
    }


@router.patch("/api/itdr/cases/{case_id}")
async def api_itdr_case_update(case_id: str, request: Request):
    """Resolve / reopen / annotate an ITDR (identity or Defender) case."""
    try:
        body = await request.json()
    except Exception:
        body = {}
    case = None
    for c in itdr_poller.get_cases():
        if c.get("id") == case_id:
            case = c
            break
    if case is None:
        return JSONResponse({"error": "case not found"}, status_code=404)
    updates = {}
    if body.get("status"):
        if body["status"] not in ("open", "investigating", "resolved", "closed", "false_positive"):
            return JSONResponse({"error": "invalid status"}, status_code=400)
        updates["status"] = body["status"]
    if body.get("notes"):
        stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")
        updates["notes"] = (case.get("notes") or "") + f"\n[{stamp} soc] {str(body['notes'])[:1000]}"
    if body.get("assignee"):
        updates["assignee"] = str(body["assignee"])[:80]
    if not updates:
        return JSONResponse({"error": "nothing to update (status/notes/assignee)"}, status_code=400)
    updates["updated_at"] = datetime.now(timezone.utc).isoformat()
    itdr_poller.update_case(case_id, updates)
    # Stamp the event too: without it the next poll re-detects the same event and
    # re-creates the case the analyst just closed.
    stamped = None
    if updates.get("status") and case.get("event_id"):
        stamped = itdr_poller.mark_event_decision(
            case["event_id"],
            "open" if updates["status"] in ("open", "investigating") else updates["status"],
            str(body.get("notes") or ""), analyst="case")
    return {"success": True, "case": {**case, **updates}, "event_actioned": bool(stamped)}


class DefenderAction(BaseModel):
    source: str
    id: str
    action: str
    comment: str = ""
    assignee: str = ""


def _apply_defender_action(source: str, item_id: str, action: str,
                           comment: str = "", assignee: str = "") -> dict:
    """Record a decision on one Defender item across the SOC, then push it if we can."""
    applied = {"event": False, "case": None, "queue": None, "defender": None}
    status_map = {"resolve": "resolved", "dismiss": "false_positive",
                  "reopen": "open", "assign": "investigating"}
    now = datetime.now(timezone.utc)

    # 1. stored event (shared writer: this is what stops detections re-raising it)
    try:
        if any(e.get("id") == item_id and e.get("source") == source
               for e in itdr_poller._load_events()):
            if action in ("resolve", "dismiss", "reopen", "assign"):
                itdr_poller.mark_event_decision(item_id, status_map[action], comment, analyst="soc")
            elif comment:                                   # 'note' keeps the existing state
                itdr_poller.mark_event_decision(item_id, "", comment, analyst="soc")
            applied["event"] = True
    except Exception as e:
        logger.warning("defender action: event update failed: %s", e)

    # 2. linked ITDR case
    for c in itdr_poller.get_cases():
        if c.get("event_id") == item_id and c.get("status") in ("open", "investigating"):
            itdr_poller.update_case(c["id"], {
                "status": status_map.get(action, c.get("status")),
                "notes": (c.get("notes") or "") + (f"\n[{now:%Y-%m-%d %H:%M} soc] {comment[:500]}" if comment else ""),
                "updated_at": now.isoformat()})
            applied["case"] = c["id"]
            break

    # 3. review-queue item (source m365-defender)
    try:
        import soc_queue
        for q in soc_queue.get_queue():
            if q.get("source") == "m365-defender" and (q.get("details") or {}).get("alert_id") == item_id:
                if action in ("resolve", "dismiss"):
                    soc_queue.resolve_item(q["id"], comment or status_map[action])
                elif action == "assign":
                    soc_queue.claim_item(q["id"], assignee or "analyst1")
                if comment:
                    soc_queue.add_note(q["id"], "soc", comment[:500])
                applied["queue"] = q["id"]
                break
    except Exception as e:
        logger.warning("defender action: queue update failed: %s", e)

    # 4. Microsoft Defender — only when the app holds the write role for that surface
    tenant = itdr_poller.get_tenant("default") or (itdr_poller.get_tenants() or [None])[0]
    if tenant and action in ("resolve", "dismiss", "reopen"):
        applied["defender"] = itdr_poller.push_defender_update(tenant, source, item_id, action, comment)
    applied["write_capabilities"] = itdr_poller.write_capabilities(tenant) if tenant else {}
    return applied


@router.post("/api/defender/action")
async def api_defender_action(a: DefenderAction):
    """Work a Defender item: resolve / dismiss / reopen / assign / note.

    Updates the SOC side (stored event, linked case, review-queue item) and pushes
    the decision to Microsoft Defender when the app has the write roles; the
    response says exactly what was applied where.
    """
    source, item_id, action = a.source.strip(), a.id.strip(), a.action.strip().lower()
    comment, assignee = a.comment.strip(), a.assignee.strip()
    if source not in ("defenderAlert", "defenderIncident", "mdeAlert"):
        return JSONResponse({"error": "source must be defenderAlert|defenderIncident|mdeAlert"}, status_code=400)
    if action not in ("resolve", "dismiss", "reopen", "assign", "note"):
        return JSONResponse({"error": "action must be resolve|dismiss|reopen|assign|note"}, status_code=400)
    if not item_id:
        return JSONResponse({"error": "id is required"}, status_code=400)
    applied = _apply_defender_action(source, item_id, action, comment, assignee)
    return {"success": True, "action": action, "source": source, "id": item_id, "applied": applied}


class BulkResolve(BaseModel):
    severities: list[str] = ["informational", "low"]
    sources: list[str] = ["defenderAlert", "defenderIncident", "mdeAlert"]
    max_age_days: int = 90   # stale alerts are exactly the triage noise this clears
    comment: str = "bulk-closed: low/informational, no analyst action required"
    dry_run: bool = False


@router.post("/api/defender/bulk-resolve")
def api_defender_bulk_resolve(b: BulkResolve):
    """Resolve every low/informational Defender item still awaiting triage.

    `dry_run` returns the list of items that would be closed so the UI can ask for
    confirmation with real numbers. Never touches items already resolved/closed.
    """
    wanted = {x.strip().lower() for x in b.severities}
    sources = set(b.sources)
    cutoff = datetime.now(timezone.utc) - timedelta(days=max(1, b.max_age_days))

    matched = []
    for e in itdr_poller._load_events():
        if e.get("source") not in sources:
            continue
        if itdr_detections.is_soc_actioned(e):
            continue
        if str(e.get("severity") or "").lower() not in wanted:
            continue
        created = str(e.get("created_at") or e.get("timestamp") or "")[:19].replace("Z", "")
        try:
            ts = datetime.fromisoformat(created).replace(tzinfo=timezone.utc)
        except Exception:
            ts = None
        if ts is not None and ts < cutoff:
            continue
        matched.append(e)

    if b.dry_run:
        return {"dry_run": True, "matched": len(matched),
                "items": [{"id": e["id"], "source": e["source"], "severity": e.get("severity"),
                           "title": (e.get("title") or "")[:120]} for e in matched],
                "write_capabilities": itdr_poller.write_capabilities(
                    itdr_poller.get_tenant("default") or (itdr_poller.get_tenants() or [None])[0])}

    resolved, pushed, push_failed = 0, 0, []
    for e in matched:
        r = _apply_defender_action(e["source"], e["id"], "resolve", b.comment)
        resolved += 1 if r.get("event") else 0
        d = r.get("defender") or {}
        if d.get("pushed"):
            pushed += 1
        elif d.get("detail"):
            push_failed.append({"id": e["id"], "detail": d["detail"]})
    return {"success": True, "matched": len(matched), "resolved": resolved,
            "defender_pushed": pushed, "defender_skipped": len(push_failed),
            "reasons": sorted({x["detail"] for x in push_failed})[:4]}


@router.get("/api/defender/alerts")
def api_defender_alerts(source: str = "", limit: int = 200):
    """Stored Defender events; source filters xdr alerts / incidents / endpoint alerts.

    Endpoint alerts are the alerts_v2 events Microsoft Defender for Endpoint produced
    (tagged at ingest), so no separate legacy-MDE feed is required.
    """
    key = source.strip().lower()
    wanted = {"alerts": "defenderAlert", "incidents": "defenderIncident", "endpoint": "mdeAlert"}
    src = wanted.get(key, source.strip())
    events = [e for e in itdr_poller.get_events(limit=5000)
              if str(e.get("source", "")).startswith(("defender", "mde"))]
    if key == "endpoint":
        events = [e for e in events if _is_endpoint_event(e)]
    elif key == "alerts":
        events = [e for e in events if e.get("source") == src and not _is_endpoint_event(e)]
    elif src:
        events = [e for e in events if e.get("source") == src]
    events.sort(key=lambda e: e.get("created_at") or "", reverse=True)
    return {"count": len(events), "alerts": [_defender_event_out(e) for e in events[:limit]]}


@router.post("/api/itdr/events/{event_id}/action")
async def api_itdr_event_action(event_id: str, request: Request):
    """Resolve / dismiss / reopen a stored ITDR event (identity, OAuth, Defender).

    Defender-sourced events reuse the Defender path so the review-queue item and the
    Microsoft Defender push-back stay in step; every other source records the
    decision on the event and closes any open case derived from it.
    """
    try:
        body = await request.json()
    except Exception:
        body = {}
    action = str(body.get("action") or "").strip().lower()
    comment = str(body.get("comment") or "").strip()
    if action not in ("resolve", "dismiss", "reopen"):
        return JSONResponse({"error": "action must be resolve|dismiss|reopen"}, status_code=400)
    event = next((e for e in itdr_poller._load_events() if e.get("id") == event_id), None)
    if event is None:
        return JSONResponse({"error": "event not found"}, status_code=404)
    source = str(event.get("source") or "")
    if source.startswith(("defender", "mde")):
        applied = _apply_defender_action(source, event_id, action, comment)
        return {"success": True, "action": action, "id": event_id, "source": source, "applied": applied}
    status = {"resolve": "resolved", "dismiss": "false_positive", "reopen": "open"}[action]
    itdr_poller.mark_event_decision(event_id, status, comment, analyst="soc")
    case_closed = None
    if action != "reopen":
        for c in itdr_poller.get_cases():
            if c.get("event_id") == event_id and c.get("status") in ("open", "investigating"):
                itdr_poller.update_case(c["id"], {
                    "status": status,
                    "notes": (c.get("notes") or "") + (f"\n[{datetime.now(timezone.utc):%Y-%m-%d %H:%M} soc] {comment[:500]}" if comment else ""),
                    "updated_at": datetime.now(timezone.utc).isoformat()})
                case_closed = c["id"]
                break
    return {"success": True, "action": action, "id": event_id, "source": source,
            "applied": {"event": True, "case": case_closed}}


@router.get("/api/itdr/summary")
def api_itdr_summary():
    return itdr_poller.get_summary()


@router.get("/api/itdr/events")
def api_itdr_events(limit: int = 100, tenant: str = ""):
    events = itdr_poller.get_events(filters={"tenant_id": tenant.strip() or None}, limit=limit)
    return {"events": [_itdr_event_out(e) for e in events]}


@router.get("/api/itdr/cases")
def api_itdr_cases(tenant: str = ""):
    cases = []
    for c in itdr_poller.get_cases(tenant_id=tenant.strip() or None):
        cases.append({
            "id": c.get("id", ""),
            "timestamp": c.get("created_at") or c.get("timestamp") or c.get("ts", ""),
            "severity": c.get("severity", "medium"),
            "title": c.get("title", "ITDR case"),
            "user": c.get("user", ""),
            "status": c.get("status", "open"),
            "tenant_id": c.get("tenant_id", "default"),
            "tenant_name": c.get("tenant_name", c.get("tenant_id", "default")),
            "detection_type": c.get("detection_type", ""),
            "description": c.get("description", ""),
            "event_id": c.get("event_id", ""),
        })
    return {"cases": cases}


# ── ITDR tenants (M365 multi-tenant registry) ─────────────────────────────

@router.get("/api/itdr/tenants")
def api_itdr_tenants(health: bool = False):
    """Tenants with configuration + connection health.

    health=true forces a fresh Graph permission probe per tenant (the "Test
    connection" button); otherwise the cached probe (1 h TTL) is used so the page
    stays fast.
    """
    tenants = itdr_poller.get_tenants()
    for t in tenants:
        try:
            perms = itdr_poller.graph_permissions(t, force=health)
        except Exception as e:
            perms = {"identity": f"error: {str(e)[:60]}", "defender": "unknown"}
        t["configured"] = itdr_poller.is_configured(t)
        t["identity"] = perms.get("identity", "")
        t["defender"] = perms.get("defender", "")
        t["defender_missing_roles"] = perms.get("defender_missing_roles", [])
        # never ship secrets to the browser
        t.pop("client_secret", None)
    return {"tenants": tenants,
            "defender_roles_required": list(itdr_poller.DEFENDER_ROLES)}


@router.post("/api/itdr/tenants/{tenant_id}/credentials")
async def api_itdr_tenant_credentials(tenant_id: str, request: Request):
    """Store a tenant's app-registration credentials (onboarding).

    Written to itdr_tenant_creds.json (mode 600) so onboarding does not need a
    .env edit + restart. The app registration itself must exist in the customer
    tenant with the Graph roles below and admin consent granted.
    """
    try:
        body = await request.json()
    except Exception:
        body = {}
    tenant = itdr_poller.get_tenant(tenant_id)
    if tenant is None:
        return {"success": False, "error": f"tenant '{tenant_id}' not found"}
    if not (body.get("client_id") and body.get("client_secret")):
        return {"success": False, "error": "client_id and client_secret are required"}
    itdr_poller.save_credentials(tenant_id, {
        "tenant_id": body.get("tenant_id") or tenant.get("tenant_id") or "",
        "client_id": body.get("client_id"),
        "client_secret": body.get("client_secret"),
    })
    if body.get("tenant_id") and body["tenant_id"] != tenant.get("tenant_id"):
        itdr_poller.update_tenant(tenant_id, {"tenant_id": body["tenant_id"]})
    perms = itdr_poller.graph_permissions(itdr_poller.get_tenant(tenant_id), force=True)
    ok = bool(itdr_poller.get_token(itdr_poller.get_tenant(tenant_id)))
    return {"success": True, "authenticated": ok, "permissions": perms}


@router.get("/api/itdr/tenants/{tenant_id}/health")
def api_itdr_tenant_health(tenant_id: str):
    """Fresh connection/permission check for one tenant."""
    tenant = itdr_poller.get_tenant(tenant_id)
    if tenant is None:
        return {"success": False, "error": f"tenant '{tenant_id}' not found"}
    perms = itdr_poller.graph_permissions(tenant, force=True)
    token = itdr_poller.get_token(tenant)
    return {"success": True, "tenant_id": tenant_id,
            "configured": itdr_poller.is_configured(tenant),
            "authenticated": bool(token),
            "permissions": perms,
            "defender_roles_required": list(itdr_poller.DEFENDER_ROLES),
            "last_status": tenant.get("last_status"),
            "last_poll": tenant.get("last_poll"),
            "last_counts": tenant.get("last_counts") or {}}


@router.post("/api/itdr/tenants")
async def api_itdr_tenants_create(request: Request):
    try:
        body = await request.json()
    except Exception:
        body = {}
    name = (body.get("name") or "").strip()
    if not name:
        return {"success": False, "error": "name is required"}
    try:
        tenant = itdr_poller.create_tenant(
            name=name,
            tenant_id=(body.get("tenant_id") or "").strip(),
            org_id=(body.get("org_id") or "default").strip(),
            env_prefix=(body.get("env_prefix") or "").strip(),
        )
    except ValueError as e:
        return {"success": False, "error": str(e)}

    # Onboarding can carry the app-registration credentials in the same call.
    if body.get("client_id") and body.get("client_secret"):
        itdr_poller.save_credentials(tenant["id"], {
            "tenant_id": tenant.get("tenant_id") or "",
            "client_id": body["client_id"],
            "client_secret": body["client_secret"],
        })
        tenant["configured"] = True
        tenant["permissions"] = itdr_poller.graph_permissions(tenant, force=True)
    return {"success": True, "tenant": tenant}


@router.patch("/api/itdr/tenants/{tenant_id}")
async def api_itdr_tenants_update(tenant_id: str, request: Request):
    try:
        body = await request.json()
    except Exception:
        body = {}
    fields = {k: body[k] for k in ("enabled", "name", "tenant_id", "org_id") if k in body}
    if not fields:
        return {"success": False, "error": "no updatable fields supplied"}
    tenant = itdr_poller.update_tenant(tenant_id, fields)
    if tenant is None:
        return {"success": False, "error": "tenant not found"}
    return {"success": True, "tenant": tenant}


@router.delete("/api/itdr/tenants/{tenant_id}")
def api_itdr_tenants_delete(tenant_id: str):
    if not itdr_poller.delete_tenant(tenant_id):
        return {"success": False, "error": "tenant not found or is the legacy 'default' tenant"}
    return {"success": True}


@router.post("/api/itdr/poll")
def api_itdr_poll():
    return itdr_poller.poll_all_tenants()


@router.post("/api/itdr/poll/{tenant_id}")
def api_itdr_poll_tenant(tenant_id: str):
    return itdr_poller.poll_tenant(tenant_id)


# ── EDR ───────────────────────────────────────────────────────────────────

def _edr_agent_snapshot(agent_key: str) -> dict:
    """Cached telemetry snapshot for an agent (WS-collected), plus isolation state."""
    telemetry = _load_telemetry()
    info = telemetry.get(agent_key, {})
    data = info.get("data", {}) if isinstance(info.get("data"), dict) else {}
    out = {"system": data.get("system", {})}
    tel = data.get("telemetry", {})
    if isinstance(tel, dict):
        out.update({k: v for k, v in tel.items() if k in ("processes", "network", "disks")})
    return out


def _enqueue_and_deliver(agent_key: str, command: str, args: dict | None = None) -> dict:
    from soc_store import get_command
    cmd_id = enqueue_command(agent_key, command, args or {})
    cmd = get_command(cmd_id)
    if _deliver_sync(agent_key, cmd):
        return {"success": True, "pending": True, "id": cmd["id"], "delivered": True}
    return {"success": True, "pending": True, "id": cmd["id"], "delivered": False}


# ── Agent response actions (close the loop on a finding) ──────────────────
#
# One catalogue drives the API, the validation and the SPA: an action the UI can
# render is exactly an action the server accepts, so the two cannot drift.
# Adding an action means adding an entry here AND a @handler in agent_unified.py.

RESPONSE_SERVICE_ACTIONS = ("start", "stop", "restart", "disable", "enable", "status")
RESPONSE_FETCH_DEFAULT = 1024 * 1024
RESPONSE_FETCH_MAX = 2 * 1024 * 1024
RESPONSE_SCRIPT_MAX = 64 * 1024
RESPONSE_SCRIPT_TIMEOUT_DEFAULT = 60
RESPONSE_SCRIPT_TIMEOUT_MAX = 300
EVIDENCE_DIR = BASE_DIR / "evidence"

RESPONSE_ACTIONS: dict[str, dict] = {
    "collect": {
        "label": "Collect telemetry",
        "description": "Ask the agent for a fresh host collection (processes, network, packages).",
        "params": {},
    },
    "ping": {
        "label": "Ping",
        "description": "Liveness check over the agent channel.",
        "params": {},
    },
    "system": {
        "label": "System info",
        "description": "OS, hostname, uptime and agent version.",
        "params": {},
    },
    "processes": {
        "label": "List processes",
        "description": "Current process list with parent PIDs and command lines.",
        "params": {},
    },
    "network": {
        "label": "List connections",
        "description": "Listening sockets and established connections.",
        "params": {},
    },
    "kill": {
        "label": "Kill process",
        "description": "Terminate one process by PID.",
        "params": {
            "pid": {"label": "PID", "type": "int", "required": True},
            "signal": {"label": "Signal", "type": "text", "options": ["TERM", "KILL"]},
        },
    },
    "isolate": {
        "label": "Isolate host",
        "description": "Block traffic in both directions except the collector channel.",
        "params": {},
    },
    "release": {
        "label": "Release host",
        "description": "Remove exactly what isolate added; normal traffic resumes.",
        "params": {},
    },
    "quarantine": {
        "label": "Quarantine file",
        "description": "Move a file into the agent's quarantine vault and record its hash.",
        "params": {"path": {"label": "File path", "type": "text", "required": True}},
    },
    "fetch": {
        "label": "Fetch artifact",
        "description": "Pull a file's bytes back as evidence (max 2 MiB).",
        "params": {
            "path": {"label": "File path", "type": "text", "required": True},
            "max_bytes": {"label": "Max bytes (default 1 MiB)", "type": "int"},
        },
    },
    "service": {
        "label": "Service control",
        "description": "Start, stop, restart a service or change its start mode.",
        "params": {
            "name": {"label": "Service name", "type": "text", "required": True},
            "action": {"label": "Action", "type": "text", "required": True,
                       "options": list(RESPONSE_SERVICE_ACTIONS)},
        },
    },
    "run_script": {
        "label": "Run script",
        "description": "Run a bounded script on the host (64 KiB, max 300 s) and return its output.",
        "params": {
            "script": {"label": "Script", "type": "textarea", "required": True},
            "interpreter": {"label": "Interpreter", "type": "text"},
            "args": {"label": "Arguments", "type": "textarea"},
            "timeout_secs": {"label": "Timeout seconds (default 60)", "type": "int"},
            "confirm": {"label": "I understand this runs on the host", "type": "bool",
                        "required": True},
        },
    },
}


def _truthy(value) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    return str(value or "").strip().lower() in ("1", "true", "yes", "on")


def _resp_int(value, name: str, lo: int | None = None, hi: int | None = None) -> int:
    """Strict integer coercion — '12.5', '' and true are rejected, '12' is not."""
    if isinstance(value, bool) or value is None:
        raise ValueError(f"'{name}' must be an integer")
    if isinstance(value, int):
        num = value
    elif isinstance(value, str) and value.strip().lstrip("-").isdigit():
        num = int(value.strip())
    else:
        raise ValueError(f"'{name}' must be an integer")
    if lo is not None and num < lo:
        raise ValueError(f"'{name}' must be >= {lo}")
    if hi is not None and num > hi:
        raise ValueError(f"'{name}' must be <= {hi}")
    return num


def _validate_response_args(action: str, raw: object) -> dict:
    """Coerce and validate one action's args; ValueError carries a client-safe message.

    Only fields the catalogue declares are forwarded, so a UI typo cannot reach
    the agent as an argument no handler understands.
    """
    spec = RESPONSE_ACTIONS[action]
    if not isinstance(raw, dict):
        raw = {}
    args = {name: raw[name] for name in spec["params"]
            if name in raw and raw[name] is not None}
    for name, p in spec["params"].items():
        if p.get("required") and str(args.get(name) or "").strip() == "":
            raise ValueError(f"'{name}' is required for {action}")
    if action == "kill":
        args["pid"] = _resp_int(args.get("pid"), "pid", 1)
        if args.get("signal"):
            sig = str(args["signal"]).strip().upper()
            if sig not in ("TERM", "KILL"):
                raise ValueError("'signal' must be TERM or KILL")
            args["signal"] = sig
        else:
            # An empty signal reaches the agent as the literal 'kill -' argument;
            # drop it so the agent's own TERM default applies.
            args.pop("signal", None)
    elif action in ("quarantine", "fetch"):
        args["path"] = str(args["path"]).strip()
        if action == "fetch":
            args["max_bytes"] = (RESPONSE_FETCH_DEFAULT if "max_bytes" not in args else
                                 _resp_int(args["max_bytes"], "max_bytes", 1, RESPONSE_FETCH_MAX))
    elif action == "service":
        args["name"] = str(args["name"]).strip()
        act = str(args.get("action", "")).strip().lower()
        if act not in RESPONSE_SERVICE_ACTIONS:
            raise ValueError(f"'action' must be one of {', '.join(RESPONSE_SERVICE_ACTIONS)}")
        args["action"] = act
    elif action == "run_script":
        script = str(args["script"])
        if len(script.encode("utf-8")) > RESPONSE_SCRIPT_MAX:
            raise ValueError(f"'script' exceeds {RESPONSE_SCRIPT_MAX} bytes")
        args["script"] = script
        if not _truthy(args.get("confirm")):
            raise ValueError("run_script requires confirm: true")
        args["confirm"] = True
        args["timeout_secs"] = (RESPONSE_SCRIPT_TIMEOUT_DEFAULT if "timeout_secs" not in args else
                                _resp_int(args["timeout_secs"], "timeout_secs", 1,
                                          RESPONSE_SCRIPT_TIMEOUT_MAX))
        if "interpreter" in args:
            args["interpreter"] = str(args["interpreter"]).strip()
        if "args" in args:
            tail = args["args"]
            # The agent takes a list or a string; keep a list intact so an
            # argument containing spaces is not re-split by its shlex pass.
            args["args"] = ([str(x) for x in tail] if isinstance(tail, (list, tuple))
                            else str(tail))
    return args


def _response_actor(request: Request, override: str = "") -> str:
    """Who ran the action.

    A trusted session identity outranks the client-supplied field, so a caller
    cannot attribute its action to someone else; `actor` still names the caller
    for API clients that carry no dashboard session, and 'dashboard' is the
    last resort.
    """
    try:
        # Lazy import: app.py includes this router, so a module-level import cycles.
        from app import _get_authenticated_user
        user = _get_authenticated_user(request) or {}
        named = str(user.get("username") or user.get("email") or "").strip()
        if named:
            return named[:64]
    except Exception:
        pass
    return (str(override or "").strip() or "dashboard")[:64]


def _resp_json(raw, fallback):
    if raw is None or raw == "":
        return fallback
    if isinstance(raw, dict):
        return raw
    try:
        val = json.loads(raw)
    except Exception:
        return fallback
    return val if isinstance(val, type(fallback)) else fallback


def _response_row_out(row: dict) -> dict:
    """Audit row (raw TEXT columns) shaped for the responder UI."""
    args = _resp_json(row.get("args"), {})
    meta = {k: v for k, v in args.items() if k.startswith("_")}
    out = dict(row)
    out["args"] = {k: v for k, v in args.items() if not k.startswith("_")}
    out["result"] = _resp_json(row.get("result"), None)
    out["status"] = row.get("status") or "unknown"
    out["evidence"] = str((meta.get("_evidence") or {}).get("path") or "")
    return out


def _response_rows(agent_id: str, limit: int) -> list[dict]:
    limit = max(1, min(int(limit), 500))
    return [_response_row_out(r) for r in list_responses(agent_id, limit)]


@router.get("/api/agent/lookup")
def api_agent_lookup(host: str = ""):
    """Resolve a finding's host name to an agent key.

    Findings carry a bare hostname (queue details.agent, Defender device) while
    the agent key is '<platform>-<hostname>', so match on the trailing segment
    too; the UI uses `found` to decide whether a Respond affordance is possible.
    Unknown host is not an error.
    """
    want = (host or "").strip().lower()
    miss = {"found": False, "agent_id": "", "name": "", "version": "", "build": "", "online": False}
    if not want:
        return miss
    online = _online_agent_ids()
    for a in _agent_list():
        key = str(a.get("id") or "")
        tail = key.split("-", 1)[-1] if "-" in key else key
        if want in (key.lower(), tail.lower(),
                    str(a.get("hostname") or "").lower(), str(a.get("name") or "").lower()):
            # Two liveness signals, because neither is complete on its own: a WS
            # held by the other uvicorn worker is invisible here, and 10-minute
            # telemetry can be stale for a host that is answering right now.
            return {"found": True, "agent_id": key,
                    "name": a.get("name") or tail,
                    "version": a.get("version") or "",
                    "build": a.get("build") or "",
                    "online": key in online or a.get("status") == "online"}
    return miss


@router.get("/api/agent/respond/actions")
def api_agent_respond_actions():
    """Action catalogue — the single source of truth the SPA renders."""
    return RESPONSE_ACTIONS


@router.post("/api/agent/{agent_id}/respond")
async def api_agent_respond(agent_id: str, request: Request):
    """Run one response action against one endpoint, attributed and audited."""
    try:
        body = await request.json()
    except Exception:
        body = {}
    if not isinstance(body, dict):
        body = {}
    action = str(body.get("action") or "").strip()
    if action not in RESPONSE_ACTIONS:
        allowed = ", ".join(RESPONSE_ACTIONS)
        return JSONResponse(
            {"success": False, "error": f"unknown action '{action}'; allowed: {allowed}"},
            status_code=400)
    try:
        args = _validate_response_args(action, body.get("args"))
    except ValueError as e:
        return JSONResponse({"success": False, "error": str(e)}, status_code=400)

    actor = _response_actor(request, body.get("actor", ""))
    res = _enqueue_and_deliver(agent_id, action, args)
    try:
        record_response(res["id"], agent_id, actor, action, args,
                        case_id=str(body.get("case_id") or ""),
                        queue_id=str(body.get("queue_id") or ""),
                        comment=str(body.get("comment") or "")[:500])
    except Exception as e:
        # The command is already dispatched; a failed audit write must not
        # pretend the action never happened.
        logger.warning("response audit write failed: %s", e)
    # Mirror the EDR page's isolation state so both surfaces agree (the EDR
    # endpoints do the same, unconditionally, for queued commands too).
    if action in ("isolate", "release"):
        try:
            state = _load_isolation()
            if action == "isolate":
                state[agent_id] = {"isolated_at": _now()}
            else:
                state.pop(agent_id, None)
            _save_isolation(state)
        except Exception as e:
            logger.warning("isolation state sync failed: %s", e)
    return {"success": True, "id": res["id"], "delivered": bool(res.get("delivered")),
            "action": action}


@router.get("/api/agent/responses")
def api_agent_responses(limit: int = 50):
    rows = _response_rows("", limit)
    return {"responses": rows, "count": len(rows)}


@router.get("/api/agent/{agent_id}/responses")
def api_agent_responses_for(agent_id: str, limit: int = 50):
    rows = _response_rows(agent_id, limit)
    return {"responses": rows, "count": len(rows)}


def _response_result_summary(action: str, result: dict) -> str:
    """One-line outcome for the finding note (the full payload stays in the row)."""
    if not result.get("success"):
        return str(result.get("error") or "failed")[:200]
    if action == "fetch":
        return f"{result.get('size', 0)} bytes, sha256 {str(result.get('sha256') or '')[:12]}"
    if action == "quarantine":
        return f"quarantined to {result.get('quarantined_to', '')}"
    if action == "service":
        return str(result.get("detail") or "ok")[:200]
    if action == "run_script":
        return f"exit code {result.get('exit_code')}"
    return "ok"


def _store_response_evidence(cmd_id: str, action: str, result: dict) -> str:
    """Write fetched bytes under <deployed dir>/evidence; never into SQLite."""
    if action != "fetch" or not result.get("success") or not result.get("content_b64"):
        return ""
    try:
        blob = base64.b64decode(result["content_b64"])
    except Exception as e:
        logger.warning("evidence decode failed for %s: %s", cmd_id, e)
        return ""
    # The agent supplies the name; keep it a plain filename or a compromised host
    # could write outside the evidence dir.
    name = re.sub(r"[^A-Za-z0-9._-]", "_", str(result.get("name") or ""))[-80:] or "artifact.bin"
    try:
        EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
        path = EVIDENCE_DIR / f"{cmd_id}_{name}"
        path.write_bytes(blob)
    except Exception as e:
        logger.warning("evidence write failed for %s: %s", cmd_id, e)
        return ""
    set_response_meta(cmd_id, {"_evidence": {"path": str(path), "name": name,
                                             "sha256": str(result.get("sha256") or ""),
                                             "size": len(blob), "stored": _now()}})
    return str(path)


def _response_result_hook(cmd_id: str, result: dict) -> None:
    """Tie a landed response result back to the finding it was run from.

    Called from the two result ingress points (WS loop, /api/agent/{id}/result)
    and never from the respond handler: at request time there is no result to
    report, only a queued command.
    """
    if not cmd_id:
        return
    try:
        row = get_response_by_cmd(cmd_id)
        if row is None:
            return
        stored = _resp_json(row.get("args"), {})
        if stored.get("_notified"):
            # Both ingress points can carry the same result; the note must not
            # be appended twice.
            return
        action = str(row.get("action") or "")
        result = result if isinstance(result, dict) else {}
        evidence = _store_response_evidence(cmd_id, action, result)
        text = (f"Response action '{action}' on {row.get('agent_id')} "
                f"{'succeeded' if result.get('success') else 'failed'}: "
                f"{_response_result_summary(action, result)}")
        if evidence:
            text += f" (evidence: {evidence})"
        case_id = str(row.get("case_id") or "")
        if case_id:
            try:
                case = next((c for c in itdr_poller.get_cases() if c.get("id") == case_id), None)
                if case is not None:
                    itdr_poller.update_case(case_id, {
                        "notes": (case.get("notes") or "")
                                 + f"\n[{datetime.now(timezone.utc):%Y-%m-%d %H:%M} {row.get('actor') or 'dashboard'}] {text}",
                        "updated_at": _now()})
            except Exception as e:
                logger.warning("response case note failed: %s", e)
        queue_id = str(row.get("queue_id") or "")
        if queue_id:
            try:
                soc_queue.add_note(queue_id, str(row.get("actor") or "dashboard"), text)
            except Exception as e:
                logger.warning("response queue note failed: %s", e)
        set_response_meta(cmd_id, {"_notified": True})
    except Exception as e:
        logger.warning("response result hook failed: %s", e)


@router.get("/api/edr/summary")
def api_edr_summary():
    agents = _agent_list()
    online_ids = _online_agent_ids()
    linux = [a for a in agents if a["platform"] in ("linux", "ubuntu")]
    windows = [a for a in agents if a["platform"] == "windows"]
    isolation = _load_isolation()
    isolated = [{"agent_id": k, "isolated_at": v.get("isolated_at", "")} for k, v in isolation.items()]
    return {
        "total_agents": len(agents),
        "active_agents": len(online_ids),
        "disconnected_agents": max(0, len(agents) - len(online_ids)),
        "linux_agents": len(linux),
        "windows_agents": len(windows),
        "ssh_reachable": 0,
        "isolated_count": len(isolated),
        "isolated_agents": isolated,
    }


def _load_isolation() -> dict:
    try:
        f = BASE_DIR / "edr_isolation.json"
        if f.exists():
            return json.loads(f.read_text())
    except Exception:
        pass
    return {}


def _save_isolation(state: dict) -> None:
    try:
        (BASE_DIR / "edr_isolation.json").write_text(json.dumps(state, indent=2, default=str))
    except Exception as e:
        logger.warning("isolation save failed: %s", e)


@router.get("/api/edr/audit")
def api_edr_audit(limit: int = 100):
    try:
        f = BASE_DIR / "edr_audit.json"
        if f.exists():
            entries = json.loads(f.read_text())
        else:
            entries = []
    except Exception:
        entries = []
    entries = [e for e in entries if isinstance(e, dict)]
    return {"entries": entries[-limit:]}


@router.get("/api/edr/public-key")
def api_edr_public_key():
    key_path = os.path.expanduser("~/.ssh/id_ed25519.pub")
    try:
        return {"ssh_key": open(key_path).read().strip()}
    except Exception:
        return {"ssh_key": ""}


@router.get("/api/edr/agent/{agent_id}/check-ssh")
def api_edr_check_ssh(agent_id: str):
    telemetry = _load_telemetry()
    info = telemetry.get(agent_id, {})
    data = info.get("data", {}) if isinstance(info.get("data"), dict) else {}
    ip = data.get("ip", "")
    hostname = data.get("system", {}).get("hostname", agent_id)
    if not ip:
        return {"success": False, "error": "No management IP for agent (WS channel only)", "ip": ip, "user": ""}
    try:
        import edr_actions
        return edr_actions.check_ssh_access(agent_id)
    except Exception as e:
        return {"success": False, "error": str(e)[:60], "ip": ip, "user": ""}


@router.get("/api/edr/agent/{agent_id}/deploy-key")
def api_edr_deploy_key(agent_id: str):
    ip = _load_telemetry().get(agent_id, {}).get("data", {}).get("ip", "")
    key = api_edr_public_key().get("ssh_key", "")
    cmd = f"curl -sL https://mc.simplyict.com.au/mission/wazuh-soc.html >/dev/null; echo '{key}' >> ~/.ssh/authorized_keys"
    return {"success": bool(ip), "ip": ip, "user": "root", "command": cmd}


@router.get("/api/edr/agent/{agent_id}/processes")
def api_edr_processes(agent_id: str):
    snap = _edr_agent_snapshot(agent_id)
    procs = snap.get("processes") or []
    if not procs:
        _enqueue_and_deliver(agent_id, "collect")
        return {"processes": [], "error": "Collecting data from agent…"}
    return {"processes": procs}


@router.get("/api/edr/agent/{agent_id}/process-tree")
def api_edr_process_tree(agent_id: str):
    snap = _edr_agent_snapshot(agent_id)
    procs = snap.get("processes") or []
    if not procs:
        _enqueue_and_deliver(agent_id, "collect")
        return {"tree": [], "error": "Collecting data from agent…"}
    tree = []
    by_pid = {}
    for p in procs:
        pid = str(p.get("pid", ""))
        row = {
            "pid": pid,
            "ppid": str(p.get("ppid", p.get("parent_pid", "1"))),
            "cpu": p.get("cpu", 0),
            "command": p.get("command", p.get("name", "")),
            "depth": 0,
            "has_children": False,
        }
        by_pid[pid] = row
        tree.append(row)
    for row in tree:
        parent = by_pid.get(row["ppid"])
        if parent:
            row["depth"] = parent["depth"] + 1
            parent["has_children"] = True
    return {"tree": tree}


@router.get("/api/edr/agent/{agent_id}/persistence")
def api_edr_persistence(agent_id: str):
    snap = _edr_agent_snapshot(agent_id)
    entries = snap.get("persistence") or []
    if not entries:
        _enqueue_and_deliver(agent_id, "collect")
        return {"entries": [], "error": "Collecting data from agent…"}
    return {"entries": entries}


@router.get("/api/edr/agent/{agent_id}/network")
def api_edr_network(agent_id: str):
    snap = _edr_agent_snapshot(agent_id)
    conns = snap.get("network") or []
    if not conns:
        _enqueue_and_deliver(agent_id, "collect")
        return {"connections": [], "error": "Collecting data from agent…"}
    return {"connections": conns}


@router.post("/api/edr/agent/{agent_id}/kill")
async def api_edr_kill(agent_id: str, request: Request):
    body = await request.json()
    pid = body.get("pid", "")
    return _enqueue_and_deliver(agent_id, "kill", {"pid": pid, "signal": body.get("signal", "TERM")})


@router.post("/api/edr/agent/{agent_id}/isolate")
async def api_edr_isolate(agent_id: str):
    state = _load_isolation()
    state[agent_id] = {"isolated_at": _now()}
    _save_isolation(state)
    _enqueue_and_deliver(agent_id, "isolate")
    return {"success": True, "agent_id": agent_id}


@router.post("/api/edr/agent/{agent_id}/release")
async def api_edr_release(agent_id: str):
    state = _load_isolation()
    state.pop(agent_id, None)
    _save_isolation(state)
    _enqueue_and_deliver(agent_id, "release")
    return {"success": True, "agent_id": agent_id}


# ── FIM ───────────────────────────────────────────────────────────────────

@router.get("/api/fim/summary")
def api_fim_summary():
    s = fim_store.get_summary()
    return {
        "total_changes": s.get("total_changes", s.get("total", 0)),
        "by_severity": s.get("by_severity", {}),
        "by_change_type": s.get("by_change_type", {}),
        "watched_paths": s.get("watched_paths", 0),
    }


@router.get("/api/fim/events")
def api_fim_events(limit: int = 100):
    events = fim_store.get_events(filters=None, limit=limit)
    out = []
    for ev in events:
        out.append({
            "filepath": ev.get("filepath", ev.get("path", "")),
            "timestamp": ev.get("timestamp", ev.get("ts", "")),
            "hostname": ev.get("hostname", ev.get("agent", "")),
            "change_type": ev.get("change_type", ev.get("action", "modified")),
            "severity": ev.get("severity", "medium"),
        })
    return {"events": out}


@router.get("/api/fim/config")
def api_fim_config(platform: str = "linux"):
    return {"paths": fim_store.get_config(platform)}


def _fim_index_for_path(platform: str, path: str) -> int | None:
    cfg = fim_store.get_config(platform)
    for i, p in enumerate(cfg):
        if p.get("path") == path:
            return i
    return None


@router.post("/api/fim/config/linux")
async def api_fim_config_add(request: Request):
    body = await request.json()
    paths = fim_store.add_path("linux", {"path": body.get("path", ""),
                                          "severity": body.get("severity", "medium"),
                                          "type": body.get("type", "custom"),
                                          "enabled": True})
    return {"paths": paths}


@router.put("/api/fim/config/linux/{path:path}")
async def api_fim_config_update(path: str, request: Request):
    body = await request.json()
    idx = _fim_index_for_path("linux", path)
    if idx is None:
        return JSONResponse({"error": "path not found"}, status_code=404)
    paths = fim_store.update_path("linux", idx, {"enabled": body.get("enabled", True)})
    return {"paths": paths}


@router.delete("/api/fim/config/linux/{path:path}")
def api_fim_config_delete(path: str):
    idx = _fim_index_for_path("linux", path)
    if idx is None:
        return JSONResponse({"error": "path not found"}, status_code=404)
    paths = fim_store.delete_path("linux", idx)
    return {"paths": paths}


# ── Vulnerabilities ───────────────────────────────────────────────────────

@router.get("/api/vuln/summary")
def api_vuln_summary():
    s = vuln_store.get_summary()
    return {
        "total_findings": s.get("total_findings", s.get("total", 0)),
        "by_severity": s.get("by_severity", {}),
        "cves_in_db": s.get("cves_in_db", len(vuln_store.load_cve_cache())),
        "agents_scanned": s.get("agents_scanned", 0),
    }


@router.get("/api/vuln/findings")
def api_vuln_findings(severity: str = ""):
    findings = vuln_store.get_findings(severity=severity)
    return findings


@router.post("/api/vuln/update-cve")
async def api_vuln_update_cve():
    try:
        result = vuln_store.update_cve_cache()
        return {"fetched": result.get("fetched", result.get("count", 0))}
    except Exception as e:
        return {"fetched": 0, "error": str(e)}


# ── MITRE ─────────────────────────────────────────────────────────────────

@router.get("/api/mitre/matrix")
def api_mitre_matrix():
    return mitre_mapping.get_mitre_matrix()


@router.get("/api/mitre/techniques")
def api_mitre_techniques():
    return mitre_mapping.get_mitre_techniques()


# ── Compliance ────────────────────────────────────────────────────────────

@router.get("/api/compliance/overview")
def api_compliance_overview():
    return compliance_mapping.get_framework_scores()


@router.get("/api/compliance/{framework}")
def api_compliance_detail(framework: str):
    detail = compliance_mapping.get_framework_detail(framework)
    if detail is None:
        return JSONResponse({"error": "framework not found"}, status_code=404)
    return detail


# ── Threat Intel ──────────────────────────────────────────────────────────

_OTX_FILE = BASE_DIR / "otx_data.json"
_TYPE_MAP = {"ip": "IPv4", "domain": "domain", "hash": "MD5", "url": "URL"}


def _otx_iocs() -> list[dict]:
    """Serve IOCs from otx_data.json (offline, no API key) when cache is empty."""
    try:
        if _OTX_FILE.exists():
            data = json.loads(_OTX_FILE.read_text())
            out = []
            for i in data.get("iocs", []):
                t = i.get("type", "")
                label = _TYPE_MAP.get(t)
                if not label and t in ("md5", "sha1", "sha256"):
                    label = t.upper()
                if not label:
                    label = t.title() if t else "other"
                out.append({
                    "indicator": i.get("value", ""),
                    "type": label,
                    "source": "OTX",
                    "description": i.get("category", ""),
                    "tags": [i.get("category", "")] if i.get("category") else [],
                })
            return out
    except Exception:
        pass
    return []


def _threat_summary() -> dict:
    s = threat_intel.get_summary()
    if s.get("total_iocs", 0) > 0:
        return s
    iocs = _otx_iocs()
    if not iocs:
        return s
    by_type: dict[str, int] = {}
    for i in iocs:
        by_type[i["type"]] = by_type.get(i["type"], 0) + 1
    return {
        "total_iocs": len(iocs),
        "by_type": by_type,
        "by_source": {"otx": len(iocs)},
        "last_updated": "2026-07-05T03:00:07+00:00",
        "sources_configured": {"otx": True},
    }


@router.get("/api/threat-intel/summary")
def api_threat_summary():
    return _threat_summary()


@router.get("/api/threat-intel/iocs")
def api_threat_iocs(limit: int = 500, type: str = "", q: str = ""):
    cache = threat_intel.get_iocs(None, limit=limit)
    if cache:
        iocs = cache
    else:
        iocs = _otx_iocs()
    if type:
        iocs = [i for i in iocs if i.get("type") == type]
    if q:
        ql = q.lower()
        iocs = [i for i in iocs if ql in str(i.get("indicator", "")).lower()
                or ql in str(i.get("tags", "")).lower()]
    return {"iocs": iocs[:limit]}


@router.post("/api/threat-intel/update")
async def api_threat_update():
    try:
        return threat_intel.update_iocs()
    except Exception as e:
        return {"status": "error", "message": str(e)}


# ── Rules ─────────────────────────────────────────────────────────────────

def _rule_out(r: dict) -> dict:
    return {
        "id": r.get("id", r.get("rule_id", "")),
        "name": r.get("name", "Rule"),
        "description": r.get("description", ""),
        "severity": ("critical" if r.get("level", 5) >= 12
                     else "high" if r.get("level", 5) >= 8
                     else "medium" if r.get("level", 5) >= 5 else "low"),
        "source": r.get("source", "builtin"),
        "enabled": r.get("enabled", r.get("status", "enabled") == "enabled"),
        "mitre_technique": r.get("mitre_technique", r.get("mitre", "")),
        "conditions": r.get("conditions", {}),
    }


@router.get("/api/rules")
def api_rules(q: str = ""):
    return {"rules": [_rule_out(r) for r in rule_engine.get_rules()]}


@router.post("/api/rules")
async def api_rules_create(request: Request):
    body = await request.json()
    rule = rule_engine.create_rule(body)
    return _rule_out(rule)


@router.put("/api/rules/{rule_id}")
async def api_rules_update(rule_id: str, request: Request):
    body = await request.json()
    rule = rule_engine.update_rule(rule_id, body)
    if rule is None:
        return JSONResponse({"error": "not found"}, status_code=404)
    return _rule_out(rule)


@router.delete("/api/rules/{rule_id}")
def api_rules_delete(rule_id: str):
    return {"success": rule_engine.delete_rule(rule_id)}


@router.post("/api/rules/{rule_id}/toggle")
async def api_rules_toggle(rule_id: str):
    rule = rule_engine.toggle_rule(rule_id)
    if rule is None:
        return JSONResponse({"error": "not found"}, status_code=404)
    return _rule_out(rule)


@router.post("/api/rules/test")
async def api_rules_test(request: Request):
    body = await request.json()
    return rule_engine.test_rule(body)


@router.get("/api/rules/export")
def api_rules_export():
    return rule_engine.export_rules()


@router.post("/api/rules/import/json")
async def api_rules_import_json(request: Request):
    raw = await request.body()
    try:
        data = json.loads(raw.decode("utf-8"))
    except Exception:
        return {"imported": 0, "error": "invalid JSON"}
    rules = data if isinstance(data, list) else data.get("rules", [])
    result = rule_engine.import_rules(rules, overwrite=False)
    return {"imported": result.get("imported", len(rules))}


@router.post("/api/rules/import/sigma")
@router.post("/api/rules/import/xml")
async def api_rules_import_text(request: Request):
    raw = (await request.body()).decode("utf-8", errors="replace")
    try:
        result = rule_engine.import_rules([{"name": "sigma_import", "description": raw[:2000]}], overwrite=False)
        return {"imported": result.get("imported", 1)}
    except Exception:
        return {"imported": 0}


# ── Playbooks ─────────────────────────────────────────────────────────────

@router.get("/api/playbooks")
def api_playbooks():
    return {"playbooks": playbook_engine.get_playbooks()}


@router.get("/api/playbooks/actions")
def api_playbooks_actions():
    return {"actions": playbook_engine.AVAILABLE_ACTIONS}


@router.get("/api/playbooks/audit")
def api_playbooks_audit():
    return {"log": playbook_engine.get_audit_log(), "stats": playbook_engine.get_stats()}


@router.post("/api/playbooks")
async def api_playbooks_create(request: Request):
    body = await request.json()
    return playbook_engine.create_playbook(body)


@router.put("/api/playbooks/{pb_id}")
async def api_playbooks_update(pb_id: str, request: Request):
    body = await request.json()
    pb = playbook_engine.update_playbook(pb_id, body)
    if pb is None:
        return JSONResponse({"error": "not found"}, status_code=404)
    return pb


@router.delete("/api/playbooks/{pb_id}")
def api_playbooks_delete(pb_id: str):
    return {"success": playbook_engine.delete_playbook(pb_id)}


@router.post("/api/playbooks/{pb_id}/toggle")
async def api_playbooks_toggle(pb_id: str):
    pb = playbook_engine.toggle_playbook(pb_id)
    if pb is None:
        return JSONResponse({"error": "not found"}, status_code=404)
    return pb


# ── Skills library (vendored cybersecurity playbooks) ─────────────────────
#
# Route order matters: /api/skills/match is declared before /api/skills/{name} so
# "match" is not swallowed as a skill name.

def event_techniques(obj: dict) -> list[str]:
    """MITRE technique ids carried by a stored defender/ITDR event or case.

    Sources disagree on the key: Graph payloads use `mitreTechniques`, ITDR events
    store `mitre`, cases may use `mitre_attack`; values are lists or comma strings.
    Tolerant by design so triage can call it on any stored record.
    """
    if not isinstance(obj, dict):
        return []
    out = []
    for key in ("mitre", "mitreTechniques", "mitre_attack"):
        val = obj.get(key)
        if not val:
            continue
        if isinstance(val, str):
            parts = val.split(",")
        elif isinstance(val, (list, tuple, set)):
            parts = list(val)
        else:
            continue
        for p in parts:
            tid = str(p).strip()
            if tid and tid not in out:
                out.append(tid)
    return out


@router.get("/api/skills/match")
def api_skills_match(techniques: str = "", detection_type: str = "", q: str = "",
                     limit: int = 3, include_offensive: bool = False):
    """Rank skills against an event/case: technique ids, free text, detection type."""
    matches = skills_lib.match(techniques=techniques, detection_type=detection_type,
                               q=q, limit=limit, include_offensive=include_offensive)
    return {"count": len(matches), "matches": matches}


@router.get("/api/skills/{name}")
def api_skill_get(name: str):
    """One skill record plus the head of its SKILL.md body."""
    rec = skills_lib.get(name)
    if rec is None:
        return JSONResponse({"error": "unknown skill"}, status_code=404)
    return rec


@router.get("/api/skills")
def api_skills(q: str = "", subdomain: str = "", technique: str = "",
               limit: int = 50, include_offensive: bool = False):
    """Bounded browse/search over the index; offensive content stays out by default."""
    skills = skills_lib.search(q=q, subdomain=subdomain, technique=technique,
                               limit=limit, include_offensive=include_offensive)
    idx = skills_lib.load_index()
    return {"count": len(skills), "counts": skills_lib.counts(),
            "source": idx.get("source", ""), "license": idx.get("license", ""),
            "skills": skills}


# ── Reports ───────────────────────────────────────────────────────────────

@router.get("/api/reports")
def api_reports():
    return {"reports": report_generator.list_reports()}


@router.post("/api/reports/generate")
async def api_reports_generate():
    try:
        return report_generator.generate_report()
    except Exception as e:
        return JSONResponse({"error": {"message": str(e)}}, status_code=500)


@router.get("/api/reports/{report_id}/html")
def api_reports_html(report_id: str):
    html = report_generator.get_report_html(report_id)
    if html is None:
        return JSONResponse({"error": "not found"}, status_code=404)
    return HTMLResponse(html)


# ── Settings ──────────────────────────────────────────────────────────────

@router.get("/api/settings")
def api_settings():
    return settings_store.get_settings()


@router.put("/api/settings/integrations/{name}")
async def api_settings_integration(name: str, request: Request):
    body = await request.json()
    return settings_store.update_integration(name, body)


@router.get("/api/tools/virustotal/{hash_value}")
def api_virustotal(hash_value: str):
    try:
        result = settings_store.check_virustotal(hash_value.strip())
        if result is None:
            return {"error": "VirusTotal API key not configured"}
        return result
    except Exception as e:
        return {"error": str(e)}


# ── SOC Queue ─────────────────────────────────────────────────────────────

@router.get("/api/socqueue")
def api_socqueue():
    items = soc_queue.get_queue(None)
    for it in items:
        it["sla_pct"] = it.get("sla_pct", 0)
        it["sla_breached"] = it.get("sla_breached", False)
    return {"items": items}


@router.get("/api/socqueue/summary")
def api_socqueue_summary():
    items = soc_queue.get_queue(None)
    summary = _queue_summary(items)
    notes_count = 0
    try:
        f = BASE_DIR / "soc_queue_notes.json"
        if f.exists():
            data = json.loads(f.read_text())
            notes_count = sum(len(v) for v in data.values()) if isinstance(data, dict) else len(data)
    except Exception:
        pass
    summary["notes_count"] = notes_count
    return summary


@router.post("/api/socqueue/{item_id}/claim")
async def api_socqueue_claim(item_id: str, request: Request):
    body = await request.json()
    ok = soc_queue.claim_item(item_id, body.get("analyst", "analyst"))
    return {"success": ok}


@router.post("/api/socqueue/{item_id}/resolve")
async def api_socqueue_resolve(item_id: str, request: Request):
    try:
        body = await request.json()
    except Exception:
        body = {}
    resolution = str(body.get("resolution") or body.get("notes") or "resolved")
    item = next((q for q in soc_queue.get_queue() if q.get("id") == item_id), None)
    ok = soc_queue.resolve_item(item_id, resolution)
    # A queue decision must stick like one taken on the M365 Defender page: stamp the
    # event (stops re-detection) and close the case it belongs to.
    event_actioned = False
    case_closed = None
    target = ((item or {}).get("details") or {}).get("alert_id") or (item or {}).get("event_id")
    if ok and target:
        event_actioned = bool(itdr_poller.mark_event_decision(target, "resolved", resolution, analyst="queue"))
        for c in itdr_poller.get_cases():
            if c.get("event_id") == target and c.get("status") in ("open", "investigating"):
                itdr_poller.update_case(c["id"], {
                    "status": "resolved",
                    "notes": (c.get("notes") or "") + f"\n[{datetime.now(timezone.utc):%Y-%m-%d %H:%M} queue] {resolution[:500]}",
                    "updated_at": datetime.now(timezone.utc).isoformat()})
                case_closed = c["id"]
                break
    return {"success": ok, "event_actioned": event_actioned, "case_closed": case_closed}


@router.post("/api/socqueue/{item_id}/escalate")
async def api_socqueue_escalate(item_id: str):
    ok = soc_queue.escalate_item(item_id)
    return {"success": ok}


@router.post("/api/socqueue/{item_id}/notes")
async def api_socqueue_notes(item_id: str, request: Request):
    body = await request.json()
    note = soc_queue.add_note(item_id, body.get("author", "analyst"), body.get("text", ""))
    return {"success": note is not None, "note": note}


# ── Platform ──────────────────────────────────────────────────────────────

@router.get("/api/platform/onboarding")
def api_platform_onboarding(org_id: str = "default"):
    """Onboarding state, derived from live data instead of static instructions.

    Every field is read from the running system: enrolled agents (telemetry), the
    published agent artifact (script/exe meta), M365 tenant probes, and SIEM ingest
    counters. The page renders a checklist from `checklist`; commands in `install`
    use the canonical agent base so they work as pasted.
    """
    base = agent_update_base()
    host = base.split("//", 1)[-1].rstrip("/")          # host:port, for --server
    host_ip = host.split(":")[0]                        # bare host, for syslog targets
    script_meta, exe = agent_meta(), exe_meta()
    agents = _agent_list()
    online_ids = _online_agent_ids()
    behind = [a for a in agents if a.get("needs_update")]
    known_platforms = {"windows", "linux", "darwin", "macos", "freebsd"}
    platforms, builds = {}, {}
    for a in agents:
        plat = str(a.get("platform") or "").lower()
        plat = plat if plat in known_platforms else "unknown"   # telemetry keys can yield junk fragments
        platforms[plat] = platforms.get(plat, 0) + 1
        builds[a.get("build", "script")] = builds.get(a.get("build", "script"), 0) + 1
    online = [a for a in agents if a.get("id") in online_ids]

    tenants = []
    for t in itdr_poller.get_tenants():
        perms = itdr_poller.graph_permissions(t)
        mde = itdr_poller.mde_permissions(t)
        tenants.append({"id": t.get("id"), "name": t.get("name"),
                        "configured": itdr_poller.is_configured(t),
                        "identity": perms.get("identity", ""), "xdr": perms.get("defender", ""),
                        "endpoint": mde.get("status", ""), "endpoint_via": mde.get("via", ""),
                        "xdr_missing_roles": perms.get("defender_missing_roles", [])})
    tenant0 = itdr_poller.get_tenants()[0] if itdr_poller.get_tenants() else None
    caps = itdr_poller.write_capabilities(tenant0) if tenant0 else {}
    siem = {}
    try:
        import siem_ingest
        siem = siem_ingest.get_summary()
    except Exception as e:
        logger.warning("onboarding: siem summary failed: %s", e)

    devices_done = len(agents) > 0
    fleet_current = devices_done and not behind
    m365_done = bool(tenants) and all(t["configured"] for t in tenants)
    xdr_done = bool(tenants) and all(t["xdr"] == "ok" for t in tenants)
    logs_done = int(siem.get("total_logs") or 0) > 0
    checklist = [
        {"key": "device_auth", "label": "Device authentication enabled",
         "done": bool(_EDR_WS_KEY), "detail": "agents present the shared key on the WebSocket handshake" if _EDR_WS_KEY else "EDR_WS_KEY is not set — any host that can reach the collector can enrol"},
        {"key": "devices", "label": "At least one device enrolled",
         "done": devices_done, "detail": f"{len(agents)} enrolled · {len(online)} online"},
        {"key": "fleet_current", "label": "Every agent on the published version",
         "done": fleet_current,
         "detail": f"published {script_meta['version']}" + (f" · {len(behind)} behind" if behind else " · all current")},
        {"key": "m365_tenant", "label": "M365 tenant connected",
         "done": m365_done, "detail": f"{len(tenants)} tenant(s) with credentials" if tenants else "no tenant registered"},
        {"key": "m365_xdr", "label": "Defender XDR readable",
         "done": xdr_done, "detail": "SecurityAlert.Read.All + SecurityIncident.Read.All" if xdr_done else "roles not granted for at least one tenant"},
        {"key": "m365_writeback", "label": "Analyst decisions push back to Defender",
         "done": not (caps.get("missing") or []),
         "detail": ("resolved/dismissed items update Defender" if not (caps.get("missing") or [])
                    else "missing: " + ", ".join(caps.get("missing") or []))},
        {"key": "log_sources", "label": "Log source sending events",
         "done": logs_done, "detail": f"{int(siem.get('total_logs') or 0)} events ingested"
                                      + ("" if siem.get("syslog_active") else " · syslog receiver disabled (SIEM_SYSLOG_PORT=0)")},
    ]

    return {
        "organization": org_id,
        "base_url": base,
        "checklist": checklist,
        "progress": {"done": sum(1 for c in checklist if c["done"]), "total": len(checklist)},
        "devices": {
            "enrolled": len(agents), "online": len(online), "offline": len(agents) - len(online),
            "by_platform": platforms, "by_build": builds,
            "behind_count": len(behind),
            "behind": [{"name": a.get("name"), "platform": a.get("platform"),
                        "version": a.get("version"), "latest_version": a.get("latest_version")} for a in behind[:20]],
            "published": {
                "script": {**script_meta, "download": f"{base}{download_path('script')}"},
                "exe": {**exe, "download": f"{base}{download_path('exe')}"} if exe.get("version") else {},
            },
            "device_auth": {"key_configured": bool(_EDR_WS_KEY),
                            "installers_carry_key": True,
                            "header": "X-EDR-Key"},
        },
        "install": {
            "windows_exe": f'cmd /c "curl -o install-exe.cmd {base}/api/agent/install/windows-exe && install-exe.cmd"',
            "windows_script": f'cmd /c "curl -o install.cmd {base}/api/agent/install/windows-batch && install.cmd"',
            "windows_note": "windows_exe needs no Python on the target and is the current fleet default; windows_script installs Python 3.12 first.",
            "linux": f"curl -fsSL {base}/api/agent/download/agent?platform=linux -o /tmp/agent_unified.py && "
                     f"sudo python3 /tmp/agent_unified.py --server {host} --key <EDR_WS_KEY>",
            "linux_note": "No packaged Linux installer yet: run it under systemd (Restart=always) — the agent does not self-install a unit.",
        },
        "m365": {
            "tenants": tenants,
            "write_capabilities": caps,
            "configure_hint": "Identity (ITDR) → Tenants: add tenant_id / client_id / client_secret, then Grant admin consent for the roles listed there.",
            "uri": "#/itdr",
        },
        "log_sources": {
            "http_ingest": {"url": f"{base}/api/siem/ingest",
                            "curl": f"curl -X POST {base}/api/siem/ingest -H 'Content-Type: application/json' "
                                    f"-d '{{\"source\":\"custom\",\"message\":\"hello\",\"severity\":\"info\"}}'",
                            "auth": "none — the endpoint is unauthenticated"},
            "syslog": {"port": siem.get("syslog_port", 0), "active": bool(siem.get("syslog_active")),
                       "target": f"udp://{host_ip}:{siem.get('syslog_port') or 514}"},
            "ingested": int(siem.get("total_logs") or 0),
            "by_source": siem.get("by_source", {}),
        },
    }


@router.post("/api/platform/tokens")
async def api_platform_tokens(request: Request):
    body = await request.json()
    tok = platform_core.create_token(org_id=body.get("org_id", "default"), label=body.get("label", ""))
    return tok


@router.get("/api/platform/orgs")
def api_platform_orgs():
    return {"organizations": platform_core.get_orgs()}


@router.post("/api/platform/orgs")
async def api_platform_orgs_create(request: Request):
    body = await request.json()
    return platform_core.create_org(body.get("name", "New Org"))


@router.delete("/api/platform/orgs/{org_id}")
def api_platform_orgs_delete(org_id: str):
    if org_id == "default":
        return {"success": False, "error": "default org cannot be deleted"}
    return {"success": platform_core.delete_org(org_id)}


@router.get("/api/platform/users")
def api_platform_users():
    return {"users": platform_core.get_users()}


@router.post("/api/platform/users")
async def api_platform_users_create(request: Request):
    body = await request.json()
    return platform_core.add_user(body.get("username", ""), body.get("role", "viewer"),
                                  body.get("org_id", "default"))


@router.patch("/api/platform/users/{user_id}/role")
async def api_platform_users_role(user_id: str, request: Request):
    body = await request.json()
    return {"success": platform_core.update_user_role(user_id, body.get("role", "viewer"))}


@router.get("/api/platform/roles")
def api_platform_roles():
    return {"roles": {k: {"name": v.get("name", k), "permissions": v.get("permissions", [])}
                      for k, v in platform_core.ROLES.items()}}


@router.get("/api/platform/webhooks")
def api_platform_webhooks():
    return {"webhooks": platform_core.get_webhooks()}


@router.post("/api/platform/webhooks")
async def api_platform_webhooks_create(request: Request):
    body = await request.json()
    return platform_core.register_webhook(body.get("url", ""), body.get("events", []))


@router.delete("/api/platform/webhooks/{wh_id}")
def api_platform_webhooks_delete(wh_id: str):
    return {"success": platform_core.delete_webhook(wh_id)}


# ── Autopilot (AI cases) ──────────────────────────────────────────────────

try:
    from ai_resolver import auto_resolve, create_case, list_cases, get_case, update_case, get_stats
except Exception:
    list_cases = get_case = update_case = get_stats = None


def _case_out(c: dict) -> dict:
    mitre = c.get("mitre_technique", c.get("mitre", "") or "")
    alert_ids = c.get("alert_ids", [])
    if isinstance(alert_ids, str):
        try:
            alert_ids = json.loads(alert_ids)
        except Exception:
            alert_ids = [alert_ids]
    events = c.get("events", [])
    if isinstance(events, str):
        try:
            events = json.loads(events)
        except Exception:
            events = []
    if not isinstance(events, list):
        events = []
    return {
        "id": c.get("id", ""),
        "title": c.get("title", "Case"),
        "severity": c.get("severity", "medium"),
        "status": c.get("status", "open"),
        "description": c.get("description", ""),
        "ai_analysis": c.get("ai_analysis", ""),
        "confidence": c.get("confidence", 0),
        "alert_count": len(alert_ids),
        "alert_ids": alert_ids,
        "mitre_technique": mitre,
        "mitre": {"technique_id": mitre, "technique": mitre},
        "events": [{"alert_id": e.get("alert_id", ""), "timestamp": e.get("timestamp", ""),
                    "type": e.get("type", "alert")} for e in events[:50]],
        "entities": c.get("entities", []) if isinstance(c.get("entities"), list) else [],
        "response_plan": c.get("response_plan", []),
        "created_at": c.get("created_at", c.get("ts", "")),
        "updated_at": c.get("updated_at", c.get("created_at", "")),
    }


@router.get("/api/autopilot/cases")
def api_autopilot_cases(limit: int = 100):
    if list_cases is None:
        return {"affected_items": []}
    cases = list_cases()[:limit]
    return {"affected_items": [_case_out(c) for c in cases]}


@router.get("/api/autopilot/stats")
def api_autopilot_stats():
    if get_stats is None:
        return {"last_24h": 0, "critical": 0, "high": 0, "resolved": 0, "avg_triage_time": 0}
    s = get_stats()
    return {
        "last_24h": s.get("last_24h", 0),
        "critical": s.get("critical", 0),
        "high": s.get("high", 0),
        "resolved": s.get("resolved", s.get("resolved_count", 0)),
        "avg_triage_time": s.get("avg_triage_time", 0),
    }


@router.get("/api/autopilot/trends")
def api_autopilot_trends():
    if list_cases is None:
        return {"days": []}
    cases = list_cases()
    days: dict[str, int] = {}
    for i in range(13, -1, -1):
        day = (datetime.now(timezone.utc) - timedelta(days=i)).strftime("%Y-%m-%d")
        days[day] = 0
    for c in cases:
        ts = c.get("created_at", c.get("ts", ""))
        try:
            day = datetime.fromisoformat(str(ts).replace("Z", "+00:00")).strftime("%Y-%m-%d")
            if day in days:
                days[day] += 1
        except Exception:
            continue
    return {"days": [{"date": d, "total": v} for d, v in days.items()]}


@router.get("/api/autopilot/cases/{case_id}")
def api_autopilot_case(case_id: str):
    if get_case is None:
        return JSONResponse({"error": "not found"}, status_code=404)
    c = get_case(case_id)
    if c is None:
        return JSONResponse({"error": "not found"}, status_code=404)
    return _case_out(c)


@router.post("/api/autopilot/cases/{case_id}/approve")
async def api_autopilot_approve(case_id: str):
    c = get_case(case_id) if get_case else None
    if c:
        events = c.get("events", []) + [{
            "type": "approved",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "detail": "Approved by SOC operator",
        }]
        update_case(case_id, {"status": "approved", "events": events})
        return {"status": "ok", "case": {"id": case_id, "status": "approved"}}
    return {"status": "error", "message": "case not found", "case_id": case_id}


@router.post("/api/autopilot/cases/{case_id}/reject")
async def api_autopilot_reject(case_id: str):
    updated = update_case(case_id, {"status": "rejected"}) if update_case else None
    return {"status": "ok", "case": {"id": case_id, "status": "rejected" if updated else "unknown"}}
    # Note: suppression of similar alerts is handled by the AI autopilot scanner
    # (app.py's _add_suppression) — kept here as a plain reject for API parity.


@router.post("/api/autopilot/cases/{case_id}/execute")
async def api_autopilot_execute(case_id: str):
    """Execute a case's response plan in the background (Action Tier Engine).

    Human-gated: only approved cases execute. Tier-1 (reversible) actions are
    auto-executed at case creation; this endpoint runs the Tier-2 (major
    change) remainder after approval. Returns a dry-run preview of the planned
    actions with rollback guidance; the background task updates the case with
    the real results.
    """
    import threading
    from ai_remediate import classify_case, execute_case, rollback_notes, action_tier

    c = get_case(case_id) if get_case else None
    if not c:
        return {"status": "error", "message": "case not found", "case_id": case_id}
    if c.get("status") != "approved":
        return {"status": "error",
                "message": "case must be approved before execution",
                "case_id": case_id, "case_status": c.get("status")}

    tiers = classify_case(c)
    # Approved cases run the human-gated actions; all-Tier-1 plans run in full
    # (legacy cases created before the tier engine have no gated remainder).
    run_all = not tiers["tier2"]
    plan = tiers["tier2"] if tiers["tier2"] else tiers["tier1"]
    preview = [{
        "type": action if isinstance(action, str) else action.get("type", ""),
        "target": "" if isinstance(action, str) else action.get("target", action.get("value", "")),
        "tier": action_tier(action) if run_all else 2,
        "rollback": rollback_notes(action),
    } for action in plan]

    def _run():
        try:
            results = execute_case(c, tier=(None if run_all else 2))
            events = c.get("events", []) + [{
                "type": "executed",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "detail": "Executed %d action(s) after human approval" % len(results),
            }]
            update_case(case_id, {
                "status": "resolved" if results else "in_progress",
                "actions": results,
                "events": events,
                "executed_at": datetime.now(timezone.utc).isoformat(),
            })
            logger.info("Case %s executed: %d action(s)", case_id, len(results))
        except Exception as e:  # noqa: BLE001 — report and fail the case visibly
            logger.error("Case %s execution failed: %s", case_id, e)
            update_case(case_id, {"status": "execution_failed"})

    threading.Thread(target=_run, daemon=True).start()
    return {
        "status": "ok",
        "message": "Execution triggered, running in background",
        "case_id": case_id,
        "plan": preview,
        "tier1_auto_executed": bool(tiers["tier1"]),
        "gated_actions": len(tiers["tier2"]),
    }


# ── Manager / Groups / Events (Wazuh-style synthesis) ─────────────────────

@router.get("/api/manager")
def api_manager():
    """Health of the SOC platform itself (not Wazuh daemons)."""
    import subprocess as _sp

    def svc(name: str) -> str:
        try:
            r = _sp.run(["systemctl", "-q", "is-active", name], capture_output=True, timeout=5)
            return "running" if r.returncode == 0 else "stopped"
        except Exception:
            return "unknown"

    agents = _agent_list()
    online_ids = _online_agent_ids()
    try:
        siem = siem_ingest.get_summary()
        siem_total = siem.get("total_logs", 0)
    except Exception:
        siem_total = 0
    try:
        itdr = itdr_poller.get_summary()
        itdr_total = itdr.get("total_events", 0)
    except Exception:
        itdr_total = 0
    return {"affected_items": [{
        "mission-soc": svc("mission-soc.service"),
        "mission-control-ui": "running",
        "edr-agent": svc("edr-agent.service"),
        "server-monitor": svc("server-monitor.service"),
        "wazuh-agentd": svc("wazuh-agent.service"),
        "name": "manager",
    }]}


@router.get("/api/manager/info")
def api_manager_info():
    return {"affected_items": [{
        "version": "1.1.0",
        "hostname": socket.gethostname(),
        "name": "soc-manager",
        "type": "SOC Platform",
        "cluster_status": "standalone",
        "node_name": "manager",
    }]}


@router.get("/api/groups")
def api_groups():
    agents = _agent_list()
    counts: dict[str, int] = {}
    for a in agents:
        g = a.get("platform", "unknown")
        counts[g] = counts.get(g, 0) + 1
    items = [{"name": k, "count": v} for k, v in sorted(counts.items(), key=lambda x: -x[1])] or [{"name": "default", "count": 0}]
    return {"affected_items": items}


@router.get("/api/events")
def api_events(size: int = 1, filters: str = ""):
    """Wazuh-style events query (AlertDetail page expects affected_items)."""
    alerts = []
    try:
        f = BASE_DIR / "ai_cases.json"
        if f.exists():
            cases = json.loads(f.read_text())
            for c in cases[:5]:
                alerts.append({
                    "id": c.get("id", ""),
                    "timestamp": c.get("created_at", c.get("ts", "")),
                    "rule": {"id": c.get("rule_id", ""), "level": c.get("level", 5),
                             "description": c.get("title", "")},
                    "agent": {"id": c.get("agent_id", ""), "name": c.get("agent_name", "")},
                    "location": c.get("source", ""),
                })
    except Exception:
        pass
    queue_items = soc_queue.get_queue(None)[:3]
    for it in queue_items:
        alerts.append({
            "id": it.get("id", ""),
            "timestamp": it.get("created_at", ""),
            "rule": {"id": "", "level": 5, "description": it.get("title", "")},
            "agent": {"id": "", "name": it.get("source", "")},
            "location": it.get("source", ""),
        })
    return {"affected_items": alerts[:max(1, size)]}


# ── AI chat (SSE) + NL search ─────────────────────────────────────────────

def _nl_answer(query: str) -> dict:
    """Local natural-language intent engine (fallback + SSE content source)."""
    q = query.lower()
    agents = _agent_list()
    online_ids = _online_agent_ids()
    siem = siem_ingest.get_summary()
    itdr = itdr_poller.get_summary()
    queue_items = soc_queue.get_queue(None)

    if any(w in q for w in ("overview", "summary", "status", "dashboard")):
        return {
            "intent": "overview",
            "message": ("Agents: %d total, %d online, %d offline. SIEM: %d logs. "
                        "ITDR: %d events. Queue: %d items.") % (
                len(agents), len(online_ids), max(0, len(agents) - len(online_ids)),
                siem.get("total_logs", 0), itdr.get("total_events", 0), len(queue_items)),
            "results": {"type": "overview",
                        "devices_total": len(agents), "devices_online": len(online_ids),
                        "devices_offline": max(0, len(agents) - len(online_ids)),
                        "alerts_open": len(queue_items), "agents_online": len(online_ids)},
        }
    if any(w in q for w in ("critical", "high", "alert")):
        crit = [i for i in queue_items if i.get("severity") in ("critical", "high")][:10]
        return {
            "intent": "critical_alerts",
            "message": f"{len(crit)} critical/high queue items.",
            "results": {"type": "critical_alerts", "count": len(crit),
                        "items": [{"severity": i.get("severity"), "title": i.get("title", ""),
                                   "site": i.get("source", "")} for i in crit]},
        }
    if any(w in q for w in ("agent", "device", "endpoint", "host")):
        off = [a for a in agents if a["id"] not in online_ids][:10]
        return {
            "intent": "offline_devices",
            "message": f"{len(off)} offline agents.",
            "results": {"type": "offline_devices", "count": len(off),
                        "items": [{"title": a["hostname"], "severity": "high",
                                   "site": a["platform"]} for a in off]},
        }
    return {"intent": "general",
            "message": "I can check SOC overview, critical alerts, and agent/endpoint status. Try 'overview', 'critical alerts', or 'agents'.",
            "results": {"type": "general", "items": []}}


@router.post("/api/nl/search")
async def api_nl_search(request: Request):
    body = await request.json()
    return _nl_answer(body.get("query", ""))


@router.post("/api/ai/chat")
async def api_ai_chat(request: Request):
    body = await request.json()
    query = body.get("query", "")
    answer = _nl_answer(query)

    async def stream():
        text = answer["message"]
        # Emit in small token chunks (client renders streaming text).
        words = text.split(" ")
        for i in range(0, len(words), 3):
            chunk = " ".join(words[i:i + 3])
            yield f"data: {json.dumps({'type': 'token', 'content': chunk + ' '})}\n\n"
            await asyncio.sleep(0.02)
        yield f"data: {json.dumps({'type': 'done'})}\n\n"

    return StreamingResponse(stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# ── Remediation suggest (monitoring backend, graceful fallback) ───────────

@router.get("/remediation-api/remediation/suggest/{alert_id}")
def api_remediation_suggest(alert_id: str):
    # The real remediation engine lives behind the monitoring API (port 8000);
    # fall back to rule-based suggestions so the page never hard-fails.
    title = alert_id
    try:
        f = BASE_DIR / "ai_cases.json"
        if f.exists():
            for c in json.loads(f.read_text()):
                if c.get("id") == alert_id or alert_id in (c.get("alert_ids") or []):
                    title = c.get("title", alert_id)
                    break
    except Exception:
        pass
    return {
        "suggested_actions": [
            {"action": "Isolate host", "detail": "Contain the endpoint while investigating."},
            {"action": "Review logs", "detail": f"Correlate events for: {title[:120]}"},
            {"action": "Update detections", "detail": "Verify rules and IOCs match this alert."},
        ],
        "device": {"ip": "", "hostname": "", "device_type": "endpoint", "status": "UNKNOWN"},
    }


# ═══════════════════════════════════════════════════════
#  Legacy /wazuh-api/* aliases (old wazuh-soc.html)
#
# The legacy HTML page calls /mission/wazuh-api/* which previously proxied to
# the dead SOC API (208.87.135.185:5000).  These routes register BEFORE the
# proxy catch-all in app.py, so the old page now gets live data from the local
# SOC API.  Shapes match what wazuh-soc.html actually reads.
# ═══════════════════════════════════════════════════════

@router.get("/wazuh-api/overview")
def legacy_overview():
    agents = _agent_list()
    online = len(_online_agent_ids())
    vuln = vuln_store.get_vuln_summary() if hasattr(vuln_store, "get_vuln_summary") else vuln_store.get_summary()
    by_platform: dict[str, int] = {}
    for a in agents:
        by_platform[a["platform"]] = by_platform.get(a["platform"], 0) + 1
    try:
        import compliance_mapping as _cm
        scores = _cm.get_framework_scores()
        sca_score = int(round(scores.get("pci_dss", {}).get("overall_score", 50)))
    except Exception:
        sca_score = 50
    return {
        "total_agents": len(agents),
        "active": online,
        "offline": max(0, len(agents) - online),
        "never_connected": 0,
        "vulnerabilities": vuln.get("by_severity", {}),
        "sca_score": sca_score,
        "os_distribution": by_platform,
    }


@router.get("/wazuh-api/events/stats")
def legacy_events_stats():
    sev = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    try:
        f = BASE_DIR / "ai_cases.json"
        if f.exists():
            for c in json.loads(f.read_text()):
                s = str(c.get("severity", "low")).lower()
                key = {"critical": "Critical", "high": "High", "medium": "Medium"}.get(s, "Low")
                sev[key] += 1
    except Exception:
        pass
    queue_items = soc_queue.get_queue(None)
    for it in queue_items:
        s = str(it.get("severity", "low")).lower()
        key = {"critical": "Critical", "high": "High", "medium": "Medium"}.get(s, "Low")
        sev[key] += 1
    return {"severity": sev, "total": sum(sev.values())}


@router.get("/wazuh-api/events")
def legacy_events(size: int = 200, limit: int = 0):
    """Wazuh-style events window (alerts list on the legacy page)."""
    n = size if size > 0 else (limit or 200)
    items = []
    try:
        f = BASE_DIR / "ai_cases.json"
        if f.exists():
            for c in json.loads(f.read_text())[:n]:
                items.append({
                    "id": c.get("id", ""),
                    "timestamp": c.get("created_at", c.get("ts", "")),
                    "rule": {"id": c.get("rule_id", ""), "level": c.get("level", 5),
                             "description": c.get("title", "")},
                    "agent": {"id": c.get("agent_id", ""), "name": c.get("agent_name", "")},
                    "location": c.get("source", ""),
                })
    except Exception:
        pass
    if len(items) < n:
        for it in soc_queue.get_queue(None)[: n - len(items)]:
            items.append({
                "id": it.get("id", ""),
                "timestamp": it.get("created_at", ""),
                "rule": {"id": "", "level": 5, "description": it.get("title", "")},
                "agent": {"id": "", "name": it.get("source", "")},
                "location": it.get("source", ""),
            })
    return {"affected_items": items[:n]}


@router.get("/wazuh-api/agents")
def legacy_agents(limit: int = 500, select: str = ""):
    agents = _agent_list()[:limit]
    if select:
        fields = [f.strip() for f in select.split(",") if f.strip()]
        out = []
        for a in agents:
            row = {}
            for f in fields:
                if f == "os.platform":
                    row["os"] = {"platform": a.get("platform", "unknown")}
                else:
                    row[f] = a.get(f)
            out.append(row)
        return {"affected_items": out}
    return {"affected_items": [{"id": a["id"], "name": a["name"], "ip": a["ip"],
                                "os": {"platform": a["platform"]}, "status": a["status"],
                                "version": a["version"], "lastKeepAlive": a["last_seen"]}
                               for a in agents]}


@router.get("/wazuh-api/overview/sca")
def legacy_overview_sca():
    return {"affected_items": []}


@router.get("/wazuh-api/overview/fim")
def legacy_overview_fim():
    events = fim_store.get_events(filters=None, limit=100)
    items = [{"agent_id": e.get("agent", ""), "file": e.get("path", ""),
              "type": e.get("action", "modified"), "date": e.get("ts", e.get("timestamp", ""))}
             for e in events]
    return {"affected_items": items}


@router.get("/wazuh-api/overview/vulnerabilities")
def legacy_overview_vuln():
    findings = vuln_store.get_findings(severity="", )
    items = [{"severity": f.get("severity", "low"), "cve": f.get("cve", f.get("cve_id", "")),
              "agent_id": f.get("agent_id", f.get("agent", "")),
              "name": f.get("package", f.get("package_name", "")),
              "version": f.get("version", f.get("package_version", ""))} for f in findings]
    return {"affected_items": items}


@router.get("/wazuh-api/mitre")
def legacy_mitre():
    techniques = mitre_mapping.get_mitre_techniques()
    items = techniques.get("techniques", []) if isinstance(techniques, dict) else techniques
    return {"affected_items": [
        {"id": t.get("id", ""), "technique": t.get("id", ""), "description": t.get("description", ""),
         "score": min(100, (t.get("count", 0) or 0) * 20)} for t in items]}


@router.get("/wazuh-api/rules")
def legacy_rules(limit: int = 50):
    rules = rule_engine.get_rules()[:limit]
    items = []
    for r in rules:
        lvl = r.get("level", 5)
        items.append({
            "id": r.get("rule_id", r.get("id", 0)),
            "level": lvl,
            "description": r.get("name", "Rule"),
            "groups": r.get("groups", []) if isinstance(r.get("groups"), list) else [],
        })
    return {"affected_items": items}


@router.get("/wazuh-api/decoders")
def legacy_decoders(limit: int = 50):
    return {"affected_items": []}


@router.get("/wazuh-api/otx/status")
def legacy_otx_status():
    try:
        if _OTX_FILE.exists():
            d = json.loads(_OTX_FILE.read_text())
            return {"enabled": d.get("enabled", True), "total_iocs": d.get("total_iocs", 0),
                    "pulse_count": d.get("pulse_count", 0), "last_updated": d.get("last_updated", ""),
                    "message": d.get("message", "")}
    except Exception:
        pass
    return {"enabled": False, "total_iocs": 0}


@router.get("/wazuh-api/otx/iocs")
def legacy_otx_iocs(type: str = "", q: str = ""):
    iocs = _otx_iocs()
    if type:
        iocs = [i for i in iocs if i.get("type", "").lower() == type.lower()]
    if q:
        ql = q.lower()
        iocs = [i for i in iocs if ql in str(i.get("indicator", "")).lower()]
    return {"total": len(iocs), "iocs": iocs}


@router.post("/wazuh-api/otx/refresh")
async def legacy_otx_refresh():
    try:
        result = threat_intel.update_iocs()
        return result if isinstance(result, dict) else {"status": "ok"}
    except Exception as e:
        return {"status": "error", "message": str(e)}


@router.get("/wazuh-api/otx/download")
def legacy_otx_download():
    rules_path = BASE_DIR / "otx_rules.xml"
    if rules_path.exists():
        return Response(content=rules_path.read_bytes(), media_type="application/xml",
                        headers={"Content-Disposition": "attachment; filename=otx_rules.xml"})
    return JSONResponse({"error": "rules file not found"}, status_code=404)