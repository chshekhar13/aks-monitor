"""
AKS Activity Monitor - Backend
Complete implementation with all improvements.
Runs inside AKS cluster using in-cluster ServiceAccount credentials.
"""

import asyncio
import fnmatch
import gzip
import json
import logging
import os
import re
import time
from collections import defaultdict, deque
from datetime import datetime
from pathlib import Path

import httpx
import yaml
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel
from typing import Optional
from starlette.middleware.cors import CORSMiddleware

# ─── Config ───────────────────────────────────────────────────────────────────

ACTIVITY_NAME           = os.getenv("ACTIVITY_NAME", "").strip().replace(" ", "-")
NAMESPACES              = [n.strip() for n in os.getenv("NAMESPACES", "default").split(",")]
HIGH_PRIORITY_NAMESPACES= [n.strip() for n in os.getenv("HIGH_PRIORITY_NAMESPACES", "production").split(",")]
INGRESS_NAMESPACE       = os.getenv("INGRESS_NAMESPACE", "app-routing-system")
PATTERNS_FILE           = os.getenv("PATTERNS_FILE", "/config/patterns.yaml")
DATA_DIR                = Path(os.getenv("DATA_DIR", "/data"))
ROOT_PATH               = os.getenv("ROOT_PATH", "/aks/monitor")
POLL_INTERVAL           = int(os.getenv("POLL_INTERVAL", "5"))
SNAPSHOT_INTERVAL       = int(os.getenv("SNAPSHOT_INTERVAL", "60"))
BACKFILL_TARGET_MINUTES = int(os.getenv("BACKFILL_TARGET_MINUTES", "30"))
BACKFILL_MAX_LINES      = int(os.getenv("BACKFILL_MAX_LINES", "20000"))
BACKFILL_MIN_LINES      = int(os.getenv("BACKFILL_MIN_LINES", "500"))
BACKFILL_STAGGER_SEC    = float(os.getenv("BACKFILL_STAGGER_SEC", "0.5"))
FLOOD_THRESHOLD         = int(os.getenv("FLOOD_THRESHOLD", "500"))
FLOOD_CONSECUTIVE       = int(os.getenv("FLOOD_CONSECUTIVE", "3"))
INGRESS_GAP_SECONDS     = int(os.getenv("INGRESS_GAP_SECONDS", "30"))
MAX_SESSION_MB          = int(os.getenv("MAX_SESSION_MB", "500"))
AUTO_CAPTURE_STOP_MINS  = int(os.getenv("AUTO_CAPTURE_STOP_MINS", "10"))
ROTATION_CHECK_INTERVAL = 60

# ─── Event classification ─────────────────────────────────────────────────────

CRITICAL_REASONS = {
    "OOMKilling", "OOMKilled", "BackOff", "CrashLoopBackOff",
    "Failed", "FailedMount", "FailedScheduling", "Evicted",
    "NodeNotReady", "Killing", "FailedCreate", "FailedAttachVolume",
    "FailedDetachVolume", "NetworkNotReady",
}

IMPORTANT_REASONS = {
    "Unhealthy", "NodeDiskPressure", "NodeMemoryPressure",
    "ScalingReplicaSet", "NodePIDPressure", "Preempting",
    "TopologyAwareHintsDisabled",
}

NOISE_REASONS = {
    "Pulled", "Pulling", "Created", "Started", "Scheduled",
    "SuccessfulCreate", "SuccessfulDelete", "Killing",
    "SuccessfulAttachVolume", "NodeAllocatableEnforced",
    "SandboxChanged", "Pulled",
}

def classify_event(reason: str, etype: str) -> str:
    if reason in CRITICAL_REASONS:
        return "critical"
    if reason in IMPORTANT_REASONS:
        return "important"
    if reason in NOISE_REASONS:
        return "noise"
    if etype == "Warning":
        return "important"
    return "noise"

# ─── Session folder ───────────────────────────────────────────────────────────

ts           = datetime.utcnow().strftime("%Y%m%d-%H%M")
session_name = f"{ACTIVITY_NAME}_{ts}" if ACTIVITY_NAME else ts
SESSION_DIR  = DATA_DIR / f"incidents/{session_name}"

for sub in ["snapshots", "matched", "previous", "rotation-recovery",
            "full-capture/manual", "full-capture/deployments"]:
    (SESSION_DIR / sub).mkdir(parents=True, exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s"
)
log = logging.getLogger("aks-monitor")
log.info(f"Session: {SESSION_DIR}")

# ─── Kubernetes in-cluster client ─────────────────────────────────────────────

SA_TOKEN = Path("/var/run/secrets/kubernetes.io/serviceaccount/token")
SA_CA    = Path("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")
K8S_HOST = f"https://{os.getenv('KUBERNETES_SERVICE_HOST')}:{os.getenv('KUBERNETES_SERVICE_PORT')}"

def k8s_headers():
    return {"Authorization": f"Bearer {SA_TOKEN.read_text().strip()}"}

def k8s_client(timeout_read: float = 300.0):
    return httpx.AsyncClient(
        base_url=K8S_HOST,
        headers=k8s_headers(),
        verify=str(SA_CA),
        timeout=httpx.Timeout(30.0, read=timeout_read),
    )

# ─── Patterns ─────────────────────────────────────────────────────────────────

def load_patterns():
    if not Path(PATTERNS_FILE).exists():
        log.warning(f"No patterns file at {PATTERNS_FILE}, using defaults")
        return [
            {"name": "Connection Timeout",   "pods": ["*"], "grep": "connection timed out|connect timeout",  "severity": "critical"},
            {"name": "OOM / Memory",         "pods": ["*"], "grep": "OOMKilled|OutOfMemoryError",            "severity": "critical"},
            {"name": "Upstream 5xx",         "pods": ["*"], "grep": "upstream.*50[0-9]|502 Bad Gateway",     "severity": "critical"},
            {"name": "DB Connection Failed", "pods": ["*"], "grep": "dial tcp.*refused",                     "severity": "critical"},
            {"name": "Panic / Fatal",        "pods": ["*"], "grep": "panic:|PANIC|FATAL",                    "severity": "critical"},
            {"name": "Auth Failures",        "pods": ["*"], "grep": "401 Unauthorized|403 Forbidden",        "severity": "warning"},
            {"name": "Retry / Backoff",      "pods": ["*"], "grep": "retry|backoff|back-off",                "severity": "warning"},
        ]
    with open(PATTERNS_FILE) as f:
        data = yaml.safe_load(f)
    return data.get("patterns", [])

PATTERNS = load_patterns()

for p in PATTERNS:
    p["_re"]    = re.compile(p["grep"], re.IGNORECASE)
    p["_count"] = 0

def match_patterns(pod_name: str, ns: str, line: str):
    hits = []
    for p in PATTERNS:
        pod_match = any(fnmatch.fnmatch(pod_name, g) for g in p.get("pods", ["*"]))
        if pod_match and p["_re"].search(line):
            p["_count"] += 1
            hits.append({
                "name":     p["name"],
                "severity": p["severity"],
                "count":    p["_count"],
            })
    return hits

# ─── State ────────────────────────────────────────────────────────────────────

state = {
    "nodes":          [],
    "pods":           [],
    "deployments":    [],
    "hpas":           [],
    "events":         [],        # critical + important only, capped 500
    "noise_events":   [],        # noise events, capped 200, shown on demand
    "pattern_counts": {p["name"]: 0 for p in PATTERNS},
    "pattern_timeline": {p["name"]: [] for p in PATTERNS},  # [{t, count}]
    "alerts":         [],
    "session":        session_name,
    "activity":       ACTIVITY_NAME or "unnamed",
    "namespaces":     NAMESPACES,
    "ingress_ns":     INGRESS_NAMESPACE,
    "start_time":     datetime.utcnow().isoformat(),
    "pod_metrics":    {},        # pod_name -> {cpu_m, mem_mi}
    "node_metrics":   {},        # node_name -> {cpu_pct, mem_pct}
    "ingress_health": {
        "status":       "unknown",
        "last_log_time": None,
        "gap_detected": False,
        "rate_5xx_60s": 0,
        "upstream_refused_60s": 0,
    },
}

# Per-pod tracking
pod_restart_counts   = {}   # uid -> restart_count
pod_log_rates        = {}   # pod_name -> deque of timestamps
pod_flood_streaks    = {}   # pod_name -> int (consecutive high-rate checks)
pod_capture_hashes   = {}   # pod_name -> set of line hashes
pod_stream_mode      = {}   # pod_name -> "live" | "polling" | "watching"
pod_full_capture     = {}   # pod_name -> bool (write raw logs to disk)
pod_full_capture_fds = {}   # pod_name -> open gzip file handle

# Deployment capture tracking
deploy_capture       = {}   # "ns/name" -> {"active": bool, "stop_at": timestamp|None}
deploy_prev_state    = {}   # "ns/name" -> {"updated": int, "ready": int, "desired": int}

# Event dedup
event_keys           = {}   # "object-reason" -> index in state["events"]

# Ingress log timestamps for gap detection
ingress_log_times    = deque(maxlen=100)
ingress_5xx_times    = deque(maxlen=500)
ingress_refused_times= deque(maxlen=500)

connected_clients: list[WebSocket] = []

# ─── Disk helpers ─────────────────────────────────────────────────────────────

def jsonl_append(path: Path, obj: dict):
    with open(path, "a") as f:
        f.write(json.dumps(obj) + "\n")

def session_size_mb() -> float:
    try:
        return sum(
            f.stat().st_size for f in SESSION_DIR.rglob("*") if f.is_file()
        ) / (1024 * 1024)
    except Exception:
        return 0.0

def within_disk_limit() -> bool:
    return session_size_mb() < MAX_SESSION_MB * 0.95

# ─── Broadcast ────────────────────────────────────────────────────────────────

async def broadcast(msg: dict):
    dead = []
    data = json.dumps(msg)
    for ws in connected_clients:
        try:
            await ws.send_text(data)
        except Exception:
            dead.append(ws)
    for ws in dead:
        if ws in connected_clients:
            connected_clients.remove(ws)

# ─── Worker 1: State poller ───────────────────────────────────────────────────

async def state_poller():
    last_snap = 0.0
    async with k8s_client() as client:
        while True:
            try:
                await poll_once(client)
                now = time.time()
                if now - last_snap >= SNAPSHOT_INTERVAL:
                    write_snapshot()
                    last_snap = now
            except Exception as e:
                log.error(f"State poll error: {e}")
            await asyncio.sleep(POLL_INTERVAL)

async def poll_once(client):
    # Nodes
    r = await client.get("/api/v1/nodes")
    nodes = parse_nodes(r.json().get("items", []))

    # Pods, deployments, HPAs per namespace
    pods_all    = []
    deploys_all = []
    hpas_all    = []

    all_ns = list(set(NAMESPACES + [INGRESS_NAMESPACE]))

    for ns in all_ns:
        r = await client.get(f"/api/v1/namespaces/{ns}/pods")
        if r.status_code == 200:
            pods_all.extend(r.json().get("items", []))

        if ns in NAMESPACES:
            r = await client.get(f"/apis/apps/v1/namespaces/{ns}/deployments")
            if r.status_code == 200:
                deploys_all.extend(r.json().get("items", []))

            r = await client.get(f"/apis/autoscaling/v2/namespaces/{ns}/horizontalpodautoscalers")
            if r.status_code == 200:
                hpas_all.extend(r.json().get("items", []))

    pods    = parse_pods(pods_all)
    deploys = parse_deployments(deploys_all)
    hpas    = parse_hpas(hpas_all)

    # Metrics Server — pods
    r = await client.get("/apis/metrics.k8s.io/v1beta1/pods")
    if r.status_code == 200:
        for pm in r.json().get("items", []):
            name = pm["metadata"]["name"]
            containers = pm.get("containers", [])
            cpu_total = sum(parse_cpu(c.get("usage", {}).get("cpu", "0")) for c in containers)
            mem_total = sum(parse_mem(c.get("usage", {}).get("memory", "0")) for c in containers)
            state["pod_metrics"][name] = {"cpu_m": cpu_total, "mem_mi": mem_total}

    # Metrics Server — nodes
    r = await client.get("/apis/metrics.k8s.io/v1beta1/nodes")
    if r.status_code == 200:
        for nm in r.json().get("items", []):
            nname = nm["metadata"]["name"]
            cpu_used = parse_cpu(nm.get("usage", {}).get("cpu", "0"))
            mem_used = parse_mem(nm.get("usage", {}).get("memory", "0"))
            # find allocatable
            node_obj = next((n for n in nodes if n["name"] == nname), None)
            if node_obj:
                cpu_alloc = parse_cpu(node_obj.get("allocatable_cpu", "0"))
                mem_alloc = parse_mem(node_obj.get("allocatable_mem", "0"))
                state["node_metrics"][nname] = {
                    "cpu_pct": round(cpu_used / cpu_alloc * 100) if cpu_alloc else 0,
                    "mem_pct": round(mem_used / mem_alloc * 100) if mem_alloc else 0,
                    "cpu_used_m": cpu_used,
                    "mem_used_mi": mem_used,
                    "cpu_alloc_m": cpu_alloc,
                    "mem_alloc_mi": mem_alloc,
                }

    # Detect pod restarts
    for pod in pods:
        uid           = pod["uid"]
        prev_restarts = pod_restart_counts.get(uid, -1)
        curr_restarts = pod["restarts"]
        if prev_restarts != -1 and curr_restarts > prev_restarts:
            alert = {
                "type":     "restart",
                "pod":      pod["name"],
                "ns":       pod["namespace"],
                "restarts": curr_restarts,
                "time":     datetime.utcnow().isoformat(),
            }
            state["alerts"].append(alert)
            await broadcast({"type": "alert", "data": alert})
            asyncio.create_task(grab_previous_logs(pod["name"], pod["namespace"]))
        pod_restart_counts[uid] = curr_restarts

    # Detect rollouts
    for d in deploys:
        key      = f"{d['namespace']}/{d['name']}"
        prev     = deploy_prev_state.get(key, {})
        updated  = d.get("updated", 0) or 0
        desired  = d.get("desired", 0) or 0
        ready    = d.get("ready",   0) or 0

        rollout_started = (
            prev and
            updated < desired and
            (prev.get("updated", desired) >= prev.get("desired", desired) or
             prev.get("ready", desired) >= prev.get("desired", desired))
        )

        if rollout_started and key not in deploy_capture:
            # Auto start capture
            deploy_capture[key] = {"active": True, "stop_at": None, "name": d["name"], "ns": d["namespace"]}
            (SESSION_DIR / f"full-capture/deployments/{d['name']}").mkdir(parents=True, exist_ok=True)
            # Enable capture for all pods of this deployment
            dep_pods = [p for p in pods if
                        p.get("labels", {}).get("app") == d["name"] or
                        any(d["name"] in p["name"] for p in pods if p["namespace"] == d["namespace"])]
            for dp in dep_pods:
                if dp["namespace"] == d["namespace"] and d["name"] in dp["name"]:
                    enable_full_capture(dp["name"], dp["namespace"], source=f"deployments/{d['name']}")
            await broadcast({
                "type": "alert",
                "data": {
                    "type":    "rollout_capture_started",
                    "deploy":  d["name"],
                    "ns":      d["namespace"],
                    "image":   d.get("images", [""])[0],
                    "time":    datetime.utcnow().isoformat(),
                }
            })

        # Rollout completed — start stop timer
        if key in deploy_capture and deploy_capture[key]["active"]:
            if ready >= desired and updated >= desired and desired > 0:
                if deploy_capture[key]["stop_at"] is None:
                    stop_at = time.time() + (AUTO_CAPTURE_STOP_MINS * 60)
                    deploy_capture[key]["stop_at"] = stop_at
                    await broadcast({
                        "type": "alert",
                        "data": {
                            "type":    "rollout_complete",
                            "deploy":  d["name"],
                            "ns":      d["namespace"],
                            "stop_in": AUTO_CAPTURE_STOP_MINS,
                            "time":    datetime.utcnow().isoformat(),
                        }
                    })
            # Check if stop timer expired
            stop_at = deploy_capture[key].get("stop_at")
            if stop_at and time.time() > stop_at:
                stop_deploy_capture(key)
                await broadcast({
                    "type": "alert",
                    "data": {
                        "type":   "capture_stopped",
                        "deploy": d["name"],
                        "ns":     d["namespace"],
                        "time":   datetime.utcnow().isoformat(),
                    }
                })

        deploy_prev_state[key] = {"updated": updated, "desired": desired, "ready": ready}

    state["nodes"]       = nodes
    state["pods"]        = pods
    state["deployments"] = deploys
    state["hpas"]        = hpas

    await broadcast({
        "type":        "state_update",
        "nodes":       nodes,
        "pods":        pods,
        "deployments": deploys,
        "hpas":        hpas,
        "pod_metrics": state["pod_metrics"],
        "node_metrics": state["node_metrics"],
        "ingress_health": state["ingress_health"],
        "deploy_capture": {k: {"active": v["active"], "stop_at": v.get("stop_at")}
                           for k, v in deploy_capture.items()},
    })

def write_snapshot():
    if not within_disk_limit():
        log.warning("Disk limit reached, skipping snapshot")
        return
    snap = {
        "timestamp":     datetime.utcnow().isoformat(),
        "nodes":         state["nodes"],
        "pods":          state["pods"],
        "deployments":   state["deployments"],
        "hpas":          state["hpas"],
        "pattern_counts": state["pattern_counts"],
        "node_metrics":  state["node_metrics"],
        "pod_metrics":   state["pod_metrics"],
        "alerts":        state["alerts"][-20:],
        "events":        state["events"][:50],
        "ingress_health": state["ingress_health"],
    }
    ts_str    = datetime.utcnow().strftime("%H%M%S")
    snap_path = SESSION_DIR / f"snapshots/snapshot_{ts_str}.json"
    content   = json.dumps(snap, indent=2).encode()
    with gzip.open(str(snap_path) + ".gz", "wb") as f:
        f.write(content)

# ─── Parse helpers ────────────────────────────────────────────────────────────

def parse_nodes(items):
    result = []
    for n in items:
        meta        = n.get("metadata", {})
        status      = n.get("status", {})
        spec        = n.get("spec", {})
        conditions  = {c["type"]: c["status"] for c in status.get("conditions", [])}
        labels      = meta.get("labels", {})
        taints      = spec.get("taints", [])
        allocatable = status.get("allocatable", {})
        result.append({
            "name":             meta.get("name"),
            "ready":            conditions.get("Ready") == "True",
            "memory_pressure":  conditions.get("MemoryPressure") == "True",
            "disk_pressure":    conditions.get("DiskPressure") == "True",
            "pid_pressure":     conditions.get("PIDPressure") == "True",
            "zone":             labels.get("topology.kubernetes.io/zone", "unknown"),
            "region":           labels.get("topology.kubernetes.io/region", "unknown"),
            "instance_type":    labels.get("node.kubernetes.io/instance-type", "unknown"),
            "taints":           taints,
            "allocatable_cpu":  allocatable.get("cpu", "0"),
            "allocatable_mem":  allocatable.get("memory", "0"),
        })
    return result

SYSTEM_NAMESPACES = {"kube-system", "app-routing-system", "aks-monitor",
                     "gatekeeper-system", "kube-public", "kube-node-lease"}

def parse_pods(items):
    result = []
    for p in items:
        meta   = p.get("metadata", {})
        spec   = p.get("spec", {})
        status = p.get("status", {})
        cs     = status.get("containerStatuses", [])
        ns     = meta.get("namespace", "")

        restarts    = sum(c.get("restartCount", 0) for c in cs)
        term_reason = None
        for c in cs:
            last = c.get("lastState", {}).get("terminated", {})
            if last:
                term_reason = last.get("reason")

        # Requests sum across containers
        cpu_req = 0
        mem_req = 0
        for c in spec.get("containers", []):
            req = c.get("resources", {}).get("requests", {})
            cpu_req += parse_cpu(req.get("cpu", "0"))
            mem_req += parse_mem(req.get("memory", "0"))

        # Tolerations
        tolerations = [t.get("key", "") for t in spec.get("tolerations", [])]

        result.append({
            "name":              meta.get("name"),
            "uid":               meta.get("uid"),
            "namespace":         ns,
            "node":              spec.get("nodeName", ""),
            "status":            status.get("phase", "Unknown"),
            "restarts":          restarts,
            "termination_reason": term_reason,
            "age":               meta.get("creationTimestamp"),
            "labels":            meta.get("labels", {}),
            "is_system":         ns in SYSTEM_NAMESPACES,
            "cpu_req_m":         cpu_req,
            "mem_req_mi":        mem_req,
            "tolerations":       tolerations,
            "stream_mode":       pod_stream_mode.get(meta.get("name"), "polling"),
            "capturing":         pod_full_capture.get(meta.get("name"), False),
        })
    return result

def parse_deployments(items):
    result = []
    for d in items:
        meta       = d.get("metadata", {})
        spec       = d.get("spec", {})
        status     = d.get("status", {})
        containers = spec.get("template", {}).get("spec", {}).get("containers", [])
        images     = [c.get("image", "") for c in containers]
        key        = f"{meta.get('namespace')}/{meta.get('name')}"
        cap        = deploy_capture.get(key, {})
        result.append({
            "name":       meta.get("name"),
            "namespace":  meta.get("namespace"),
            "desired":    spec.get("replicas", 0),
            "ready":      status.get("readyReplicas", 0),
            "updated":    status.get("updatedReplicas", 0),
            "available":  status.get("availableReplicas", 0),
            "images":     images,
            "strategy":   spec.get("strategy", {}).get("type", ""),
            "capturing":  cap.get("active", False),
            "stop_at":    cap.get("stop_at"),
        })
    return result

def parse_hpas(items):
    result = []
    for h in items:
        meta   = h.get("metadata", {})
        spec   = h.get("spec", {})
        status = h.get("status", {})
        metrics_status = []
        for m in status.get("currentMetrics", []):
            mtype = m.get("type", "")
            if mtype == "Resource":
                r = m.get("resource", {})
                metrics_status.append({
                    "type":    r.get("name"),
                    "current": r.get("current", {}).get("averageUtilization"),
                    "target":  None,
                })
        # Get target from spec
        for m in spec.get("metrics", []):
            mtype = m.get("type", "")
            if mtype == "Resource":
                r = m.get("resource", {})
                tgt = r.get("target", {})
                for ms in metrics_status:
                    if ms["type"] == r.get("name"):
                        ms["target"] = tgt.get("averageUtilization")

        conditions = status.get("conditions", [])
        last_scale = status.get("lastScaleTime")

        result.append({
            "name":             meta.get("name"),
            "namespace":        meta.get("namespace"),
            "target_name":      spec.get("scaleTargetRef", {}).get("name"),
            "min_replicas":     spec.get("minReplicas", 1),
            "max_replicas":     spec.get("maxReplicas", 1),
            "current_replicas": status.get("currentReplicas", 0),
            "desired_replicas": status.get("desiredReplicas", 0),
            "metrics":          metrics_status,
            "last_scale_time":  last_scale,
            "conditions":       [{"type": c.get("type"), "reason": c.get("reason"),
                                  "message": c.get("message")} for c in conditions],
        })
    return result

def parse_cpu(cpu_str: str) -> int:
    """Return millicores as int."""
    if not cpu_str or cpu_str == "0":
        return 0
    cpu_str = str(cpu_str)
    if cpu_str.endswith("m"):
        return int(cpu_str[:-1])
    if cpu_str.endswith("n"):
        return int(int(cpu_str[:-1]) / 1_000_000)
    try:
        return int(float(cpu_str) * 1000)
    except Exception:
        return 0

def parse_mem(mem_str: str) -> int:
    """Return mebibytes as int."""
    if not mem_str or mem_str == "0":
        return 0
    mem_str = str(mem_str)
    units = {"Ki": 1/1024, "Mi": 1, "Gi": 1024, "Ti": 1024*1024,
             "K": 1/1024*1000/1024, "M": 1000/1024, "G": 1000*1000/1024/1024}
    for suffix, factor in units.items():
        if mem_str.endswith(suffix):
            return int(float(mem_str[:-len(suffix)]) * factor)
    try:
        return int(int(mem_str) / (1024 * 1024))
    except Exception:
        return 0

def node_capacity_analysis(nodes, pods):
    """
    Returns per-node capacity info excluding system pods,
    checking taints for scheduling eligibility.
    """
    result = []
    for node in nodes:
        node_name    = node["name"]
        node_taints  = {t.get("key") for t in node.get("taints", [])}
        metrics      = state["node_metrics"].get(node_name, {})

        # App pods only on this node
        app_pods = [p for p in pods
                    if p["node"] == node_name and not p["is_system"]]
        sys_pods = [p for p in pods
                    if p["node"] == node_name and p["is_system"]]

        # Remaining capacity
        cpu_alloc = metrics.get("cpu_alloc_m", parse_cpu(node.get("allocatable_cpu", "0")))
        mem_alloc = metrics.get("mem_alloc_mi", parse_mem(node.get("allocatable_mem", "0")))
        cpu_used  = sum(p.get("cpu_req_m", 0) for p in app_pods + sys_pods)
        mem_used  = sum(p.get("mem_req_mi", 0) for p in app_pods + sys_pods)
        cpu_free  = max(0, cpu_alloc - cpu_used)
        mem_free  = max(0, mem_alloc - mem_used)

        # Average app pod requests for estimation
        avg_cpu_req = (sum(p.get("cpu_req_m", 0) for p in app_pods) / len(app_pods)
                       if app_pods else 250)
        avg_mem_req = (sum(p.get("mem_req_mi", 0) for p in app_pods) / len(app_pods)
                       if app_pods else 256)

        pods_by_cpu = int(cpu_free / avg_cpu_req) if avg_cpu_req else 0
        pods_by_mem = int(mem_free / avg_mem_req) if avg_mem_req else 0
        est_more    = min(pods_by_cpu, pods_by_mem)

        result.append({
            "node":          node_name,
            "zone":          node.get("zone", "unknown"),
            "taints":        list(node_taints),
            "app_pod_count": len(app_pods),
            "sys_pod_count": len(sys_pods),
            "cpu_free_m":    cpu_free,
            "mem_free_mi":   mem_free,
            "cpu_alloc_m":   cpu_alloc,
            "mem_alloc_mi":  mem_alloc,
            "est_more_pods": est_more,
            "bottleneck":    "cpu" if pods_by_cpu < pods_by_mem else "mem",
            "taint_warning": len(node_taints) > 0,
        })
    return result

# ─── Worker 2: Event watcher ──────────────────────────────────────────────────

async def event_watcher():
    all_ns = list(set(NAMESPACES + [INGRESS_NAMESPACE]))
    tasks  = [asyncio.create_task(_watch_ns_events(ns)) for ns in all_ns]
    await asyncio.gather(*tasks)

async def _watch_ns_events(ns: str):
    while True:
        try:
            async with k8s_client() as client:
                async with client.stream(
                    "GET",
                    f"/api/v1/namespaces/{ns}/events?watch=true&timeoutSeconds=3600"
                ) as r:
                    async for line in r.aiter_lines():
                        if not line:
                            continue
                        evt = json.loads(line)
                        obj = evt.get("object", {})
                        reason  = obj.get("reason", "")
                        etype   = obj.get("type", "Normal")
                        tier    = classify_event(reason, etype)
                        ev = {
                            "type":      etype,
                            "reason":    reason,
                            "message":   obj.get("message", ""),
                            "object":    obj.get("involvedObject", {}).get("name", ""),
                            "kind":      obj.get("involvedObject", {}).get("kind", ""),
                            "namespace": ns,
                            "count":     obj.get("count", 1),
                            "time":      (obj.get("lastTimestamp") or
                                         obj.get("eventTime") or
                                         datetime.utcnow().isoformat()),
                            "tier":      tier,
                        }
                        # Dedup
                        ekey = f"{ev['object']}-{ev['reason']}"
                        if tier != "noise":
                            existing_idx = event_keys.get(ekey)
                            if existing_idx is not None and existing_idx < len(state["events"]):
                                existing = state["events"][existing_idx]
                                if existing["object"] == ev["object"]:
                                    existing["count"] = ev["count"]
                                    existing["time"]  = ev["time"]
                                    await broadcast({"type": "event", "data": ev, "update": True})
                                    continue
                            state["events"].insert(0, ev)
                            event_keys[ekey] = 0
                            state["events"]  = state["events"][:500]
                            if etype == "Warning":
                                jsonl_append(SESSION_DIR / "events.jsonl", ev)
                        else:
                            state["noise_events"].insert(0, ev)
                            state["noise_events"] = state["noise_events"][:200]

                        await broadcast({"type": "event", "data": ev})
        except Exception as e:
            log.error(f"Event watch {ns}: {e}, retry in 5s")
            await asyncio.sleep(5)

# ─── Worker 3: Log manager ────────────────────────────────────────────────────

async def log_manager():
    running_tailers  = {}
    tailer_stagger_n = 0

    while True:
        try:
            current_pods = set()
            all_ns       = list(set(NAMESPACES + [INGRESS_NAMESPACE]))

            async with k8s_client() as client:
                for ns in all_ns:
                    r = await client.get(f"/api/v1/namespaces/{ns}/pods")
                    if r.status_code != 200:
                        continue
                    for p in r.json().get("items", []):
                        name  = p["metadata"]["name"]
                        phase = p.get("status", {}).get("phase", "")
                        if phase not in ("Running", "Pending"):
                            continue
                        key = f"{ns}/{name}"
                        current_pods.add(key)

                        # Determine initial mode
                        if ns == INGRESS_NAMESPACE:
                            mode = "live"
                        elif ns in HIGH_PRIORITY_NAMESPACES:
                            mode = "live"
                        else:
                            mode = "polling"

                        pod_stream_mode[name] = pod_stream_mode.get(name, mode)

                        if key not in running_tailers or running_tailers[key].done():
                            await asyncio.sleep(tailer_stagger_n * BACKFILL_STAGGER_SEC)
                            tailer_stagger_n += 1
                            task = asyncio.create_task(
                                tail_pod_logs(ns, name, is_ingress=(ns == INGRESS_NAMESPACE))
                            )
                            running_tailers[key] = task

            # Reset stagger counter after initial batch
            tailer_stagger_n = 0

            # Cancel tailers for gone pods
            for key in list(running_tailers.keys()):
                if key not in current_pods:
                    if not running_tailers[key].done():
                        running_tailers[key].cancel()
                    del running_tailers[key]
                    pod_name = key.split("/", 1)[1]
                    pod_stream_mode.pop(pod_name, None)

        except Exception as e:
            log.error(f"Log manager: {e}")

        await asyncio.sleep(10)

async def tail_pod_logs(ns: str, pod: str, is_ingress: bool = False):
    log.info(f"Tailer starting: {ns}/{pod} ingress={is_ingress}")
    captured_hashes = set()
    pod_capture_hashes[pod] = captured_hashes
    flood_streak    = 0
    line_timestamps = deque(maxlen=600)
    last_rot_check  = time.time()

    # Adaptive backfill — reset rate tracking after, so backfill doesn't trigger flood
    backfill_lines = await calculate_backfill(ns, pod)
    await pull_log_snapshot(ns, pod, captured_hashes, label="initial",
                            lines=backfill_lines)
    # Reset timestamps after backfill so flood detection starts fresh
    line_timestamps.clear()
    last_rot_check = time.time()

    async with k8s_client(timeout_read=86400) as client:
        while True:
            try:
                mode = pod_stream_mode.get(pod, "polling")

                if mode == "polling" and not is_ingress:
                    # Periodic pull mode — sleep then pull
                    await asyncio.sleep(60)
                    await pull_log_snapshot(ns, pod, captured_hashes,
                                            label="periodic", lines=500)
                    continue

                # Live stream mode
                pod_stream_mode[pod] = "live" if pod_stream_mode.get(pod) != "watching" else "watching"

                async with client.stream(
                    "GET",
                    f"/api/v1/namespaces/{ns}/pods/{pod}/log"
                    f"?follow=true&timestamps=true&tailLines=50"
                ) as r:
                    async for raw_line in r.aiter_lines():
                        if not raw_line:
                            continue

                        now = time.time()
                        line_timestamps.append(now)

                        # Rate in last 10s
                        rate = sum(1 for t in line_timestamps if now - t <= 10)

                        # Ingress gap tracking
                        if is_ingress:
                            ingress_log_times.append(now)
                            state["ingress_health"]["last_log_time"] = now
                            state["ingress_health"]["gap_detected"]  = False

                        # Flood detection — sustained, skip new pods (startup burst is expected)
                        pod_obj = next((p for p in state["pods"] if p["name"] == pod), None)
                        pod_age_secs = 0
                        if pod_obj and pod_obj.get("age"):
                            try:
                                age_ts = pod_obj["age"]
                                if not age_ts.endswith("Z"):
                                    age_ts += "Z"
                                pod_age_secs = (datetime.utcnow() - datetime.fromisoformat(
                                    age_ts.replace("Z", "+00:00")).replace(tzinfo=None)).total_seconds()
                            except Exception:
                                pass

                        if rate > FLOOD_THRESHOLD and pod_age_secs > 120:  # ignore first 2 minutes
                            flood_streak += 1
                            if flood_streak >= FLOOD_CONSECUTIVE:
                                flood_streak = 0
                                if within_disk_limit():
                                    await pull_log_snapshot(ns, pod, captured_hashes,
                                                            label="flood-recovery",
                                                            lines=5000)
                                alert = {
                                    "type": "log_flood",
                                    "pod":  pod, "ns": ns,
                                    "rate": rate,
                                    "time": datetime.utcnow().isoformat(),
                                }
                                state["alerts"].append(alert)
                                await broadcast({"type": "alert", "data": alert})
                        else:
                            flood_streak = 0

                        # Rotation check
                        if now - last_rot_check > ROTATION_CHECK_INTERVAL:
                            await rotation_check(ns, pod, captured_hashes)
                            last_rot_check = now

                        # Pattern match
                        # Skip pattern matching on monitor's own infrastructure traffic
                        if is_ingress and ('/aks/monitor' in raw_line or '"/ws' in raw_line):
                            hits = []
                        else:
                            hits = match_patterns(pod, ns, raw_line)
                        for hit in hits:
                            entry = {
                                "pod":      pod, "ns": ns,
                                "line":     raw_line,
                                "time":     datetime.utcnow().isoformat(),
                                "pattern":  hit["name"],
                                "severity": hit["severity"],
                                "count":    hit["count"],
                            }
                            safe = hit["name"].lower().replace(" ", "-").replace("/", "-")
                            if within_disk_limit():
                                jsonl_append(SESSION_DIR / f"matched/{safe}.jsonl", entry)
                            state["pattern_counts"][hit["name"]] = hit["count"]

                            # Timeline
                            timeline = state["pattern_timeline"][hit["name"]]
                            t_entry  = {"t": datetime.utcnow().isoformat(), "count": hit["count"], "pod": pod}
                            timeline.append(t_entry)
                            if len(timeline) > 2000:
                                timeline.pop(0)

                            # Auto upgrade to watching mode
                            if pod_stream_mode.get(pod) == "polling":
                                pod_stream_mode[pod] = "watching"
                                await broadcast({
                                    "type": "pod_mode_change",
                                    "pod":  pod, "ns": ns,
                                    "mode": "watching",
                                    "reason": hit["name"],
                                })

                            await broadcast({"type": "pattern_hit", "data": entry})

                        # Ingress 5xx / refused tracking
                        if is_ingress:
                            line_lower = raw_line.lower()
                            if re.search(r'" [5]\d{2} ', raw_line):
                                ingress_5xx_times.append(now)
                            if "connection refused" in line_lower or "upstream timed out" in line_lower:
                                ingress_refused_times.append(now)
                            # Update rolling counts
                            state["ingress_health"]["rate_5xx_60s"] = sum(
                                1 for t in ingress_5xx_times if now - t <= 60)
                            state["ingress_health"]["upstream_refused_60s"] = sum(
                                1 for t in ingress_refused_times if now - t <= 60)
                            fives = state["ingress_health"]["rate_5xx_60s"]
                            refused = state["ingress_health"]["upstream_refused_60s"]
                            if fives > 10 or refused > 5:
                                state["ingress_health"]["status"] = "red"
                            elif fives > 2 or refused > 1:
                                state["ingress_health"]["status"] = "yellow"
                            else:
                                state["ingress_health"]["status"] = "green"

                        # Full capture write
                        if pod_full_capture.get(pod) and within_disk_limit():
                            fd = pod_full_capture_fds.get(pod)
                            if fd:
                                try:
                                    fd.write((raw_line + "\n").encode())
                                except Exception:
                                    pass

                        # Broadcast to browser — only if pattern hit or user viewing
                        if hits:
                            await broadcast({"type": "log_line", "pod": pod, "ns": ns, "line": raw_line, "hit": True})
                        elif _is_pod_being_viewed(pod):
                            await broadcast({"type": "log_line", "pod": pod, "ns": ns, "line": raw_line, "hit": False})

            except asyncio.CancelledError:
                log.info(f"Tailer cancelled: {ns}/{pod}")
                close_full_capture(pod)
                return
            except Exception as e:
                log.warning(f"Log tail {ns}/{pod}: {e}, retry 3s")
                await asyncio.sleep(3)

# Active pod view tracking
active_pod_views: set = set()

def _is_pod_being_viewed(pod: str) -> bool:
    return pod in active_pod_views

async def calculate_backfill(ns: str, pod: str) -> int:
    """Sample 100 lines to estimate log rate, return appropriate backfill count."""
    try:
        async with k8s_client() as client:
            r = await client.get(
                f"/api/v1/namespaces/{ns}/pods/{pod}/log"
                f"?tailLines=100&timestamps=true"
            )
            if r.status_code != 200:
                return BACKFILL_MIN_LINES

            lines = [l for l in r.text.strip().splitlines() if l]
            if len(lines) < 2:
                return BACKFILL_MIN_LINES

            # Parse first and last timestamp
            def extract_ts(line):
                parts = line.split(" ", 1)
                try:
                    return datetime.fromisoformat(parts[0].replace("Z", "+00:00"))
                except Exception:
                    return None

            t_first = extract_ts(lines[0])
            t_last  = extract_ts(lines[-1])
            if not t_first or not t_last:
                return BACKFILL_MIN_LINES

            span_secs = max(1, (t_last - t_first).total_seconds())
            rate_per_min = (len(lines) / span_secs) * 60

            target_lines = int(rate_per_min * BACKFILL_TARGET_MINUTES)
            result = max(BACKFILL_MIN_LINES, min(BACKFILL_MAX_LINES, target_lines))
            log.info(f"Backfill {pod}: rate={rate_per_min:.0f}/min, pulling {result} lines")
            return result
    except Exception:
        return BACKFILL_MIN_LINES

async def pull_log_snapshot(ns: str, pod: str, captured: set,
                            label: str = "snapshot", lines: int = 5000):
    if not within_disk_limit():
        return
    try:
        async with k8s_client() as client:
            r = await client.get(
                f"/api/v1/namespaces/{ns}/pods/{pod}/log"
                f"?tailLines={lines}&timestamps=true"
            )
            if r.status_code != 200:
                return
            new_lines = []
            for line in r.text.splitlines():
                h = hash(line)
                if h not in captured:
                    captured.add(h)
                    new_lines.append(line)
                    if len(captured) > 100_000:
                        captured.clear()
            if new_lines:
                ts_str = datetime.utcnow().strftime("%H%M%S")
                out    = SESSION_DIR / f"rotation-recovery/{pod}_{label}_{ts_str}.log.gz"
                with gzip.open(str(out), "wt") as f:
                    f.write("\n".join(new_lines))
                log.info(f"Saved {len(new_lines)} lines: {pod} ({label})")
    except Exception as e:
        log.error(f"Snapshot pull {ns}/{pod}: {e}")

async def rotation_check(ns: str, pod: str, captured: set):
    await pull_log_snapshot(ns, pod, captured, label="rotation-check", lines=2000)

async def grab_previous_logs(pod: str, ns: str):
    try:
        async with k8s_client() as client:
            r = await client.get(
                f"/api/v1/namespaces/{ns}/pods/{pod}/log"
                f"?previous=true&timestamps=true"
            )
            if r.status_code == 200 and r.text.strip():
                ts_str = datetime.utcnow().strftime("%H%M%S")
                out    = SESSION_DIR / f"previous/{pod}_{ts_str}.log.gz"
                with gzip.open(str(out), "wt") as f:
                    f.write(r.text)
                log.info(f"Previous logs saved: {pod}")
                await broadcast({
                    "type": "alert",
                    "data": {
                        "type": "previous_captured",
                        "pod":  pod, "ns": ns,
                        "file": out.name,
                        "size": out.stat().st_size,
                        "time": datetime.utcnow().isoformat(),
                    }
                })
    except Exception as e:
        log.error(f"Previous logs {pod}: {e}")

# ─── Ingress gap detector ─────────────────────────────────────────────────────

async def ingress_gap_detector():
    while True:
        await asyncio.sleep(5)
        last = state["ingress_health"].get("last_log_time")
        if last and (time.time() - last) > INGRESS_GAP_SECONDS:
            if not state["ingress_health"]["gap_detected"]:
                state["ingress_health"]["gap_detected"] = True
                state["ingress_health"]["status"]       = "red"
                gap_secs = int(time.time() - last)
                alert = {
                    "type":     "ingress_gap",
                    "gap_secs": gap_secs,
                    "time":     datetime.utcnow().isoformat(),
                }
                state["alerts"].append(alert)
                await broadcast({"type": "alert", "data": alert})

# ─── Full capture helpers ─────────────────────────────────────────────────────

def enable_full_capture(pod: str, ns: str, source: str = "manual"):
    if pod_full_capture.get(pod):
        return
    ts_str   = datetime.utcnow().strftime("%H%M%S")
    out_dir  = SESSION_DIR / f"full-capture/{source}"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"{pod}_{ts_str}.log.gz"
    try:
        fd = gzip.open(str(out_path), "wb")
        pod_full_capture[pod]     = True
        pod_full_capture_fds[pod] = fd
        log.info(f"Full capture started: {pod} → {out_path}")
    except Exception as e:
        log.error(f"Full capture open {pod}: {e}")

def disable_full_capture(pod: str):
    pod_full_capture[pod] = False
    close_full_capture(pod)

def close_full_capture(pod: str):
    fd = pod_full_capture_fds.pop(pod, None)
    if fd:
        try:
            fd.close()
        except Exception:
            pass

def stop_deploy_capture(key: str):
    cap = deploy_capture.get(key, {})
    if not cap.get("active"):
        return
    cap["active"]  = False
    cap["stop_at"] = None
    # Disable capture for all pods of this deployment
    deploy_name = cap.get("name", "")
    for pod_name, capturing in list(pod_full_capture.items()):
        if capturing and deploy_name in pod_name:
            disable_full_capture(pod_name)
    log.info(f"Deploy capture stopped: {key}")

# ─── Summary ──────────────────────────────────────────────────────────────────

def generate_summary():
    duration = datetime.utcnow() - datetime.fromisoformat(state["start_time"])
    lines    = [
        "# AKS Monitor Session Summary",
        "",
        f"**Activity:** {state['activity']}",
        f"**Session:** {session_name}",
        f"**Namespaces:** {', '.join(NAMESPACES)}",
        f"**Duration:** {str(duration).split('.')[0]}",
        f"**Started:** {state['start_time']}",
        f"**Ended:** {datetime.utcnow().isoformat()}",
        "",
        "## Pattern Hits",
    ]
    for name, count in state["pattern_counts"].items():
        lines.append(f"- **{name}**: {count} hits")

    lines += ["", "## Alerts"]
    for a in state["alerts"][-50:]:
        lines.append(f"- `{a['time']}` [{a['type']}] {a.get('pod','')} {a.get('message','')}")

    lines += ["", "## Warning Events"]
    for e in [ev for ev in state["events"] if ev["type"] == "Warning"][:30]:
        lines.append(f"- `{e['time']}` [{e['reason']}] {e['object']}: {e['message']}")

    lines += ["", "## Deployment Captures"]
    for key, cap in deploy_capture.items():
        lines.append(f"- {key}: {'active' if cap['active'] else 'completed'}")

    lines += ["", "## Captured Files"]
    for f in SESSION_DIR.rglob("*"):
        if f.is_file():
            size = f.stat().st_size / 1024
            lines.append(f"- `{f.relative_to(SESSION_DIR)}` ({size:.1f} KB)")

    lines += ["", f"## Disk Usage: {session_size_mb():.1f} MB / {MAX_SESSION_MB} MB limit"]

    (SESSION_DIR / "summary.md").write_text("\n".join(lines))
    log.info("Summary written")

# ─── API model ────────────────────────────────────────────────────────────────

class ApiRequest(BaseModel):
    action:       str
    pod:          Optional[str] = None
    ns:           Optional[str] = None
    name:         Optional[str] = None
    pattern_name: Optional[str] = None
    filename:     Optional[str] = None

# ─── FastAPI app ──────────────────────────────────────────────────────────────

app = FastAPI(root_path=ROOT_PATH)

@app.get("/")
@app.get("/aks/monitor")
@app.get("/aks/monitor/")
async def index():
    return HTMLResponse(Path("/app/dashboard.html").read_text())

# ─── Unified GET handler — all reads go through /api?action=xxx ───────────────

@app.get("/api")
async def api_get(action: str = "", pattern_name: str = "",
                  filename: str = "", limit: int = 200):

    if action == "state":
        cap_analysis = node_capacity_analysis(state["nodes"], state["pods"])
        return {
            **state,
            "capacity":       cap_analysis,
            "session_mb":     round(session_size_mb(), 2),
            "deploy_capture": {k: {"active": v["active"], "name": v.get("name"),
                                   "ns": v.get("ns"), "stop_at": v.get("stop_at")}
                               for k, v in deploy_capture.items()},
        }

    elif action == "patterns":
        return [{"name": p["name"], "severity": p["severity"],
                 "grep": p["grep"], "pods": p["pods"],
                 "count": p["_count"],
                 "timeline": state["pattern_timeline"].get(p["name"], [])}
                for p in PATTERNS]

    elif action == "matched":
        safe = pattern_name.lower().replace(" ", "-").replace("/", "-")
        path = SESSION_DIR / f"matched/{safe}.jsonl"
        if not path.exists():
            return []
        lines = path.read_text().strip().splitlines()
        return [json.loads(l) for l in lines[-limit:]]

    elif action == "noise_events":
        return state["noise_events"]

    elif action == "previous":
        files = list((SESSION_DIR / "previous").glob("*.gz"))
        return [{"name": f.name, "size": f.stat().st_size,
                 "time": datetime.fromtimestamp(f.stat().st_mtime).isoformat()}
                for f in sorted(files, key=lambda x: x.stat().st_mtime, reverse=True)]

    elif action == "previous_content":
        path = SESSION_DIR / f"previous/{filename}"
        if not path.exists():
            return JSONResponse({"error": "not found"}, status_code=404)
        with gzip.open(str(path), "rt") as f:
            return {"content": f.read(), "filename": filename}

    elif action == "captures":
        result    = {"manual": [], "deployments": {}}
        manual_dir = SESSION_DIR / "full-capture/manual"
        if manual_dir.exists():
            for f in sorted(manual_dir.glob("*.gz"),
                            key=lambda x: x.stat().st_mtime, reverse=True):
                result["manual"].append({"name": f.name, "size": f.stat().st_size})
        deploy_dir = SESSION_DIR / "full-capture/deployments"
        if deploy_dir.exists():
            for d in deploy_dir.iterdir():
                if d.is_dir():
                    result["deployments"][d.name] = [
                        {"name": f.name, "size": f.stat().st_size}
                        for f in sorted(d.glob("*.gz"),
                                        key=lambda x: x.stat().st_mtime, reverse=True)
                    ]
        return result

    elif action == "snapshots":
        files = sorted((SESSION_DIR / "snapshots").glob("*.gz"),
                       key=lambda x: x.stat().st_mtime)
        return [{"name": f.name, "size": f.stat().st_size,
                 "time": datetime.fromtimestamp(f.stat().st_mtime).isoformat()}
                for f in files]

    elif action == "disk":
        return {"session_mb": round(session_size_mb(), 2), "limit_mb": MAX_SESSION_MB}

    elif action == "capacity":
        return node_capacity_analysis(state["nodes"], state["pods"])

    return {}

# ─── Unified POST handler — all writes go through /api with JSON body ─────────

@app.post("/api")
@app.post("/")
async def api_post(req: ApiRequest):

    if req.action == "pod_view":
        active_pod_views.add(req.pod)
        if pod_stream_mode.get(req.pod) == "polling":
            pod_stream_mode[req.pod] = "live"
        return {"status": "ok"}

    elif req.action == "pod_unview":
        active_pod_views.discard(req.pod)
        return {"status": "ok"}

    elif req.action == "pod_capture_start":
        enable_full_capture(req.pod, req.ns or "default", source="manual")
        return {"status": "capturing"}

    elif req.action == "pod_capture_stop":
        disable_full_capture(req.pod)
        return {"status": "stopped"}

    elif req.action == "deploy_capture_start":
        key = f"{req.ns}/{req.name}"
        deploy_capture[key] = {"active": True, "stop_at": None,
                               "name": req.name, "ns": req.ns}
        (SESSION_DIR / f"full-capture/deployments/{req.name}").mkdir(
            parents=True, exist_ok=True)
        for pod in state["pods"]:
            if pod["namespace"] == req.ns and req.name in pod["name"]:
                enable_full_capture(pod["name"], req.ns,
                                    source=f"deployments/{req.name}")
        return {"status": "capturing"}

    elif req.action == "deploy_capture_stop":
        stop_deploy_capture(f"{req.ns}/{req.name}")
        await broadcast({
            "type": "alert",
            "data": {
                "type":   "capture_stopped",
                "deploy": req.name,
                "ns":     req.ns,
                "time":   datetime.utcnow().isoformat(),
            }
        })
        return {"status": "stopped"}

    elif req.action == "stop":
        for pod in list(pod_full_capture_fds.keys()):
            close_full_capture(pod)
        generate_summary()
        return {"status": "stopped", "session": session_name,
                "disk_mb": round(session_size_mb(), 2)}

    return {"error": "unknown action"}

# ─── WebSocket ────────────────────────────────────────────────────────────────

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()
    connected_clients.append(websocket)
    cap_analysis = node_capacity_analysis(state["nodes"], state["pods"])
    await websocket.send_text(json.dumps({
        "type":     "init",
        "state":    state,
        "patterns": [{"name": p["name"], "severity": p["severity"],
                      "count": p["_count"],
                      "timeline": state["pattern_timeline"].get(p["name"], [])}
                     for p in PATTERNS],
        "capacity": cap_analysis,
        "deploy_capture": {k: {"active": v["active"], "name": v.get("name"),
                               "ns": v.get("ns"), "stop_at": v.get("stop_at")}
                           for k, v in deploy_capture.items()},
        "session_mb": round(session_size_mb(), 2),
    }))
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        if websocket in connected_clients:
            connected_clients.remove(websocket)

# ─── Startup ──────────────────────────────────────────────────────────────────

@app.on_event("startup")
async def startup():
    log.info(f"AKS Monitor starting — session: {session_name}")
    log.info(f"Namespaces: {NAMESPACES}")
    log.info(f"High priority: {HIGH_PRIORITY_NAMESPACES}")
    log.info(f"Ingress namespace: {INGRESS_NAMESPACE}")
    log.info(f"Patterns: {len(PATTERNS)}")

    async with k8s_client() as client:
        try:
            await poll_once(client)
            write_snapshot()
            log.info("Initial snapshot written")
        except Exception as e:
            log.error(f"Initial snapshot failed: {e}")

    asyncio.create_task(state_poller())
    asyncio.create_task(event_watcher())
    asyncio.create_task(log_manager())
    asyncio.create_task(ingress_gap_detector())

@app.on_event("shutdown")
async def shutdown():
    for pod in list(pod_full_capture_fds.keys()):
        close_full_capture(pod)
    generate_summary()
    log.info("AKS Monitor stopped")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "monitor:app",
        host="0.0.0.0",
        port=8080,
        ws="websockets",
        ws_ping_interval=20,
        ws_ping_timeout=20,
        reload=True,
    )