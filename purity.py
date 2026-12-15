"""Free multi-source IP purity scoring for VPNGate nodes.

Pure scoring (``score_node`` / ``rank_candidates``) is separated from the
network probes (``check_dnsbl`` / ``reverse_dns``) so the logic is unit
testable without DNS. Network probes are exception-safe: any failure is
treated as "no evidence" and never deducts points.
"""
from __future__ import annotations

import concurrent.futures
import ipaddress
import math
import re
import socket
import threading
import time
from typing import Any, Callable, Iterable, Optional

DNSBL_ZONES = ("zen.spamhaus.org", "bl.spamcop.net", "dnsbl.sorbs.net")
CACHE_TTL_SECONDS = 24 * 3600

_cache_lock = threading.Lock()
_dnsbl_cache: dict[str, tuple[float, list[str]]] = {}
_rdns_cache: dict[str, tuple[float, Optional[str]]] = {}

_RESIDENTIAL_RDNS = re.compile(
    r"(dynamic|dial|dhcp|pool|broadband|dsl|fiber|fibre|ftth|cable|"
    r"residential|home|ppp|adsl|vdsl|ocn|bbtec|infoweb|plala|so-net|"
    r"nifty|biglobe|hi-ho|wakwak|commufa|eo\.|zaq|jcom|itscom)",
    re.IGNORECASE,
)
_HOSTING_RDNS = re.compile(
    r"(server|hosting|cloud|vps|dedicated|datacenter|data-center|colo|"
    r"amazonaws|googleusercontent|azure|digitalocean|linode|vultr|ovh|"
    r"hetzner|contabo|racknerd|hostinger|sakura|conoha|vultrusercontent)",
    re.IGNORECASE,
)


def purity_label(score: int) -> str:
    if score >= 85:
        return "纯净"
    if score >= 70:
        return "良好"
    if score >= 50:
        return "一般"
    return "差"


def _num(value: Any) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def score_node(
    node: dict[str, Any],
    dnsbl_hits: Optional[Iterable[str]] = None,
    rdns: Optional[str] = None,
) -> dict[str, Any]:
    """Score one node 0-100. Returns purity_score/label/reasons."""
    score = 50.0
    reasons: list[str] = []
    ip_type = str(node.get("ip_type") or "unknown").strip().lower()
    confidence = str(node.get("ip_type_confidence") or "").strip().lower()

    if ip_type == "residential":
        bonus = {"high": 30, "medium": 22, "low": 12}.get(confidence, 12)
        score += bonus
        reasons.append(f"住宅 IP（置信度 {confidence or 'low'}）+{bonus}")
    elif ip_type == "mobile":
        score += 25
        reasons.append("移动网络 IP +25")
    elif ip_type == "hosting":
        score -= 40
        reasons.append("机房 IP -40")
    elif ip_type == "proxy":
        score -= 35
        reasons.append("代理 IP -35")
    else:
        reasons.append("IP 类型未确认 ±0")

    if node.get("is_proxy"):
        score -= 35
        reasons.append("被标记为代理/VPN/Tor -35")
    if node.get("is_hosting"):
        score -= 30
        reasons.append("被标记为机房托管 -30")
    if node.get("is_mobile") and ip_type != "mobile":
        score += 10
        reasons.append("移动网络标记 +10")

    sessions = node.get("sessions")
    if sessions is not None and str(sessions) != "":
        count = _num(sessions)
        if count <= 5:
            score += 10
            reasons.append(f"当前会话少（{int(count)}）+10")
        elif count <= 20:
            score += 5
            reasons.append(f"当前会话较少（{int(count)}）+5")
        elif count > 50:
            score -= 15
            reasons.append(f"当前会话很多（{int(count)}，疑似被滥用）-15")
        elif count > 20:
            score -= 5
            reasons.append(f"当前会话偏多（{int(count)}）-5")

    speed = _num(node.get("speed"))
    if speed > 0:
        bonus = min(5.0, max(0.0, math.log10(speed) - 6.0) * 2.5)
        if bonus >= 0.5:
            score += bonus
            reasons.append(f"带宽较高 +{bonus:.0f}")
    vpn_score = _num(node.get("score"))
    if vpn_score > 0:
        bonus = min(5.0, max(0.0, math.log10(vpn_score) - 5.0) * 2.5)
        if bonus >= 0.5:
            score += bonus
            reasons.append(f"VPNGate 评分较高 +{bonus:.0f}")

    hits = [str(h) for h in (dnsbl_hits or []) if h]
    if hits:
        penalty = min(50, 25 * len(hits))
        score -= penalty
        reasons.append(f"命中 DNS 黑名单（{'、'.join(hits)}）-{penalty}")

    if rdns:
        if _HOSTING_RDNS.search(rdns):
            score -= 10
            reasons.append(f"反向 DNS 像机房（{rdns}）-10")
        elif _RESIDENTIAL_RDNS.search(rdns):
            score += 5
            reasons.append(f"反向 DNS 像宽带接入（{rdns}）+5")

    final = int(round(max(0.0, min(100.0, score))))
    return {
        "purity_score": final,
        "purity_label": purity_label(final),
        "purity_reasons": reasons,
    }


def _reversed_ipv4(ip: str) -> Optional[str]:
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return None
    if addr.version != 4:
        return None
    return ".".join(reversed(str(addr).split(".")))


def check_dnsbl(
    ip: str,
    resolver: Optional[Callable[[str], Any]] = None,
    zones: Iterable[str] = DNSBL_ZONES,
    timeout: float = 3.0,
    use_cache: bool = True,
) -> list[str]:
    """Return DNSBL zones listing ``ip``. Failures count as not listed.

    Note: Spamhaus may refuse queries coming through public resolvers;
    such refusals surface as DNS errors here and are treated as no hit.
    """
    reversed_ip = _reversed_ipv4(ip)
    if not reversed_ip:
        return []
    if use_cache:
        with _cache_lock:
            cached = _dnsbl_cache.get(str(ip))
            if cached and time.time() - cached[0] < CACHE_TTL_SECONDS:
                return list(cached[1])
    resolve = resolver or socket.gethostbyname

    def query(zone: str) -> Optional[str]:
        try:
            answer = str(resolve(f"{reversed_ip}.{zone}") or "")
        except Exception:
            return None
        # DNSBL listings answer in 127.0.0.0/24 (e.g. 127.0.0.2).
        # Spamhaus answers 127.255.255.252-255 when it refuses the query
        # (public resolver / rate limit); that is an error, not a listing.
        parts = answer.split(".")
        if len(parts) == 4 and parts[0] == "127" and parts[1] == "0" and parts[2] == "0":
            return zone
        return None

    hits: list[str] = []
    zone_list = list(zones)
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, len(zone_list))) as pool:
            futures = {pool.submit(query, zone): zone for zone in zone_list}
            for future in concurrent.futures.as_completed(futures, timeout=timeout + 1):
                try:
                    result = future.result(timeout=timeout)
                except Exception:
                    result = None
                if result:
                    hits.append(result)
    except Exception:
        pass
    hits.sort()
    if use_cache:
        with _cache_lock:
            _dnsbl_cache[str(ip)] = (time.time(), list(hits))
    return hits


def reverse_dns(ip: str, timeout: float = 3.0, use_cache: bool = True) -> Optional[str]:
    """Best-effort PTR lookup; returns None on any failure."""
    try:
        ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return None
    if use_cache:
        with _cache_lock:
            cached = _rdns_cache.get(str(ip))
            if cached and time.time() - cached[0] < CACHE_TTL_SECONDS:
                return cached[1]
    result: Optional[str] = None
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(socket.gethostbyaddr, str(ip))
            hostname = future.result(timeout=timeout)[0]
            result = str(hostname).strip().rstrip(".") or None
            if result == str(ip):
                result = None
    except Exception:
        result = None
    if use_cache:
        with _cache_lock:
            _rdns_cache[str(ip)] = (time.time(), result)
    return result


def enrich_node_purity(node: dict[str, Any], probe_network: bool = True) -> dict[str, Any]:
    """Compute and store purity fields on ``node`` in place."""
    ip = str(node.get("ip") or "")
    hits = check_dnsbl(ip) if probe_network and ip else []
    rdns = reverse_dns(ip) if probe_network and ip else None
    node.update(score_node(node, dnsbl_hits=hits, rdns=rdns))
    node["purity_checked_at"] = int(time.time())
    return node


def _purity_of(node: dict[str, Any]) -> Optional[float]:
    value = node.get("purity_score")
    if value is None or value == "":
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _latency_of(node: dict[str, Any]) -> float:
    latency = _num(node.get("latency_ms")) or _num(node.get("ping"))
    return latency if latency > 0 else 999999.0


def rank_candidates(
    candidates: list[dict[str, Any]],
    ui_cfg: Optional[dict[str, Any]] = None,
) -> list[dict[str, Any]]:
    """Order automatic-connection candidates by the configured strategy.

    - ``purity`` (default): nodes meeting ``purity_min_score`` first, then
      >=50, then other scored nodes, unscored last; within a tier purity
      desc, latency asc. This is the gradual-relaxation behaviour: if no
      node meets the threshold the next tier is used instead of failing.
    - ``balanced``: 0.6 * purity + 0.4 * latency/speed score.
    - ``speed``: legacy latency-first ordering.
    """
    cfg = ui_cfg or {}
    strategy = str(cfg.get("purity_strategy") or "purity").strip().lower()
    try:
        min_score = float(cfg.get("purity_min_score", 70))
    except (TypeError, ValueError):
        min_score = 70.0
    min_score = max(0.0, min(100.0, min_score))
    nodes = list(candidates)

    if strategy == "speed":
        return sorted(
            nodes,
            key=lambda n: (_latency_of(n), -_num(n.get("score")), str(n.get("id") or "")),
        )

    if strategy == "balanced":
        def balanced_key(node: dict[str, Any]) -> tuple:
            purity = _purity_of(node)
            purity_part = purity if purity is not None else 40.0
            latency = _latency_of(node)
            latency_score = max(0.0, min(100.0, 100.0 - latency / 5.0)) if latency < 999999 else 0.0
            speed = _num(node.get("speed"))
            speed_score = min(100.0, max(0.0, (math.log10(speed) - 6.0) * 50.0)) if speed > 0 else 0.0
            combined = 0.6 * purity_part + 0.4 * ((latency_score + speed_score) / 2.0)
            return (-combined, latency, str(node.get("id") or ""))

        return sorted(nodes, key=balanced_key)

    def purity_key(node: dict[str, Any]) -> tuple:
        purity = _purity_of(node)
        if purity is None:
            tier = 3
            purity_value = -1.0
        elif purity >= min_score:
            tier = 0
            purity_value = purity
        elif purity >= 50:
            tier = 1
            purity_value = purity
        else:
            tier = 2
            purity_value = purity
        return (tier, -purity_value, _latency_of(node), str(node.get("id") or ""))

    return sorted(nodes, key=purity_key)


def exit_is_impure(info: dict[str, Any]) -> bool:
    """Conservative exit check: only switch on clear evidence."""
    if not info:
        return False
    if str(info.get("ip_type") or "").lower() == "hosting":
        return True
    if info.get("is_proxy") or info.get("is_hosting"):
        return True
    purity = _purity_of(info)
    return purity is not None and purity < 40
