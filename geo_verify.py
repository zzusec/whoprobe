"""出口 IP 位置的两项独立核验：运营商自报的 Geofeed 与 Globalping 多地反向测距。

两项都只是线索，不参与纯净度评分：Geofeed 是网络方自报（VPN 服务商也会填虚拟位置）；
反向测距只能给出距离上限，且多数家宽不回应 ping。
"""
from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import math
import os
import re
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from typing import Any

import egress_intel as intel

GEOFEED_MAX_BYTES = 10 * 1024 * 1024  # Cloudflare 的文件约 6 MB
GEOFEED_DEADLINE = 8.0
RIR_HOSTS = {"rdap.arin.net", "rdap.db.ripe.net", "rdap.apnic.net", "rdap.lacnic.net", "rdap.afrinic.net", "rdap.registro.br"}
GEOFEED_RE = re.compile(r"^\s*geofeed:?\s+(https://\S+)", re.I)
_FEED_CACHE = intel.SimpleTTLCache(maxsize=8, ttl_sec=3600.0)
_GEOFEED_CACHE = intel.SimpleTTLCache(maxsize=2048, ttl_sec=21600.0)

GLOBALPING_API = "https://api.globalping.io/v1/measurements"
# 登记国 2 个点 + 分散各洲的固定点；每个点消耗 1 次额度（匿名每小时 250 次）。
ANCHORS = ("US", "DE", "HK", "JP", "SG")
KM_PER_RTT_MS = 100.0  # 光纤约 200 km/ms，往返折半，是距离上限而非估计值
GEO_SLACK_KM = 800.0  # IP 库与探测点登记位置的误差
_PING_CACHE = intel.SimpleTTLCache(maxsize=4096, ttl_sec=21600.0)
_ping_cooldown_until = 0.0

_POOL = concurrent.futures.ThreadPoolExecutor(max_workers=8, thread_name_prefix="geoverify")
_INFLIGHT: dict[str, concurrent.futures.Future[Any]] = {}
_INFLIGHT_LOCK = threading.Lock()


def _shared(key: str, fn: Any, *args: Any) -> concurrent.futures.Future[Any]:
    """同一目标的并发请求合并为一次，避免重复消耗额度。"""
    with _INFLIGHT_LOCK:
        fut = _INFLIGHT.get(key)
        if fut is not None:
            return fut
        fut = _INFLIGHT[key] = _POOL.submit(fn, *args)

    def _done(_: Any) -> None:
        with _INFLIGHT_LOCK:
            _INFLIGHT.pop(key, None)

    fut.add_done_callback(_done)  # 须在锁外注册：任务可能已完成并立即回调
    return fut


# ---------- Geofeed (RFC 8805 / 9632 / 9877) ----------

def _public_https(url: str) -> bool:
    """URL 来自网段登记人，按不可信输入处理：只放行解析到公网的 https:443。

    证书按主机名校验，DNS 重绑定到内网也无法完成握手。
    """
    try:
        u = urllib.parse.urlsplit(url)
        if u.scheme != "https" or not u.hostname or u.username or u.password or (u.port or 443) != 443:
            return False
        try:
            ipaddress.ip_address(u.hostname)
            return False
        except ValueError:
            pass
        if urllib.request.getproxies().get("https"):
            return True  # 由出站代理解析
        addrs = {i[4][0] for i in socket.getaddrinfo(u.hostname, 443, type=socket.SOCK_STREAM)}
        return bool(addrs) and all(intel.normalize_public_ip(a)[0] for a in addrs)
    except (ValueError, OSError):
        return False


class _CheckedRedirect(urllib.request.HTTPRedirectHandler):
    max_redirections = 3

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        if not _public_https(newurl):
            raise urllib.error.URLError("unsafe redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _download_feed(url: str) -> bytes | None:
    if not _public_https(url):
        return None
    deadline = time.monotonic() + GEOFEED_DEADLINE
    req = urllib.request.Request(url, headers={"User-Agent": intel.USER_AGENT, "Accept": "text/csv, text/plain, */*"})
    out = bytearray()
    with urllib.request.build_opener(_CheckedRedirect).open(req, timeout=4.0) as resp:
        while chunk := resp.read1(65536):
            out += chunk
            if len(out) > GEOFEED_MAX_BYTES or time.monotonic() > deadline:
                return None
    return bytes(out)


def _load_feed(url: str) -> str | None:
    packed = _FEED_CACHE.get(url)
    if packed is None:
        raw = _download_feed(url)
        if raw is None:
            return None
        packed = zlib.compress(raw, 1)
        _FEED_CACHE.set(url, packed)
    return zlib.decompress(packed).decode("utf-8-sig", errors="replace")


def match_geofeed(text: str, ip: str, start: str, end: str) -> dict[str, Any] | None:
    """最长前缀匹配；RFC 9632 要求忽略超出引用对象范围的条目。"""
    addr = ipaddress.ip_address(ip)
    lo, hi = ipaddress.ip_address(start), ipaddress.ip_address(end)
    if lo.version != addr.version or not lo <= addr <= hi:
        return None
    # 首段预筛：避免对数十万行逐一构造网段对象。
    head = ip.split(".")[0] + "." if addr.version == 4 else f"{int(addr) >> 112:x}:"
    best: tuple[int, list[str]] | None = None
    for line in text.splitlines():
        line = line.lstrip().lower() if addr.version == 6 and line[:1] != "#" else line.lstrip()
        if not line.startswith(head):
            continue
        cols = [c.strip().strip('"') for c in line.split("#", 1)[0].split(",")]
        try:
            net = ipaddress.ip_network(cols[0], strict=False)
        except ValueError:
            continue
        if net.version != addr.version or addr not in net or net[0] < lo or net[-1] > hi:
            continue
        if best is None or net.prefixlen > best[0]:
            best = (net.prefixlen, [str(net), *(cols[1:4] + ["", "", ""])[:3]])
    if best is None:
        return None
    prefix, country, region, city = best[1]
    return {
        "prefix": prefix,
        "country": intel._cc(country.upper()),
        "region": region.upper()[:12] or None,
        "city": (city.title() if addr.version == 6 else city)[:80] or None,
    }


def geofeed_ref(obj: dict[str, Any]) -> str | None:
    for link in obj.get("links") or []:
        if isinstance(link, dict) and link.get("rel") in ("geo", "geofeed") and str(link.get("href", "")).startswith("https://"):
            return str(link["href"])
    for remark in obj.get("remarks") or []:
        lines = remark.get("description") if isinstance(remark, dict) else None
        for line in lines if isinstance(lines, list) else []:
            if m := GEOFEED_RE.match(str(line)):
                return m.group(1)
    return None


def _parent_url(obj: dict[str, Any]) -> str | None:
    for link in obj.get("links") or []:
        if isinstance(link, dict) and link.get("rel") in ("up", "rdap-up"):
            href = str(link.get("href") or "")
            if urllib.parse.urlsplit(href).scheme == "https" and urllib.parse.urlsplit(href).hostname in RIR_HOSTS:
                return href
    return None


def _geofeed(ip: str) -> dict[str, Any]:
    cached = _GEOFEED_CACHE.get(ip)
    if cached is not None:
        return cached
    try:
        obj = intel._rdap_json(f"ip/{urllib.parse.quote(ip)}", 4.0)
        ref = geofeed_ref(obj)
        if not ref and (up := _parent_url(obj)):
            obj = intel._http_json(up, 3.0, {"Accept": "application/rdap+json"})
            ref = geofeed_ref(obj)
        if not ref:
            out: dict[str, Any] = {"status": "none"}
        else:
            text = _load_feed(ref)
            if text is None:
                return {"status": "error"}
            hit = match_geofeed(text, ip, str(obj.get("startAddress")), str(obj.get("endAddress")))
            host = urllib.parse.urlsplit(ref).hostname
            out = {"status": "ok" if hit and hit["country"] else "withheld" if hit else "no_entry", "publisher": host, **(hit or {})}
    except Exception:
        return {"status": "error"}
    _GEOFEED_CACHE.set(ip, out)
    return out


# ---------- Globalping 反向测距 ----------

def globalping_enabled() -> bool:
    """默认关闭：启用后会把被查询的 IP 发送给 Globalping。"""
    return os.environ.get("WHOPROBE_GLOBALPING") == "1"


def haversine_km(a: tuple[float, float], b: tuple[float, float]) -> float:
    la1, lo1, la2, lo2 = map(math.radians, (*a, *b))
    h = math.sin((la2 - la1) / 2) ** 2 + math.cos(la1) * math.cos(la2) * math.sin((lo2 - lo1) / 2) ** 2
    return 12742 * math.asin(min(1.0, math.sqrt(h)))


def judge_ranging(samples: list[dict[str, Any]], claim: tuple[float, float] | None) -> dict[str, Any]:
    """只用「往返时延 × 光速 = 距离上限」推断；时延偏大不能说明距离远。"""
    pts = sorted((s for s in samples if s.get("ms") is not None), key=lambda s: s["ms"])
    if not pts:
        return {"verdict": "no_reply"}
    for i, a in enumerate(pts):
        for b in pts[i + 1:]:
            if haversine_km(a["at"], b["at"]) - GEO_SLACK_KM > (a["ms"] + b["ms"]) * KM_PER_RTT_MS:
                return {"verdict": "anycast"}
    if claim is None:
        return {"verdict": "inconclusive"}
    bad = [s for s in pts if haversine_km(s["at"], claim) - GEO_SLACK_KM > s["ms"] * KM_PER_RTT_MS]
    if bad:
        # 单个点可能是它自己的位置登记有误，至少两个点才算冲突。
        return {"verdict": "conflict" if len(bad) >= 2 else "suspect", "violations": len(bad)}
    return {"verdict": "consistent" if pts[0]["ms"] <= 25 else "inconclusive"}


def _globalping_call(url: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
    headers = {"User-Agent": intel.USER_AGENT, "Accept": "application/json", "Content-Type": "application/json"}
    if token := (os.environ.get("WHOPROBE_GLOBALPING_TOKEN") or "").strip():
        headers["Authorization"] = f"Bearer {token}"
    data = json.dumps(body).encode() if body is not None else None
    with urllib.request.urlopen(urllib.request.Request(url, data=data, headers=headers), timeout=4.0) as resp:
        return json.loads(resp.read())


def _ranging(ip: str, key: str, claim_cc: str | None, claim: tuple[float, float] | None) -> dict[str, Any]:
    global _ping_cooldown_until
    cached = _PING_CACHE.get(key)
    if cached is not None:
        return cached
    if time.monotonic() < _ping_cooldown_until:
        return {"verdict": "quota"}
    locations: list[dict[str, Any]] = [{"country": claim_cc, "limit": 2}] if claim_cc else []
    locations += [{"country": cc, "limit": 1} for cc in ANCHORS if cc != claim_cc]
    try:
        created = _globalping_call(GLOBALPING_API, {
            "type": "ping", "target": ip, "locations": locations, "measurementOptions": {"packets": 3},
        })
        deadline = time.monotonic() + 7.0
        while True:
            time.sleep(0.8)
            res = _globalping_call(f"{GLOBALPING_API}/{urllib.parse.quote(str(created['id']))}")
            if res.get("status") != "in-progress" or time.monotonic() > deadline:
                break
    except urllib.error.HTTPError as exc:
        if exc.code != 429:
            return {"verdict": "error"}
        wait = exc.headers.get("Retry-After") or exc.headers.get("X-RateLimit-Reset") or ""
        _ping_cooldown_until = time.monotonic() + (min(3600, max(60, int(wait))) if wait.isdigit() else 600)
        return {"verdict": "quota"}
    except Exception:
        return {"verdict": "error"}
    samples = []
    for item in res.get("results") or []:
        probe, result = item.get("probe") or {}, item.get("result") or {}
        if result.get("status") != "finished" or probe.get("latitude") is None or probe.get("longitude") is None:
            continue
        ms = (result.get("stats") or {}).get("min")
        samples.append({
            "city": probe.get("city"), "cc": probe.get("country"),
            "at": (float(probe["latitude"]), float(probe["longitude"])),
            "ms": round(float(ms), 1) if isinstance(ms, (int, float)) else None,
        })
    if not samples:
        return {"verdict": "error"}
    out = {
        **judge_ranging(samples, claim),
        "claimCountry": claim_cc,
        "samples": [{k: s[k] for k in ("city", "cc", "ms")} for s in sorted(samples, key=lambda s: (s["ms"] is None, s["ms"] or 0))],
    }
    _PING_CACHE.set(key, out, 3600.0 if out["verdict"] == "no_reply" else None)
    return out


def verify(ip: str, geo: dict[str, Any]) -> dict[str, Any]:
    norm, version = intel.normalize_public_ip(ip)
    if not norm:
        return {"ok": False, "error": "invalid-or-private-ip"}
    f_feed = _shared(f"feed:{norm}", _geofeed, norm)
    f_ping = None
    if globalping_enabled():
        cc, lat, lon = intel._cc(geo.get("countryCode")), geo.get("lat"), geo.get("lon")
        claim = (float(lat), float(lon)) if isinstance(lat, (int, float)) and isinstance(lon, (int, float)) else None
        # IPv6 隐私地址频繁更换，按 /64 共用结果。
        key = norm if version == 4 else str(ipaddress.ip_network(f"{norm}/64", strict=False))
        f_ping = _shared(f"ping:{key}", _ranging, norm, key, cc, claim)
    concurrent.futures.wait([f for f in (f_feed, f_ping) if f], timeout=12.0)

    def _get(fut: concurrent.futures.Future[Any], fallback: dict[str, Any]) -> dict[str, Any]:
        return fut.result() if fut.done() and not fut.exception() else fallback

    return {
        "ok": True,
        "targetIp": norm,
        "geofeed": _get(f_feed, {"status": "error"}),
        "ranging": _get(f_ping, {"verdict": "error"}) if f_ping else {"verdict": "disabled"},
    }
