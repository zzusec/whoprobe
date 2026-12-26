"""补充信誉线索：SANS ISC、Spamhaus DROP、反向域名双向核验、可选的密钥情报源与 JA4H。

均只展示、不参与评分；单项失败返回 error，绝不当作「未命中」。
"""
from __future__ import annotations

import concurrent.futures
import datetime as dt
import hashlib
import ipaddress
import json
import os
import re
import urllib.error
import urllib.parse
from typing import Any

import egress_intel as intel

_CACHE = intel.SimpleTTLCache(maxsize=2048, ttl_sec=21600.0)
_LIST_CACHE = intel.SimpleTTLCache(maxsize=4, ttl_sec=43200.0)
_POOL = concurrent.futures.ThreadPoolExecutor(max_workers=12, thread_name_prefix="repextra")
SPAMHAUS = "https://www.spamhaus.org/drop/"


def _isc(ip: str) -> dict[str, Any]:
    if ":" in ip:
        return {"status": "unsupported"}
    d = intel._http_json(f"https://isc.sans.edu/api/ip/{urllib.parse.quote(ip)}?json", 5.0)["ip"]
    since = (dt.datetime.now(dt.timezone.utc).date() - dt.timedelta(days=30)).isoformat()
    feeds = d.get("threatfeeds") if isinstance(d.get("threatfeeds"), dict) else {}
    recent = sorted(k for k, v in feeds.items() if isinstance(v, dict) and str(v.get("lastseen") or "") >= since)
    return {
        "status": "ok", "attacks": int(d.get("attacks") or 0), "reports": int(d.get("count") or 0),
        "lastDate": d.get("maxdate"), "feeds": recent[:12],
    }


def parse_json_lines(text: str) -> list[dict[str, Any]]:
    out = []
    for line in text.splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict):
            out.append(row)
    return out


def _drop_list(name: str) -> list[Any]:
    cached = _LIST_CACHE.get(name)
    if cached is None:
        rows = parse_json_lines(intel._http_text(f"{SPAMHAUS}{name}.json", 5.0))
        cached = [r["asn"] for r in rows if "asn" in r] if name == "asndrop" else [
            (ipaddress.ip_network(r["cidr"]), r.get("sblid")) for r in rows if "cidr" in r]
        if not cached:
            raise ValueError("empty list")
        _LIST_CACHE.set(name, cached)
    return cached


def _spamhaus(ip: str, asn: int | None) -> dict[str, Any]:
    addr = ipaddress.ip_address(ip)
    hit = next(((str(net), sbl) for net, sbl in _drop_list(f"drop_v{addr.version}") if addr in net), None)
    return {
        "status": "ok", "prefix": hit[0] if hit else None, "sbl": hit[1] if hit else None,
        "asn": asn, "asnListed": asn in _drop_list("asndrop") if asn else None,
    }


def _dns(name: str, kind: str) -> list[str]:
    d = intel._http_json(f"https://dns.google/resolve?name={urllib.parse.quote(name)}&type={kind}", 3.0)
    if d.get("Status") not in (0, 3):
        raise ValueError("dns failure")
    code = {"A": 1, "PTR": 12, "AAAA": 28}[kind]
    return [str(a.get("data")) for a in d.get("Answer") or [] if a.get("type") == code]


def _fcrdns(ip: str) -> dict[str, Any]:
    addr = ipaddress.ip_address(ip)
    names = [n.rstrip(".") for n in _dns(addr.reverse_pointer, "PTR")][:3]
    if not names:
        return {"status": "ok", "ptr": None, "confirmed": None}
    for name in names:
        for ans in _dns(name, "A" if addr.version == 4 else "AAAA"):
            if ipaddress.ip_address(ans) == addr:
                return {"status": "ok", "ptr": name, "confirmed": True}
    return {"status": "ok", "ptr": names[0], "confirmed": False}


# ---------- 需要密钥的情报源：未配置时不发送任何请求 ----------

def _abuseipdb(ip: str, key: str) -> dict[str, Any]:
    d = intel._http_json(f"https://api.abuseipdb.com/api/v2/check?maxAgeInDays=90&ipAddress={urllib.parse.quote(ip)}", 5.0, {"Key": key})["data"]
    return {"score": d.get("abuseConfidenceScore"), "reports": d.get("totalReports"), "bad": (d.get("abuseConfidenceScore") or 0) >= 25}


def _greynoise(ip: str, key: str) -> dict[str, Any]:
    d = intel._http_json(f"https://api.greynoise.io/v3/community/{urllib.parse.quote(ip)}", 5.0, {"key": key})
    return {"label": d.get("classification"), "bad": d.get("classification") == "malicious"}


def _crowdsec(ip: str, key: str) -> dict[str, Any]:
    d = intel._http_json(f"https://cti.api.crowdsec.net/v2/smoke/{urllib.parse.quote(ip)}", 5.0, {"x-api-key": key})
    return {"label": d.get("reputation"), "bad": d.get("reputation") in ("malicious", "suspicious")}


KEYED = (
    ("AbuseIPDB", "WHOPROBE_ABUSEIPDB_KEY", _abuseipdb),
    ("GreyNoise", "WHOPROBE_GREYNOISE_KEY", _greynoise),
    ("CrowdSec", "WHOPROBE_CROWDSEC_KEY", _crowdsec),
)


def _keyed_one(name: str, fn: Any, ip: str, key: str) -> dict[str, Any]:
    try:
        return {"name": name, "status": "ok", **fn(ip, key)}
    except urllib.error.HTTPError as exc:
        # GreyNoise / CrowdSec 用 404 表示没有该 IP 的记录
        if exc.code == 404:
            return {"name": name, "status": "unseen", "bad": False}
        return {"name": name, "status": "quota" if exc.code == 429 else "error"}
    except Exception:
        return {"name": name, "status": "error"}


def collect(ip: str, asn: int | None) -> dict[str, Any]:
    """ip 须已规范化为公网地址。"""
    keyed = [(name, fn, key) for name, env, fn in KEYED if (key := (os.environ.get(env) or "").strip())]
    jobs: dict[str, tuple[Any, ...]] = {
        "isc": (_isc, ip), "spamhaus": (_spamhaus, ip, asn), "fcrdns": (_fcrdns, ip),
        **{f"key:{name}": (_keyed_one, name, fn, ip, key) for name, fn, key in keyed},
    }
    out: dict[str, Any] = {k: _CACHE.get(f"{k}:{ip}") for k in jobs}
    futs = {k: _POOL.submit(*jobs[k]) for k, v in out.items() if v is None}
    concurrent.futures.wait(futs.values(), timeout=9.0)
    for k, fut in futs.items():
        try:
            out[k] = fut.result(timeout=0)
        except Exception:
            out[k] = {"status": "error", **({"name": k[4:]} if k.startswith("key:") else {})}
        if out[k]["status"] in ("ok", "unseen"):
            _CACHE.set(f"{k}:{ip}", out[k])
    return {
        "isc": out["isc"], "spamhaus": out["spamhaus"], "fcrdns": out["fcrdns"],
        "keyed": [out[f"key:{name}"] for name, _, _ in keyed],
    }


# ---------- JA4H ----------

def ja4h(method: str, http_version: str, headers: list[tuple[str, str]]) -> str | None:
    """FoxIO JA4H。经反向代理时头名与顺序由代理转发，HTTP/2 的 Host 来自 :authority，不计入。"""
    m = re.search(r"(\d)(?:\.(\d))?", http_version or "")
    if not m:
        return None
    ver = m.group(1) + (m.group(2) or "0")
    names = [k for k, _ in headers if not (ver[0] != "1" and k.lower() == "host")]
    values = {k.lower(): v for k, v in headers}
    plain = [n for n in names if n.lower() not in ("cookie", "referer")]
    lang = re.sub(r"[^a-z0-9]", "", values.get("accept-language", "").lower().split(",")[0].split(";")[0])[:4].ljust(4, "0")
    pairs = sorted((c.strip() for c in values.get("cookie", "").split(";") if c.strip()), key=lambda c: c.split("=", 1)[0])
    digest = lambda items: hashlib.sha256(",".join(items).encode()).hexdigest()[:12] if items else "0" * 12  # noqa: E731
    head = f"{method[:2].lower()}{ver}{'c' if pairs else 'n'}{'r' if 'referer' in values else 'n'}{min(len(plain), 99):02d}{lang}"
    # c/d 段含 Cookie 取值，可用于追踪个人，仅输出名称段
    return "_".join((head, digest(plain), digest([c.split("=", 1)[0] for c in pairs])))
