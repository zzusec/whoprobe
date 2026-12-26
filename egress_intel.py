#!/usr/bin/env python3
"""
WhoProbe v6.0 — 深度出口情报、BGP/ASN 画像、同段邻居信誉与主动 :443 伪装验真引擎
纯 Python 3 标准库实现（零第三方依赖），融合多源加权几率投票、RDAP 租赁/广播判定、
PeeringDB 自报冲突核验、12 项 DoH DNSBL、14 项 CIDR 威胁/机房/VPN 段与全 ASN 滥用密度计算，
以及针对来访出口 IP:443 的轻量 TLS 证书与 VLESS-Reality 偷证书伪装反向探测。
"""

from __future__ import annotations

import bisect
import concurrent.futures
import errno
import http.client
import ipaddress
import json
import math
import os
import re
import selectors
import socket
import ssl
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import unicodedata
import urllib.request
from collections import Counter
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from typing import Any

USER_AGENT = "Mozilla/5.0 (compatible; WhoProbe/6.0; +https://github.com/zzusec/whoprobe)"

# ---------------------------------------------------------------------------
# 线程安全有界 TTL 缓存
# ---------------------------------------------------------------------------


class SimpleTTLCache:
    def __init__(self, maxsize: int = 1024, ttl_sec: float = 600.0) -> None:
        self.maxsize = maxsize
        self.ttl_sec = ttl_sec
        self._lock = threading.Lock()
        self._store: dict[str, tuple[float, Any]] = {}

    def get(self, key: str) -> Any | None:
        now = time.monotonic()
        with self._lock:
            item = self._store.get(key)
            if item is None:
                return None
            exp, val = item
            if now >= exp:
                self._store.pop(key, None)
                return None
            return val

    def set(self, key: str, val: Any, ttl_sec: float | None = None) -> None:
        ttl = self.ttl_sec if ttl_sec is None else ttl_sec
        exp = time.monotonic() + ttl
        with self._lock:
            if len(self._store) >= self.maxsize and key not in self._store:
                oldest = next(iter(self._store))
                self._store.pop(oldest, None)
            self._store[key] = (exp, val)


INTEL_CACHE = SimpleTTLCache(maxsize=1024, ttl_sec=600.0)
ASN_CACHE = SimpleTTLCache(maxsize=1024, ttl_sec=3600.0)
ROUTE_HISTORY_CACHE = SimpleTTLCache(maxsize=128, ttl_sec=900.0)
TLS443_CACHE = SimpleTTLCache(maxsize=2048, ttl_sec=900.0)
CIDR_CACHE = SimpleTTLCache(maxsize=32, ttl_sec=21600.0)  # 6 hours
RAW_TLS443_CACHE = SimpleTTLCache(maxsize=2048, ttl_sec=900.0)
PORTSCAN_CACHE = SimpleTTLCache(maxsize=2048, ttl_sec=900.0)
_CIDR_LOCKS: dict[str, threading.Lock] = {}
_CIDR_GLOBAL_LOCK = threading.Lock()
_INTEL_POOL = concurrent.futures.ThreadPoolExecutor(max_workers=48, thread_name_prefix="intel")

# ---------------------------------------------------------------------------
# 已知自治系统分类表 & 关键字 & IP 租赁经纪商特征
# ---------------------------------------------------------------------------

KNOWN_ASN_LISTS: dict[str, list[int]] = {
    "hosting": [
        16509, 14618, 8987, 396982, 19527, 8075, 8068, 8069, 12076, 31898,
        36351, 45102, 37963, 132203, 45090, 136907, 55990, 135377, 59019,
        14061, 63949, 20473, 16276, 24940, 213230, 51167, 40021, 12876,
        60781, 28753, 30633, 59253, 7203, 395954, 9009, 60068, 212238,
        40676, 36352, 53667, 25820, 906, 199524, 202422, 36007,
        63473, 35916, 62240, 21859, 54600, 35908, 46844, 54290, 47583,
        8560, 6724, 31034, 202053, 54825, 3258, 35913, 397423, 62904,
        46606, 26496, 32244, 22612, 19318, 32613, 13213, 29802, 33387,
        138997, 141995, 55933, 20278, 397373, 49505, 207990,
        203020, 210644, 50673, 48282, 58061, 211252, 39351, 33438,
        9370, 2635, 7506, 38001,
    ],
    "cdn": [13335, 209242, 20940, 16625, 54113, 22822, 15169, 32934, 2906, 16550, 60626],
    "transit": [
        174, 3356, 3549, 1299, 2914, 6453, 6762, 3257, 6939, 4637, 3491,
        1239, 6461, 5511, 9002, 4826, 58453, 4809, 23764, 10099, 9929,
        12956, 1273, 2828, 10026, 20485, 7473, 5400, 4651, 9304, 37100, 64049,
    ],
    "mobile": [
        9605, 21928, 22394, 6167, 20057, 55836, 31133, 16135, 45609,
        24445, 56040, 56041, 56042, 56044, 56046, 56047, 56048,
    ],
    "isp": [
        4134, 4837, 9808, 4812, 17621, 4808, 17816, 7922, 7018, 701, 209,
        20115, 22773, 5650, 11427, 20001, 10796, 11351, 12271, 33363, 6128,
        3209, 5089, 2856, 3215, 12322, 5410, 15557, 3352, 3269, 1136, 2516,
        4713, 17676, 2527, 4766, 9318, 3786, 3462, 4780, 9924, 4760, 9269,
        10091, 9506, 45899, 7552, 18403, 17974, 9829, 24560, 1221, 4804,
        7545, 812, 577, 6327, 852, 8151, 28573, 12389, 8402, 25513, 9121,
        8452, 6849, 5617, 12741, 2119, 3301, 1759, 5432, 6805, 8881, 3303,
        8447, 15502, 2860, 3243, 12430, 6739, 30722, 12874, 4788, 9583,
        23969, 4818, 17552, 131090, 18881, 26599, 27699, 7303, 10318,
        22927, 13999, 4230, 6830, 3320, 7713,
    ],
}
KNOWN_ASN_MAP: dict[int, str] = {
    asn: cls for cls, asns in KNOWN_ASN_LISTS.items() for asn in asns
}
TRANSIT_HOSTING_ASNS = {6939, 58453, 4809, 23764, 10099, 9929, 3491}

ASN_CLASS_LABELS = {
    "isp": "运营商宽带",
    "mobile": "移动蜂窝网",
    "hosting": "机房 / 云厂商",
    "cdn": "CDN / 边缘网络",
    "transit": "国际骨干网",
    "business": "企业专线",
    "education": "教育科研网",
    "government": "政府机构网",
}

ASN_KEYWORDS: list[tuple[str, re.Pattern[str], float]] = [
    ("cdn", re.compile(r"\b(cdn|akamai|cloudflare|fastly|edgecast|limelight|bunnycdn|content delivery)\b", re.I), 1.5),
    ("hosting", re.compile(r"(hosting|\bhost\b|server|datacent(er|re)|data cent(er|re)|\bidc\b|cloud|\bvps\b|\bcolo\b|colocation|dedicated|\bcompute\b|virtual|\bovh|hetzner|leaseweb|contabo|digitalocean|linode|vultr|choopa|amazon|\baws\b|azure|alibaba|aliyun|tencent|oracle|softlayer|rackspace|\bm247|datacamp|cdn77|psychz|quadranet|colocrossing|frantech|buyvm|krypt|sharktech|hostwinds|ionos|scaleway|upcloud|kamatera|g-?core|zenlayer|clouvider|\bdmit\b|xtom|racknerd|hostinger|\bvpn\b|proxy)", re.I), 1.4),
    ("transit", re.compile(r"(backbone|transit|\bcarrier\b|cogent|lumen|level ?3|arelion|telia|\bgtt\b|zayo|tata comm|sparkle|pccw global|hurricane electric|ntt (america|global)|global crossing|\bretn\b)", re.I), 1.6),
    ("mobile", re.compile(r"(mobile|wireless|cellular|\blte\b|\b5g\b|\bgsm\b|mobil\b|movil)", re.I), 1.2),
    ("education", re.compile(r"(universit|college|school|academ|education|research|\bedu\b|cernet|institute|\bnren\b)", re.I), 1.6),
    ("government", re.compile(r"(government|ministry|\bgov\b|federal|municipal)", re.I), 1.4),
    ("isp", re.compile(r"(telecom|telekom|telecommunication|broadband|\bcable|communications?|comcast|charter|verizon|at&t|\bisp\b|internet service|\bdsl\b|fib(er|re)|ftth|netcom|unicom|telefonica|vodafone|orange|kddi|\bntt\b|softbank|telstra|optus|rogers|\bbell\b|shaw|telus|hinet|chunghwa|pccw|hkbn|singtel|starhub|chinanet|china telecom|china mobile|cmnet)", re.I), 1.0),
]

PDB_TYPE_MAP: dict[str, tuple[str, float]] = {
    "Cable/DSL/ISP": ("isp", 2.2),
    "NSP": ("transit", 2.2),
    "Content": ("hosting", 1.8),
    "Enterprise": ("business", 1.6),
    "Educational/Research": ("education", 2.2),
    "Non-Profit": ("business", 1.0),
    "Government": ("government", 2.0),
}

BROKER_RE = re.compile(
    r"(ipxo|interlir|heficed|ipbroker|internet utilities|logicweb|ip-?volume|ipv4\s*\.\s*global|ipv4 ?(mall|market|depot|borrower)|\bborrower,?\s+llc\b|abuseradar|cloud innovation|\blarus\b|netutils|packetfabric|unitas global|\bhilco\b|cogent.*sub|\b(ip|ipv4|address|subnet)[ -]?leas(e|ing)\b|\bleas(e|ing)[ -]?ip)",
    re.I,
)

# 常见 VLESS-Reality / ShadowTLS 偷用的大厂诱饵证书域名及其合法归属 ASN 集合
REALITY_BAIT_BRANDS: list[tuple[re.Pattern[str], set[int], str]] = [
    (re.compile(r"(^|\.)(microsoft\.com|msecnd\.net|live\.com|bing\.com|office\.com|windowsupdate\.com)$", re.I), {8075, 8068, 8069, 3598, 20940, 16625}, "Microsoft / Bing"),
    (re.compile(r"(^|\.)(apple\.com|icloud\.com|cdn-apple\.com|mzstatic\.com|itunes\.com|aaplimg\.com)$", re.I), {714, 6185, 20940, 16625, 54113}, "Apple / iCloud"),
    (re.compile(r"(^|\.)(yahoo\.com|yimg\.com|yahoo\.co\.jp)$", re.I), {10310, 36646, 36647, 26101, 54113, 20940}, "Yahoo"),
    (re.compile(r"(^|\.)(google\.com|dl\.google\.com|googleapis\.com|gstatic\.com|1e100\.net|youtube\.com)$", re.I), {15169, 396982, 19527, 36040}, "Google"),
    (re.compile(r"(^|\.)(lovelive-anime\.jp|bandainamco\.co\.jp|nintendo\.com|playstation\.com|sony\.com)$", re.I), {16509, 14618, 13335, 20940, 54113, 2906}, "日本娱乐官网诱饵"),
    (re.compile(r"(^|\.)(amd\.com|nvidia\.com|intel\.com|samsung\.com|asus\.com)$", re.I), {20940, 16625, 13335, 54113, 16509}, "硬件官网诱饵"),
    (re.compile(r"(^|\.)(awsstatic\.com|amazonaws\.com|cloudfront\.net|amazon\.com)$", re.I), {16509, 14618, 8987}, "Amazon / AWS"),
    (re.compile(r"(^|\.)(cloudflare\.com|cloudflare-dns\.com|one\.one\.one\.one)$", re.I), {13335, 209242}, "Cloudflare"),
    (re.compile(r"(^|\.)(paypal\.com|stripe\.com|visa\.com|mastercard\.com|swift\.com)$", re.I), {17012, 16509, 20940, 54113, 13335}, "金融门户诱饵"),
    (re.compile(r"(^|\.)(steampowered\.com|steamstatic\.com|epicgames\.com|discord\.com)$", re.I), {32590, 20940, 54113, 13335, 16509}, "游戏平台诱饵"),
]

# 源权重表（遵循多源加权投票与直接观测奇数比放大）
SOURCE_WEIGHTS: dict[str, dict[str, Any]] = {
    "ipinfo": {"flags": 1.3, "type": 1.3, "geo": 1.6},
    "ipapiis": {"flags": 0.95, "type": 0.95, "risk": 0.9, "geo": 1.0},
    "iplocate": {"flags": 0.9, "type": 0.85, "geo": 1.0},
    "ipdata": {"flags": 0.9, "type": 0.9, "geo": 0.9},
    "ipquery": {"flags": 0.85, "type": 0.7, "risk": 0.65, "geo": 1.0},
    "ipapi": {"flags": 0.8, "type": 0.8, "geo": 1.0},
    "blackbox": {"flags": 0.6, "type": 0.6, "geo": 0.0},
    "freeipapi": {"flags": 0.45, "geo": 0.8},
    "ipleak": {"geo": 1.0},
    "ipwhois": {"geo": 0.9},
    "shodan": {"flags": 0.55, "positiveOnly": True, "observed": True},
    "sfs": {"flags": 0.8, "positiveOnly": True, "observed": True},
    "otx": {"flags": 0.6, "positiveOnly": True, "observed": True},
    "onionoo": {"flags": 1.0, "observed": True},
    "ptr": {"flags": 0.5, "type": 0.5},
}

GEO_FAMILY: dict[str, str] = {
    "ipleak": "maxmind",
    "ipwhois": "ipwhois",
    "freeipapi": "dbip",
    "ipapi": "ipapi",
    "ipinfo": "ipinfo",
    "ipapiis": "ipapiis",
    "ipquery": "ipquery",
    "ipdata": "ipdata",
    "iplocate": "iplocate",
}

AI_BLOCKED_COUNTRIES = {"CN", "HK", "MO", "RU", "BY", "IR", "KP", "SY", "CU"}

DNSBLS: list[dict[str, Any]] = [
    {"id": "spamcop", "name": "SpamCop", "zone": "bl.spamcop.net", "kind": "mail"},
    {"id": "barracuda", "name": "Barracuda", "zone": "b.barracudacentral.org", "kind": "mail"},
    {"id": "psbl", "name": "PSBL", "zone": "psbl.surriel.com", "kind": "mail"},
    {"id": "mailspike", "name": "Mailspike", "zone": "bl.mailspike.net", "kind": "mail"},
    {"id": "uceprotect", "name": "UCEPROTECT L1", "zone": "dnsbl-1.uceprotect.net", "kind": "mail"},
    {"id": "spfbl", "name": "SPFBL", "zone": "dnsbl.spfbl.net", "kind": "mail", "ignore": {"127.0.0.4"}},
    {"id": "zerospam", "name": "0spam", "zone": "bl.0spam.org", "kind": "mail"},
    {"id": "interserver", "name": "InterServer", "zone": "rbl.interserver.net", "kind": "abuse"},
    {"id": "blocklistde", "name": "blocklist.de", "zone": "bl.blocklist.de", "kind": "abuse"},
    {"id": "s5h", "name": "S5H", "zone": "all.s5h.net", "kind": "abuse"},
    {"id": "dronebl", "name": "DroneBL", "zone": "dnsbl.dronebl.org", "kind": "abuse", "proxyCodes": {8, 9, 10, 11, 14, 19}},
    {"id": "dantor", "name": "dan.me.uk Tor", "zone": "torexit.dan.me.uk", "kind": "tor"},
]

FIREHOL_BASE = "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/"
CIDR_LISTS: list[dict[str, Any]] = [
    {"id": "firehol1", "name": "FireHOL Level 1", "kind": "attack", "pts": 15, "density": False, "url": FIREHOL_BASE + "firehol_level1.netset"},
    {"id": "firehol2", "name": "FireHOL Level 2", "kind": "attack", "pts": 10, "density": False, "url": FIREHOL_BASE + "firehol_level2.netset"},
    {"id": "blocklistde", "name": "blocklist.de", "kind": "attack", "pts": 10, "density": True, "url": FIREHOL_BASE + "blocklist_de.ipset"},
    {"id": "greensnow", "name": "GreenSnow", "kind": "attack", "pts": 8, "density": True, "url": FIREHOL_BASE + "greensnow.ipset"},
    {"id": "cybercrime", "name": "CyberCrime C&C", "kind": "attack", "pts": 15, "density": True, "url": FIREHOL_BASE + "cybercrime.ipset"},
    {"id": "sfs7d", "name": "StopForumSpam 7d", "kind": "spam", "pts": 0, "density": True, "url": FIREHOL_BASE + "stopforumspam_7d.ipset"},
    {"id": "dshield", "name": "DShield 攻击段", "kind": "attack", "pts": 0, "density": False, "url": FIREHOL_BASE + "dshield_7d.netset"},
    {"id": "ipsum3", "name": "IPsum ≥3 黑名单", "kind": "attack", "pts": 8, "density": True, "url": "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt"},
    {"id": "etcompromised", "name": "ET 已入侵主机", "kind": "attack", "pts": 10, "density": True, "url": FIREHOL_BASE + "et_compromised.ipset"},
    {"id": "ciarmy", "name": "CINS Army", "kind": "attack", "pts": 8, "density": True, "url": FIREHOL_BASE + "ciarmy.ipset"},
    {"id": "socksproxy", "name": "公开 SOCKS 代理", "kind": "proxy", "pts": 0, "density": False, "url": FIREHOL_BASE + "socks_proxy_7d.ipset"},
    {"id": "sslproxy", "name": "公开 HTTPS 代理", "kind": "proxy", "pts": 0, "density": False, "url": FIREHOL_BASE + "sslproxies_7d.ipset"},
    {"id": "torexits", "name": "Tor 出口列表", "kind": "tor", "pts": 0, "density": False, "url": FIREHOL_BASE + "tor_exits.ipset"},
    {"id": "x4bdc", "name": "X4BNet 机房段", "kind": "datacenter", "pts": 0, "density": False, "url": "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv4.txt"},
    {"id": "x4bvpn", "name": "X4BNet VPN 段", "kind": "vpn", "pts": 0, "density": False, "url": "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt"},
]

ROUTED_IPV4_SPACE = 3_000_000_000.0


# ---------------------------------------------------------------------------
# 基础解析与网络请求辅助函数
# ---------------------------------------------------------------------------


def normalize_public_ip(raw_ip: str) -> tuple[str | None, int | None]:
    s = (raw_ip or "").strip()
    if s.startswith("[") and "]" in s:
        s = s[1:s.index("]")]
    if "%" in s:
        s = s.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(s)
        if not addr.is_global or addr.is_multicast:
            return None, None
        return str(addr), addr.version
    except ValueError:
        return None, None


def _http_json(url: str, timeout: float = 3.8, headers: dict[str, str] | None = None) -> Any:
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="ignore"))


def _http_text(url: str, timeout: float = 6.0) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="ignore")


def _cc(val: Any) -> str | None:
    if not isinstance(val, str):
        return None
    s = val.strip().upper()
    return s if len(s) == 2 and s.isalpha() else None


# ISO 3166-1 英文短名（源自 Unicode CLDR）。部分免费接口只给国家全名，认不出的一律视为缺失。
_COUNTRY_NAMES = (
    "AD:Andorra|AE:United Arab Emirates|AF:Afghanistan|AG:Antigua & Barbuda|AI:Anguilla|AL:Albania|AM:Armenia|"
    "AO:Angola|AQ:Antarctica|AR:Argentina|AS:American Samoa|AT:Austria|AU:Australia|AW:Aruba|AX:Åland Islands|"
    "AZ:Azerbaijan|BA:Bosnia & Herzegovina|BB:Barbados|BD:Bangladesh|BE:Belgium|BF:Burkina Faso|BG:Bulgaria|"
    "BH:Bahrain|BI:Burundi|BJ:Benin|BL:St. Barthélemy|BM:Bermuda|BN:Brunei|BO:Bolivia|BQ:Caribbean Netherlands|"
    "BR:Brazil|BS:Bahamas|BT:Bhutan|BV:Bouvet Island|BW:Botswana|BY:Belarus|BZ:Belize|CA:Canada|"
    "CC:Cocos (Keeling) Islands|CD:Congo - Kinshasa|CF:Central African Republic|CG:Congo - Brazzaville|"
    "CH:Switzerland|CI:Côte d’Ivoire|CK:Cook Islands|CL:Chile|CM:Cameroon|CN:China|CO:Colombia|CR:Costa Rica|"
    "CU:Cuba|CV:Cape Verde|CW:Curaçao|CX:Christmas Island|CY:Cyprus|CZ:Czechia|DE:Germany|DJ:Djibouti|DK:Denmark|"
    "DM:Dominica|DO:Dominican Republic|DZ:Algeria|EC:Ecuador|EE:Estonia|EG:Egypt|EH:Western Sahara|ER:Eritrea|"
    "ES:Spain|ET:Ethiopia|FI:Finland|FJ:Fiji|FK:Falkland Islands|FM:Micronesia|FO:Faroe Islands|FR:France|"
    "GA:Gabon|GB:United Kingdom|GD:Grenada|GE:Georgia|GF:French Guiana|GG:Guernsey|GH:Ghana|GI:Gibraltar|"
    "GL:Greenland|GM:Gambia|GN:Guinea|GP:Guadeloupe|GQ:Equatorial Guinea|GR:Greece|"
    "GS:South Georgia & South Sandwich Islands|GT:Guatemala|GU:Guam|GW:Guinea-Bissau|GY:Guyana|"
    "HK:Hong Kong SAR China|HM:Heard & McDonald Islands|HN:Honduras|HR:Croatia|HT:Haiti|HU:Hungary|ID:Indonesia|"
    "IE:Ireland|IL:Israel|IM:Isle of Man|IN:India|IO:British Indian Ocean Territory|IQ:Iraq|IR:Iran|IS:Iceland|"
    "IT:Italy|JE:Jersey|JM:Jamaica|JO:Jordan|JP:Japan|KE:Kenya|KG:Kyrgyzstan|KH:Cambodia|KI:Kiribati|KM:Comoros|"
    "KN:St. Kitts & Nevis|KP:North Korea|KR:South Korea|KW:Kuwait|KY:Cayman Islands|KZ:Kazakhstan|LA:Laos|"
    "LB:Lebanon|LC:St. Lucia|LI:Liechtenstein|LK:Sri Lanka|LR:Liberia|LS:Lesotho|LT:Lithuania|LU:Luxembourg|"
    "LV:Latvia|LY:Libya|MA:Morocco|MC:Monaco|MD:Moldova|ME:Montenegro|MF:St. Martin|MG:Madagascar|"
    "MH:Marshall Islands|MK:North Macedonia|ML:Mali|MM:Myanmar (Burma)|MN:Mongolia|MO:Macao SAR China|"
    "MP:Northern Mariana Islands|MQ:Martinique|MR:Mauritania|MS:Montserrat|MT:Malta|MU:Mauritius|MV:Maldives|"
    "MW:Malawi|MX:Mexico|MY:Malaysia|MZ:Mozambique|NA:Namibia|NC:New Caledonia|NE:Niger|NF:Norfolk Island|"
    "NG:Nigeria|NI:Nicaragua|NL:Netherlands|NO:Norway|NP:Nepal|NR:Nauru|NU:Niue|NZ:New Zealand|OM:Oman|PA:Panama|"
    "PE:Peru|PF:French Polynesia|PG:Papua New Guinea|PH:Philippines|PK:Pakistan|PL:Poland|"
    "PM:St. Pierre & Miquelon|PN:Pitcairn Islands|PR:Puerto Rico|PS:Palestinian Territories|PT:Portugal|PW:Palau|"
    "PY:Paraguay|QA:Qatar|RE:Réunion|RO:Romania|RS:Serbia|RU:Russia|RW:Rwanda|SA:Saudi Arabia|SB:Solomon Islands|"
    "SC:Seychelles|SD:Sudan|SE:Sweden|SG:Singapore|SH:St. Helena|SI:Slovenia|SJ:Svalbard & Jan Mayen|SK:Slovakia|"
    "SL:Sierra Leone|SM:San Marino|SN:Senegal|SO:Somalia|SR:Suriname|SS:South Sudan|ST:São Tomé & Príncipe|"
    "SV:El Salvador|SX:Sint Maarten|SY:Syria|SZ:Eswatini|TC:Turks & Caicos Islands|TD:Chad|"
    "TF:French Southern Territories|TG:Togo|TH:Thailand|TJ:Tajikistan|TK:Tokelau|TL:Timor-Leste|TM:Turkmenistan|"
    "TN:Tunisia|TO:Tonga|TR:Türkiye|TT:Trinidad & Tobago|TV:Tuvalu|TW:Taiwan|TZ:Tanzania|UA:Ukraine|UG:Uganda|"
    "UM:U.S. Outlying Islands|US:United States|UY:Uruguay|UZ:Uzbekistan|VA:Vatican City|"
    "VC:St. Vincent & Grenadines|VE:Venezuela|VG:British Virgin Islands|VI:U.S. Virgin Islands|VN:Vietnam|"
    "VU:Vanuatu|WF:Wallis & Futuna|WS:Samoa|XK:Kosovo|YE:Yemen|YT:Mayotte|ZA:South Africa|ZM:Zambia|ZW:Zimbabwe"
)
_COUNTRY_ALIASES = {
    "hong kong": "HK", "macao": "MO", "macau": "MO", "turkey": "TR", "myanmar": "MM", "czech republic": "CZ",
    "ivory coast": "CI", "cote d ivoire": "CI", "viet nam": "VN", "russian federation": "RU", "palestine": "PS",
    "republic of korea": "KR", "korea": "KR", "the netherlands": "NL", "republic of the congo": "CG",
    "democratic republic of the congo": "CD", "dr congo": "CD", "united states of america": "US",
    "cabo verde": "CV", "swaziland": "SZ", "macedonia": "MK", "republic of moldova": "MD", "vatican": "VA",
    "the bahamas": "BS", "the gambia": "GM", "aland": "AX",
}


def _name_key(val: str) -> str:
    ascii_s = unicodedata.normalize("NFKD", val.replace("&", " and ")).encode("ascii", "ignore").decode().lower()
    return " ".join(re.sub(r"[^a-z]+", " ", ascii_s).split())


_COUNTRY_BY_NAME = {_name_key(n): c for c, n in (item.split(":", 1) for item in _COUNTRY_NAMES.split("|"))}
_COUNTRY_BY_NAME.update(_COUNTRY_ALIASES)


def _cc_from_name(val: Any) -> str | None:
    return _cc(val) or (_COUNTRY_BY_NAME.get(_name_key(val)) if isinstance(val, str) else None)


def _rir_name(val: Any) -> str | None:
    """统一 RIR 写法：port43 会给国家级注册局 (NIR)，ip.guide 会给 "RIPE NCC"；直接比字符串会误报跨区租赁。"""
    s = str(val or "").strip().lower()
    for rir, keys in (
        ("RIPE", ("ripe",)), ("ARIN", ("arin", "rwhois")), ("AFRINIC", ("afrinic",)),
        ("LACNIC", ("lacnic", "registro.br", "nic.mx", "nic.ar", "nic.cl")),
        ("APNIC", ("apnic", "nic.ad.jp", "jpnic", "krnic", "kisa", "cnnic", "twnic", "idnic", "irinn", "vnnic")),
    ):
        if any(k in s for k in keys):
            return rir
    return None


def _asn_num(val: Any) -> int | None:
    if isinstance(val, int) and val > 0:
        return val
    if isinstance(val, str):
        m = re.search(r"(\d+)", val)
        if m:
            n = int(m.group(1))
            return n if n > 0 else None
    return None


_SOURCE_COOLDOWN: dict[str, float] = {}


def _query_source(source_id: str, fn: Any, ip: str) -> dict[str, Any] | None:
    """上游返回 429 后暂停请求该源；继续重试只会延长封禁，并白占线程。"""
    if time.monotonic() < _SOURCE_COOLDOWN.get(source_id, 0.0):
        return None
    try:
        return fn(ip)
    except urllib.error.HTTPError as e:
        if e.code == 429:
            raw = (e.headers.get("Retry-After") or e.headers.get("X-Ttl") or "") if e.headers else ""
            wait = min(86400, max(5, int(raw))) if raw.isdigit() else 3600
            _SOURCE_COOLDOWN[source_id] = time.monotonic() + wait
        raise


def _bool_or_none(val: Any) -> bool | None:
    return val if isinstance(val, bool) else None


def _num_or_none(val: Any) -> float | None:
    if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val):
        return float(val)
    if isinstance(val, str):
        try:
            f = float(val.strip())
            return f if math.isfinite(f) else None
        except ValueError:
            return None
    return None


def classify_ptr_hostname(hostname: str | None) -> dict[str, Any]:
    name = (hostname or "").strip().lower()
    if not name:
        return {"type": None, "hosting": None, "mobile": None}
    if re.search(r"(^|[.-])(vps|server|srv|host|hosting|cloud|dedi(cated)?|colo|static\.\d|compute|ec2|googleusercontent|linode|vultr|contabo|hetzner|ovh|leaseweb|your-server|kimsufi|racknerd|dmit)([.-]|\d|$)", name):
        return {"type": "hosting", "hosting": True, "mobile": None}
    if re.search(r"(^|[.-])(dyn|dynamic|dhcp|pool|ppp|pppoe|adsl|dsl|vdsl|cable|cpe|fttx|ftth|fiber|fibre|home|broadband|res|customer|client|subscriber|bb|flets|ocn|kddi|softbank|hinet|dynamicip)([.-]|\d|$)", name):
        return {"type": "residential", "hosting": False, "mobile": None}
    if re.search(r"(^|[.-])(mobile|wireless|lte|4g|5g|gprs|umts|cellular|mob)([.-]|\d|$)", name):
        return {"type": "mobile", "hosting": False, "mobile": True}
    return {"type": None, "hosting": None, "mobile": None}


# ---------------------------------------------------------------------------
# 多源 IP 情报适配器
# ---------------------------------------------------------------------------


def _src_ipapiis(ip: str) -> dict[str, Any]:
    key = os.environ.get("WHOPROBE_IPAPIIS_KEY", "").strip()
    auth = f"&key={urllib.parse.quote(key, safe='')}" if key else ""
    d = _http_json(f"https://api.ipapi.is/?q={urllib.parse.quote(ip)}{auth}", timeout=4.0)
    if d.get("error") or not d.get("ip"):
        raise ValueError("ipapi.is unavailable")
    if "is_datacenter" not in d:
        # 无 Key 时只返回扁平的定位与归属文本，没有任何匿名/机房标记，不能当作「未命中」。
        as_text = str(d.get("asn") or "")
        return {
            "id": "ipapiis",
            "name": "ipapi.is",
            "geoOnly": True,
            "country": _cc_from_name(d.get("country")),
            "region": d.get("region"),
            "city": d.get("city"),
            "tz": d.get("timezone"),
            "asn": _asn_num(as_text),
            "org": d.get("company") if isinstance(d.get("company"), str) else (re.sub(r"^AS\d+\s*", "", as_text) or None),
            "flags": {},
        }
    comp = d.get("company") if isinstance(d.get("company"), dict) else {}
    asn_obj = d.get("asn") if isinstance(d.get("asn"), dict) else {}
    loc = d.get("location") if isinstance(d.get("location"), dict) else {}
    abuser_raw = str(comp.get("abuser_score") or "")
    m_lbl = re.search(r"\(([^)]+)\)", abuser_raw)
    lbl_map = {"very low": 3.0, "low": 10.0, "elevated": 40.0, "high": 70.0, "very high": 90.0}
    risk = lbl_map.get(m_lbl.group(1).strip().lower()) if m_lbl else None
    ctype_map = {
        "isp": "residential",
        "hosting": "hosting",
        "business": "business",
        "education": "education",
        "government": "government",
        "banking": "business",
    }
    comp_type = ctype_map.get(str(comp.get("type") or "").lower())
    usage_type = "hosting" if d.get("is_datacenter") is True else ("mobile" if d.get("is_mobile") is True else comp_type)
    return {
        "id": "ipapiis",
        "name": "ipapi.is",
        "country": _cc(loc.get("country_code")) or _cc_from_name(loc.get("country")),
        "region": loc.get("state") or d.get("region"),
        "city": loc.get("city") or d.get("city"),
        "tz": loc.get("timezone") or d.get("timezone"),
        "asn": _asn_num(asn_obj.get("asn") or d.get("asn")),
        "org": comp.get("name") or asn_obj.get("org"),
        "asnType": asn_obj.get("type"),
        "companyType": comp_type,
        "type": usage_type,
        "risk": risk,
        "flags": {
            "vpn": _bool_or_none(d.get("is_vpn")),
            "proxy": _bool_or_none(d.get("is_proxy")),
            "tor": _bool_or_none(d.get("is_tor")),
            "hosting": _bool_or_none(d.get("is_datacenter")),
            "crawler": _bool_or_none(d.get("is_crawler")),
            "abuser": _bool_or_none(d.get("is_abuser")),
            "mobile": _bool_or_none(d.get("is_mobile")),
        },
    }


def _src_ipquery(ip: str) -> dict[str, Any]:
    d = _http_json(f"https://api.ipquery.io/{urllib.parse.quote(ip)}?format=json", timeout=4.0)
    loc = d.get("location") if isinstance(d.get("location"), dict) else {}
    isp = d.get("isp") if isinstance(d.get("isp"), dict) else {}
    rsk = d.get("risk") if isinstance(d.get("risk"), dict) else {}
    is_dc = _bool_or_none(rsk.get("is_datacenter"))
    is_mob = _bool_or_none(rsk.get("is_mobile"))
    return {
        "id": "ipquery",
        "name": "IPQuery",
        "country": _cc(loc.get("country_code")),
        "region": loc.get("state"),
        "city": loc.get("city"),
        "tz": loc.get("timezone"),
        "asn": _asn_num(isp.get("asn")),
        "org": isp.get("org") or isp.get("isp"),
        "type": "hosting" if is_dc else ("mobile" if is_mob else None),
        "risk": _num_or_none(rsk.get("risk_score")),
        "flags": {
            "vpn": _bool_or_none(rsk.get("is_vpn")),
            "proxy": _bool_or_none(rsk.get("is_proxy")),
            "tor": _bool_or_none(rsk.get("is_tor")),
            "hosting": is_dc,
            "mobile": is_mob,
        },
    }


def _src_iplocate(ip: str) -> dict[str, Any]:
    key = os.environ.get("WHOPROBE_IPLOCATE_KEY", "").strip()
    auth = f"?apikey={urllib.parse.quote(key, safe='')}" if key else ""
    d = _http_json(f"https://www.iplocate.io/api/lookup/{urllib.parse.quote(ip)}{auth}", timeout=4.0)
    if d.get("error"):
        raise ValueError(str(d.get("error")))
    p = d.get("privacy") if isinstance(d.get("privacy"), dict) else {}
    comp = d.get("company") if isinstance(d.get("company"), dict) else {}
    asn_obj = d.get("asn") if isinstance(d.get("asn"), dict) else {}
    ctype_map = {
        "isp": "residential",
        "hosting": "hosting",
        "business": "business",
        "education": "education",
        "government": "government",
    }
    comp_type = ctype_map.get(str(comp.get("type") or "").lower())
    is_host = _bool_or_none(p.get("is_hosting"))
    return {
        "id": "iplocate",
        "name": "IPLocate",
        "country": _cc(d.get("country_code")),
        "region": d.get("subdivision"),
        "city": d.get("city"),
        "tz": d.get("time_zone"),
        "asn": _asn_num(asn_obj.get("asn")),
        "org": comp.get("name") or asn_obj.get("name"),
        "asnType": asn_obj.get("type"),
        "companyType": comp_type,
        "type": "hosting" if is_host else comp_type,
        "anycast": d.get("is_anycast") is True,
        "flags": {
            "vpn": _bool_or_none(p.get("is_vpn")),
            "proxy": _bool_or_none(p.get("is_proxy")),
            "tor": _bool_or_none(p.get("is_tor")),
            "relay": _bool_or_none(p.get("is_icloud_relay")),
            "hosting": is_host,
            "abuser": _bool_or_none(p.get("is_abuser")),
        },
    }


def _src_blackbox(ip: str) -> dict[str, Any]:
    d = _http_json(f"https://blackbox.ipinfo.app/api/v3beta/{urllib.parse.quote(ip)}", timeout=4.0)
    sigs = d.get("signals") if isinstance(d.get("signals"), dict) else {}
    if d.get("error") or not sigs:
        raise ValueError("blackbox unavailable")
    cls = str(d.get("classification") or "").strip().lower()
    valid_cls = cls in {"residential", "mobile", "business", "hosting", "vpn", "tor", "privacy_relay", "bogon"}
    cflag = lambda v: True if v is True else (_bool_or_none(v) if valid_cls else None)
    host_sig = True if (sigs.get("hosting") is True or sigs.get("cloud") is True) else (False if (sigs.get("hosting") is False and sigs.get("cloud") is False and valid_cls) else None)
    asn_obj = d.get("asn") if isinstance(d.get("asn"), dict) else {}
    prefix = f"{asn_obj['network']}/{asn_obj['cidr']}" if asn_obj.get("network") and isinstance(asn_obj.get("cidr"), int) else None
    return {
        "id": "blackbox",
        "name": "Blackbox v3",
        "asn": _asn_num(asn_obj.get("number")),
        "org": asn_obj.get("name"),
        "prefix": prefix,
        "hostname": (d.get("rdns") or {}).get("hostname") if isinstance(d.get("rdns"), dict) else None,
        "type": cls if cls in {"residential", "mobile", "business", "hosting"} else None,
        "geoVote": False,
        "flags": {
            "proxy": cflag(sigs.get("proxy")),
            "tor": cflag(sigs.get("tor")),
            "vpn": True if cls == "vpn" else cflag(sigs.get("vpnasn")),
            "relay": cflag(sigs.get("goodvpn")),
            "hosting": host_sig,
            "mobile": True if cls == "mobile" else cflag(sigs.get("mobileasn")),
        },
    }


def _src_ipapi(ip: str) -> dict[str, Any]:
    fields = "status,countryCode,regionName,city,timezone,isp,org,as,reverse,mobile,proxy,hosting,query"
    d = _http_json(f"http://ip-api.com/json/{urllib.parse.quote(ip)}?fields={fields}", timeout=3.8)
    if d.get("status") != "success":
        raise ValueError("ip-api failed")
    is_host = _bool_or_none(d.get("hosting"))
    is_mob = _bool_or_none(d.get("mobile"))
    return {
        "id": "ipapi",
        "name": "ip-api.com",
        "country": _cc(d.get("countryCode")),
        "region": d.get("regionName"),
        "city": d.get("city"),
        "tz": d.get("timezone"),
        "asn": _asn_num(d.get("as")),
        "org": d.get("org") or d.get("isp"),
        "hostname": d.get("reverse") or None,
        "type": "hosting" if is_host else ("mobile" if is_mob else None),
        "flags": {
            "proxy": _bool_or_none(d.get("proxy")),
            "hosting": is_host,
            "mobile": is_mob,
        },
    }


def _src_ipinfo(ip: str) -> dict[str, Any]:
    d = _http_json(f"https://ipinfo.io/{urllib.parse.quote(ip)}/json", timeout=3.8)
    if not d.get("ip"):
        raise ValueError("ipinfo failed")
    org_raw = str(d.get("org") or "")
    org_clean = re.sub(r"^AS\d+\s+", "", org_raw, flags=re.I).strip() or None
    return {
        "id": "ipinfo",
        "name": "IPinfo",
        "country": _cc(d.get("country")),
        "region": d.get("region"),
        "city": d.get("city"),
        "tz": d.get("timezone"),
        "asn": _asn_num(org_raw),
        "org": org_clean,
        "hostname": d.get("hostname"),
        "anycast": d.get("anycast") is True,
        "flags": {},
    }


def _src_ipleak(ip: str) -> dict[str, Any]:
    d = _http_json(f"https://ipleak.net/json/{urllib.parse.quote(ip)}", timeout=4.0)
    return {
        "id": "ipleak",
        "name": "MaxMind (ipleak)",
        "country": _cc(d.get("country_code")),
        "region": d.get("region_name"),
        "city": d.get("city_name"),
        "tz": d.get("time_zone"),
        "asn": _asn_num(d.get("as_number")),
        "org": d.get("isp_name"),
        "regCountry": _cc(d.get("registered_country_code")),
        "prefix": d.get("as_network"),
        "hostname": d.get("reverse") or None,
        "flags": {},
    }


def _src_freeipapi(ip: str) -> dict[str, Any]:
    d = _http_json(f"https://free.freeipapi.com/api/v1/json/{urllib.parse.quote(ip)}", timeout=3.8)
    tzs = d.get("timeZones") if isinstance(d.get("timeZones"), list) else []
    return {
        "id": "freeipapi",
        "name": "FreeIPAPI (DB-IP)",
        "country": _cc(d.get("countryCode")),
        "region": d.get("regionName"),
        "city": d.get("cityName"),
        "tz": tzs[0] if len(tzs) == 1 else None,  # 返回的是该国全部时区，多于一个就无法定位
        "asn": _asn_num(d.get("asn")),
        "org": d.get("asnOrganization"),
        "flags": {"proxy": _bool_or_none(d.get("isProxy"))},
    }


# ---------------------------------------------------------------------------
# 注册信息 (RDAP / RIPEstat / PeeringDB) & 威胁扫描源 (Shodan / SFS / OTX / Tor)
# ---------------------------------------------------------------------------


def _ipdata_config() -> tuple[str, str] | None:
    """可选的自建 ipdata.co 查询端点；密钥随请求头发送，因此只接受 HTTPS。"""
    url = os.environ.get("WHOPROBE_IPDATA_URL", "").strip().rstrip("/")
    key = os.environ.get("WHOPROBE_IPDATA_KEY", "").strip()
    return (url, key) if key and url.startswith("https://") else None


def _src_ipdata(ip: str) -> dict[str, Any]:
    cfg = _ipdata_config()
    if not cfg:
        raise ValueError("ipdata not configured")
    d = _http_json(f"{cfg[0]}/{urllib.parse.quote(ip, safe=':')}", 2.5, {"Authorization": f"Bearer {cfg[1]}"})
    if d.get("ip") != ip:
        raise ValueError("ipdata mismatch")
    # scope=network 是同网段其他 IP 的缓存，只有 ASN / 企业类型适用，单 IP 标记一律保持未知。
    exact = d.get("scope") == "ip"
    threat = d["threat"] if exact and isinstance(d.get("threat"), dict) else {}
    kinds = {str(d.get(k) or "").lower() for k in ("asnType", "companyType")} - {""}
    if "hosting" in kinds or threat.get("datacenter") is True:
        hosting: bool | None = True
    else:
        hosting = False if kinds == {"isp"} else None
    comp_type = {"isp": "residential", "hosting": "hosting", "business": "business", "education": "education",
                 "government": "government", "banking": "business"}.get(str(d.get("companyType") or "").lower())
    return {
        "id": "ipdata",
        "name": "ipdata.co",
        "country": _cc(d.get("countryCode")),
        "asn": _asn_num(d.get("asn")),
        "org": d.get("org") or d.get("asName"),
        "prefix": d.get("route"),
        "companyType": comp_type,
        "type": "hosting" if hosting else comp_type,
        "flags": {
            "vpn": _bool_or_none(threat.get("vpn")),
            "proxy": _bool_or_none(threat.get("proxy")),
            "tor": _bool_or_none(threat.get("tor")),
            "relay": _bool_or_none(threat.get("relay")),
            "hosting": hosting,
            "abuser": _bool_or_none(threat.get("abuser")),
        },
    }


def _fetch_bgp_origin(ip: str) -> dict[str, Any] | None:
    """RIPE RIS 实际观测到的宣告前缀与起源 ASN（MOAS 时有多个）；优先于各 GeoIP 库的静态 ASN 字段。"""
    try:
        d = _http_json(f"https://stat.ripe.net/data/network-info/data.json?resource={urllib.parse.quote(ip)}&sourceapp=whoprobe", timeout=2.5)
        data = d.get("data") if isinstance(d.get("data"), dict) else {}
        asns = [n for a in (data.get("asns") or []) if (n := _asn_num(a))]
        return {"asns": asns, "prefix": data["prefix"]} if asns and data.get("prefix") else None
    except Exception:
        return None


def _weighted_top(items: list[tuple[Any, float]]) -> Any:
    """加权多数；同票时取先出现者，保证结果可复现。"""
    tally: dict[Any, float] = {}
    for val, w in items:
        tally[val] = tally.get(val, 0.0) + w
    return max(tally, key=lambda k: round(tally[k], 6)) if tally else None


def _geo_weight(source: dict[str, Any], default: float = 0.6) -> float:
    return float(SOURCE_WEIGHTS.get(source["id"], {}).get("geo") or default)


def _primary_route(sources: list[dict[str, Any]], bgp: dict[str, Any] | None) -> tuple[int | None, str | None]:
    votes = [(s["asn"], _geo_weight(s)) for s in sources if isinstance(s.get("asn"), int)]
    if bgp:
        origins = bgp["asns"]
        return _weighted_top([v for v in votes if v[0] in origins]) or origins[0], bgp["prefix"]
    asn = _weighted_top(votes)
    prefix = next((s["prefix"] for s in sources if s.get("prefix") and s.get("asn") == asn), None)
    return asn, prefix


def _rdap_json(path: str, timeout: float) -> Any:
    """ARIN 引导端点会重定向到所属 RIR；rdap.org 对连续请求限流，仅作备用。"""
    headers = {"Accept": "application/rdap+json"}
    try:
        return _http_json(f"https://rdap.arin.net/registry/{path}", timeout, headers)
    except Exception:
        return _http_json(f"https://rdap.org/{path}", timeout, headers)


def _fetch_rdap_ip(ip: str) -> dict[str, Any] | None:
    try:
        d = _rdap_json(f"ip/{urllib.parse.quote(ip)}", 4.5)
        events = {e.get("eventAction"): e.get("eventDate") for e in (d.get("events") or []) if isinstance(e, dict)}
        flat: list[dict[str, Any]] = []

        def _walk(ents: Any) -> None:
            for ent in ents or []:
                if isinstance(ent, dict):
                    flat.append(ent)
                    _walk(ent.get("entities"))

        _walk(d.get("entities"))

        def _vcard(ent: dict[str, Any] | None) -> dict[str, Any]:
            if not ent:
                return {}
            vc = ent.get("vcardArray")
            if not isinstance(vc, list) or len(vc) < 2 or not isinstance(vc[1], list):
                return {}
            out: dict[str, Any] = {}
            for item in vc[1]:
                if isinstance(item, list) and len(item) >= 4:
                    k = item[0]
                    out[k] = (item[1].get("label") if isinstance(item[1], dict) and item[1].get("label") else item[3]) if k == "adr" else item[3]
            return out

        reg_ent = next((e for e in flat if "registrant" in (e.get("roles") or [])), None)
        abuse_ent = next((e for e in flat if "abuse" in (e.get("roles") or [])), None)
        reg_vc = _vcard(reg_ent)
        abuse_vc = _vcard(abuse_ent)
        cidrs = d.get("cidr0_cidrs") or []
        cidr_str = None
        if cidrs and isinstance(cidrs[0], dict):
            p = cidrs[0].get("v4prefix") or cidrs[0].get("v6prefix")
            ln = cidrs[0].get("length")
            if p and ln is not None:
                cidr_str = f"{p}/{ln}"
        rir = _rir_name(d.get("port43"))
        status_val = d.get("type") or ", ".join(d.get("status") or [])
        return {
            "regCountry": _cc(d.get("country")),
            "netname": d.get("name"),
            "handle": d.get("handle"),
            "status": status_val,
            "cidr": cidr_str,
            "regDate": events.get("registration"),
            "changedDate": events.get("last changed"),
            "orgName": reg_vc.get("fn"),
            "abuseName": abuse_vc.get("fn"),
            "abuseEmail": abuse_vc.get("email"),
            "rir": rir,
        }
    except Exception:
        return None


def _fetch_shodan(ip: str) -> dict[str, Any] | None:
    url = f"https://internetdb.shodan.io/{urllib.parse.quote(ip)}"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=3.8) as resp:
            d = json.loads(resp.read().decode("utf-8", errors="ignore"))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {"ports": [], "tags": [], "vulns": [], "hostnames": [], "unseen": True}
        return None
    except Exception:
        return None
    if not isinstance(d, dict) or not all(isinstance(d.get(k), list) for k in ("tags", "ports", "vulns", "hostnames")):
        return None
    tags = [str(t) for t in d["tags"]]
    ports = [int(p) for p in d["ports"] if isinstance(p, int)]
    vulns = [str(v) for v in d["vulns"]][:12]
    hosts = [str(h) for h in d["hostnames"]][:5]
    return {"ports": ports, "tags": tags, "vulns": vulns, "hostnames": hosts, "unseen": False}


def _fetch_sfs(ip: str) -> dict[str, Any] | None:
    try:
        d = _http_json(f"https://api.stopforumspam.org/api?ip={urllib.parse.quote(ip)}&json", timeout=3.8)
        rec = d.get("ip") if isinstance(d.get("ip"), dict) else {}
        appears = rec.get("appears")
        if d.get("success") not in (1, "1") or appears not in (0, 1, "0", "1"):
            return None
        return {
            "appears": int(appears),
            "frequency": int(rec.get("frequency") or 0),
            "confidence": _num_or_none(rec.get("confidence")),
            "lastseen": rec.get("lastseen"),
            "torexit": bool(rec.get("torexit")),
        }
    except Exception:
        return None


def _fetch_otx(ip: str, ip_ver: int) -> dict[str, Any] | None:
    kind = "IPv6" if ip_ver == 6 else "IPv4"
    try:
        d = _http_json(f"https://otx.alienvault.com/api/v1/indicators/{kind}/{urllib.parse.quote(ip)}/general", timeout=4.0)
        pinfo = d.get("pulse_info") if isinstance(d.get("pulse_info"), dict) else {}
        count = pinfo.get("count")
        if type(count) is not int or count < 0:
            return None
        pulses = pinfo.get("pulses") if isinstance(pinfo.get("pulses"), list) else []
        vals = [str(v.get("source") or v.get("name") or "") for v in (d.get("validation") or []) if isinstance(v, dict)]
        benign = bool(d.get("false_positive")) or any(re.search(r"whitelist|alexa|majestic|akamai|false", v, re.I) for v in vals)
        return {
            "pulses": count,
            "pulseNames": [str(p.get("name")) for p in pulses if isinstance(p, dict) and p.get("name")][:4],
            "benign": benign,
        }
    except Exception:
        return None


def _fetch_onionoo(ip: str, ip_ver: int) -> dict[str, Any] | None:
    query = (".".join(ip.split(".")[:3]) + ".") if ip_ver == 4 else ip
    try:
        d = _http_json(
            f"https://onionoo.torproject.org/details?search={urllib.parse.quote(query)}&fields=nickname,or_addresses,exit_addresses,flags,running",
            timeout=4.0,
        )
        relays = d.get("relays")
        if not isinstance(relays, list) or any(
            not isinstance(r, dict) or not isinstance(r.get("or_addresses"), list) for r in relays
        ):
            return None

        def _addrs(r: dict[str, Any]) -> list[str]:
            out = list(r.get("exit_addresses") or [])
            for oa in r.get("or_addresses") or []:
                s = re.sub(r"^\[|\]?:\d+$", "", str(oa)).rstrip("]")
                out.append(s)
            return out

        exact = [r for r in relays if ip in _addrs(r)]
        neigh = [r for r in relays if r not in exact and any(a.startswith(query) for a in _addrs(r))] if ip_ver == 4 else []
        is_exit = any("Exit" in (r.get("flags") or []) or ip in (r.get("exit_addresses") or []) for r in exact)
        if not is_exit and any(not isinstance(r.get("flags"), list) for r in exact):
            return None
        return {
            "torRelay": len(exact) > 0,
            "torExit": is_exit,
            "isTorRelay": len(exact) > 0,
            "isTorExit": is_exit,
            "nicknames": [str(r.get("nickname") or "") for r in exact[:3]],
            "neighbourRelays": len(neigh),
        }
    except Exception:
        return None


# ---------------------------------------------------------------------------
# 主动反向探测来访出口 IP:443 — 专杀 VLESS-Reality / ShadowTLS / Trojan 偷证书伪装
# ---------------------------------------------------------------------------


def _decode_der_cert(der_bytes: bytes) -> dict[str, Any]:
    """解析 X.509 DER 二进制证书中的 Subject CN / Org、Issuer 与 SAN 域名列表。"""
    subject_cn = ""
    subject_org = ""
    issuer_cn = ""
    issuer_org = ""
    sans: list[str] = []

    if hasattr(ssl, "_ssl") and hasattr(ssl._ssl, "_test_decode_cert"):
        tmp_path = ""
        try:
            pem = ssl.DER_cert_to_PEM_cert(der_bytes)
            with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as tf:
                tf.write(pem)
                tmp_path = tf.name
            decoded = ssl._ssl._test_decode_cert(tmp_path) or {}
            for rdn in decoded.get("subject") or ():
                for k, v in rdn:
                    if k == "commonName" and not subject_cn:
                        subject_cn = str(v)
                    elif k == "organizationName" and not subject_org:
                        subject_org = str(v)
            for rdn in decoded.get("issuer") or ():
                for k, v in rdn:
                    if k == "commonName" and not issuer_cn:
                        issuer_cn = str(v)
                    elif k == "organizationName" and not issuer_org:
                        issuer_org = str(v)
            for kind, val in decoded.get("subjectAltName") or ():
                if kind == "DNS" and val:
                    sans.append(str(val))
            return {
                "subjectCN": subject_cn,
                "subjectOrg": subject_org,
                "issuerCN": issuer_cn,
                "issuerOrg": issuer_org,
                "sans": sans[:20],
            }
        except Exception:
            pass
        finally:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass

    # 纯 Python 字节扫描兜底（提取常见 ASCII 域名型 dNSName tag 0x82）
    idx = 0
    n = len(der_bytes)
    while idx + 4 < n:
        if der_bytes[idx] == 0x82:
            ln = der_bytes[idx + 1]
            if 3 <= ln <= 120 and idx + 2 + ln <= n:
                raw_s = der_bytes[idx + 2 : idx + 2 + ln]
                if all(33 <= b <= 122 for b in raw_s) and b"." in raw_s:
                    dom = raw_s.decode("ascii", errors="ignore")
                    if re.match(r"^(\*\.)?[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)+$", dom) and dom not in sans:
                        sans.append(dom)
                        idx += 2 + ln
                        continue
        idx += 1
    return {
        "subjectCN": sans[0] if sans else "",
        "subjectOrg": "",
        "issuerCN": "",
        "issuerOrg": "",
        "sans": sans[:20],
    }


def _probe_raw_tls_443(ip: str) -> dict[str, Any]:
    """仅执行 TCP:443 连通性与无 SNI 默认证书抓取（可与 Stage 1 多源情报完全并行，不依赖 ASN）。"""
    cached = RAW_TLS443_CACHE.get(ip)
    if isinstance(cached, dict):
        return cached

    t0 = time.monotonic()
    raw: dict[str, Any] = {
        "port443Open": False,
        "tlsActive": False,
        "tlsVersion": None,
        "cipher": None,
        "rttMs": None,
        "certInfo": {},
    }
    try:
        raw_sock = socket.create_connection((ip, 443), timeout=1.2)
    except Exception:
        RAW_TLS443_CACHE.set(ip, raw)
        return raw

    raw["port443Open"] = True
    raw["rttMs"] = round((time.monotonic() - t0) * 1000.0, 1)

    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        raw_sock.settimeout(1.2)
        with ctx.wrap_socket(raw_sock) as ssock:
            raw["tlsActive"] = True
            raw["tlsVersion"] = ssock.version()
            ciph = ssock.cipher()
            raw["cipher"] = ciph[0] if ciph else None
            der = ssock.getpeercert(binary_form=True)
            if der:
                raw["certInfo"] = _decode_der_cert(der)
    except Exception:
        try:
            raw_sock.close()
        except Exception:
            pass

    RAW_TLS443_CACHE.set(ip, raw)
    return raw


def _finalize_tls_443(ip: str, raw: dict[str, Any], asn: int | None = None) -> dict[str, Any]:
    cache_key = f"{ip}:{asn or 0}"
    cached = TLS443_CACHE.get(cache_key)
    if isinstance(cached, dict):
        return cached

    result: dict[str, Any] = {
        "probed": True,
        "port443Open": bool(raw.get("port443Open")),
        "tlsActive": bool(raw.get("tlsActive")),
        "tlsVersion": raw.get("tlsVersion"),
        "cipher": raw.get("cipher"),
        "subjectCN": None,
        "issuerOrg": None,
        "sans": [],
        "selfSignedOrIpCert": False,
        "realitySuspect": False,
        "realityBrand": None,
        "realityDomain": None,
        "verdict": "closed",
        "rttMs": raw.get("rttMs"),
    }

    if not result["port443Open"]:
        TLS443_CACHE.set(cache_key, result)
        return result

    cert_info = raw.get("certInfo") or {}
    if cert_info:
        cn = cert_info.get("subjectCN") or ""
        issuer_org = cert_info.get("issuerOrg") or cert_info.get("issuerCN") or ""
        sans = cert_info.get("sans") or []
        result["subjectCN"] = cn or None
        result["issuerOrg"] = issuer_org or None
        result["sans"] = sans[:8]
        if cn and cn == (cert_info.get("issuerCN") or "") and not issuer_org:
            result["selfSignedOrIpCert"] = True

        all_domains = [d for d in ([cn] + sans) if d]
        for dom in all_domains:
            clean_dom = dom.lstrip("*.")
            for pat, legit_asns, brand in REALITY_BAIT_BRANDS:
                if pat.search(clean_dom) and (asn is None or asn not in legit_asns):
                    result["realitySuspect"] = True
                    result["realityBrand"] = brand
                    result["realityDomain"] = dom
                    result["verdict"] = "reality_bait_cert"
                    break
            if result["realitySuspect"]:
                break

    # 若 443 开放但无默认证书返回（典型配置严格 serverNames 的 Reality 转发器），做一次高频诱饵域名验签
    if result["port443Open"] and not result["realitySuspect"] and not result["sans"]:
        if asn not in {8075, 8068, 8069, 20940, 16625}:
            try:
                strict_ctx = ssl.create_default_context()
                with socket.create_connection((ip, 443), timeout=0.9) as s2:
                    s2.settimeout(1.0)
                    with strict_ctx.wrap_socket(s2, server_hostname="www.microsoft.com") as ss2:
                        result["tlsActive"] = True
                        result["tlsVersion"] = ss2.version()
                        result["realitySuspect"] = True
                        result["realityBrand"] = "Microsoft (透明转发验签命中)"
                        result["realityDomain"] = "www.microsoft.com"
                        result["verdict"] = "reality_strict_relay"
            except Exception:
                pass

    if not result["realitySuspect"]:
        if result["tlsActive"]:
            result["verdict"] = "open_tls_service"
        elif result["port443Open"]:
            result["verdict"] = "open_tcp_non_tls"

    TLS443_CACHE.set(cache_key, result)
    return result


def inspect_exit_tls_443(ip: str, asn: int | None = None) -> dict[str, Any]:
    """
    对来访客户端公网 IP 的 443 端口进行一次轻量只读 TLS 证书探查（缓存 15 分钟）：
    1. 家庭宽带通常处于 NAT/防火墙后，443 关闭或超时；若开放说明该出口运行公网服务或为服务器节点。
    2. 若该 IP 不属于微软/苹果/雅虎/Google 等大厂 ASN，但其 443 端口却返回了这些大厂的有效证书，
       或能通过大厂 SNI 的完整加密签名校验，即可实锤 VLESS-Reality / ShadowTLS / SNI 透明转发伪装！
    """
    cache_key = f"{ip}:{asn or 0}"
    cached = TLS443_CACHE.get(cache_key)
    if isinstance(cached, dict):
        return cached
    return _finalize_tls_443(ip, _probe_raw_tls_443(ip), asn)


# ---------------------------------------------------------------------------
# 出口 IP 实时代理 / 远控端口回扫（仅 TCP connect + 被动读取欢迎横幅，不发送任何载荷）
# ---------------------------------------------------------------------------

PROXY_SCAN_PORTS: tuple[tuple[int, str, str], ...] = (
    (22, "SSH", "remote"),
    (80, "HTTP", "web"),
    (1080, "SOCKS", "proxy"),
    (1194, "OpenVPN", "vpn"),
    (1723, "PPTP", "vpn"),
    (3128, "Squid", "proxy"),
    (3389, "RDP", "remote"),
    (5900, "VNC", "remote"),
    (7890, "Clash", "proxy"),
    (8080, "HTTP-Proxy", "proxy"),
    (8118, "Privoxy", "proxy"),
    (8388, "Shadowsocks", "proxy"),
    (8443, "HTTPS-Alt", "panel"),
    (8888, "HTTP-Proxy", "proxy"),
    (9050, "Tor-SOCKS", "proxy"),
    (10808, "V2Ray-SOCKS", "proxy"),
    (54321, "X-UI", "panel"),
)

_BANNER_IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b|\b[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{0,4}){2,7}\b")
_CONNECT_PENDING = {0, errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EAGAIN, 10035}


def _clean_banner(data: bytes) -> str:
    txt = "".join(ch if 32 <= ord(ch) < 127 else " " for ch in data.decode("latin-1", errors="ignore"))
    txt = _BANNER_IP_RE.sub("x.x.x.x", " ".join(txt.split()))
    return txt[:60]


def _summarize_ports(open_items: list[dict[str, Any]], scanned: int, elapsed_ms: float) -> dict[str, Any]:
    syn_proxy = len(open_items) >= max(10, int(scanned * 0.7))
    by_kind = lambda kind: [it["port"] for it in open_items if it["kind"] == kind]  # noqa: E731
    return {
        "probed": True,
        "scanned": scanned,
        "open": open_items,
        "proxyOpen": [] if syn_proxy else by_kind("proxy"),
        "vpnOpen": [] if syn_proxy else by_kind("vpn"),
        "remoteOpen": [] if syn_proxy else by_kind("remote"),
        "panelOpen": [] if syn_proxy else by_kind("panel"),
        "webOpen": [] if syn_proxy else by_kind("web"),
        "synProxyLikely": syn_proxy,
        "elapsedMs": round(elapsed_ms, 1),
    }


def probe_exit_ports(ip: str, timeout: float = 1.0, banner_wait: float = 0.45) -> dict[str, Any]:
    """单线程 selectors 并发 connect 出口 IP 的 17 个常见代理 / VPN / 远控 / 面板端口（缓存 15 分钟）。

    家庭宽带与蜂窝 CGNAT 出口几乎从不对公网开放这些端口；若开放 SOCKS/HTTP 代理、Shadowsocks、
    OpenVPN、SSH/RDP 或 X-UI 面板，说明当前出口就是一台服务器 / 代理节点。若绝大多数端口同时“开放”，
    则判定为 SYN-Proxy / 防火墙 Tarpit，结论标记为不可信，避免误报。
    """
    cached = PORTSCAN_CACHE.get(ip)
    if isinstance(cached, dict):
        return cached
    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
    t0 = time.monotonic()
    sel = selectors.DefaultSelector()
    pending: dict[socket.socket, tuple[int, str, str]] = {}
    try:
        for port, svc, kind in PROXY_SCAN_PORTS:
            try:
                s = socket.socket(fam, socket.SOCK_STREAM)
            except OSError:
                continue
            try:
                s.setblocking(False)
                if s.connect_ex((ip, port)) not in _CONNECT_PENDING:
                    s.close()
                    continue
                sel.register(s, selectors.EVENT_WRITE)
                pending[s] = (port, svc, kind)
            except OSError:
                s.close()

        open_socks: list[tuple[socket.socket, tuple[int, str, str]]] = []
        deadline = t0 + timeout
        while pending:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            for key, _ in sel.select(remaining):
                s = key.fileobj  # type: ignore[assignment]
                meta = pending.pop(s, None)  # type: ignore[arg-type]
                try:
                    sel.unregister(s)
                except (KeyError, ValueError):
                    pass
                if meta is None:
                    continue
                try:
                    ok = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0  # type: ignore[union-attr]
                except OSError:
                    ok = False
                if ok:
                    open_socks.append((s, meta))  # type: ignore[arg-type]
                else:
                    s.close()  # type: ignore[union-attr]
        for s in list(pending):
            try:
                sel.unregister(s)
            except (KeyError, ValueError):
                pass
            s.close()
        pending.clear()

        banners: dict[int, str] = {}
        if open_socks:
            for s, meta in open_socks:
                try:
                    sel.register(s, selectors.EVENT_READ, meta)
                except (KeyError, ValueError, OSError):
                    pass
            waiting = len(open_socks)
            b_deadline = time.monotonic() + banner_wait
            while waiting > 0:
                remaining = b_deadline - time.monotonic()
                if remaining <= 0:
                    break
                events = sel.select(remaining)
                if not events:
                    break
                for key, _ in events:
                    waiting -= 1
                    try:
                        sel.unregister(key.fileobj)
                    except (KeyError, ValueError):
                        pass
                    try:
                        data = key.fileobj.recv(96)  # type: ignore[union-attr]
                    except OSError:
                        data = b""
                    if data:
                        banners[key.data[0]] = _clean_banner(data)
            for s, _ in open_socks:
                try:
                    sel.unregister(s)
                except (KeyError, ValueError):
                    pass
                s.close()
    finally:
        sel.close()

    open_items = [
        {"port": port, "svc": svc, "kind": kind, "banner": banners.get(port, "")}
        for s, (port, svc, kind) in sorted(open_socks, key=lambda x: x[1][0])
    ]
    result = _summarize_ports(open_items, len(PROXY_SCAN_PORTS), (time.monotonic() - t0) * 1000.0)
    PORTSCAN_CACHE.set(ip, result)
    return result


# ---------------------------------------------------------------------------
# DNSBL (DoH) 与 CIDR 列表 + /24 脏邻居 + 全 ASN 滥用密度
# ---------------------------------------------------------------------------


def _reverse_ipv4(ip: str) -> str:
    return ".".join(reversed(ip.split(".")))


def _check_single_dnsbl(entry: dict[str, Any], ip: str, ip_ver: int) -> dict[str, Any]:
    if ip_ver == 6:
        return {"id": entry["id"], "name": entry["name"], "kind": entry["kind"], "status": "skip", "listed": False}
    qname = f"{_reverse_ipv4(ip)}.{entry['zone']}"
    doh_urls = [
        (f"https://dns.google/resolve?name={qname}&type=A", 1.8),
        (f"https://cloudflare-dns.com/dns-query?name={qname}&type=A", 1.4),
    ]
    for url, t_lim in doh_urls:
        try:
            d = _http_json(url, timeout=t_lim, headers={"Accept": "application/dns-json"})
            st = d.get("Status")
            if type(st) is not int or d.get("TC") is True:
                continue
            if st == 3:
                return {"id": entry["id"], "name": entry["name"], "kind": entry["kind"], "status": "ok", "listed": False, "codes": [], "proxy": False}
            if st != 0:
                continue
            answers = d.get("Answer", [])
            if not isinstance(answers, list) or any(not isinstance(a, dict) or type(a.get("type")) is not int for a in answers):
                continue
            ans = [str(a.get("data")) for a in answers if a["type"] == 1]
            ignore = entry.get("ignore") or set()
            codes = [
                a for a in ans
                if a.startswith("127.") and not a.startswith("127.255.") and a != "127.0.0.1" and a not in ignore
            ]
            if ans and not codes:
                # 查询限制/错误或无法识别的回答不是不在名单的证据。
                continue
            proxy_codes = entry.get("proxyCodes") or set()
            is_proxy = any(int(c.split(".")[3]) in proxy_codes for c in codes if len(c.split(".")) == 4 and c.split(".")[3].isdigit())
            return {
                "id": entry["id"],
                "name": entry["name"],
                "kind": entry["kind"],
                "status": "ok",
                "listed": len(codes) > 0,
                "codes": codes,
                "proxy": is_proxy,
            }
        except Exception:
            continue
    return {"id": entry["id"], "name": entry["name"], "kind": entry["kind"], "status": "error", "listed": False}


def _ipv4_to_u32(ip: str) -> int:
    p = ip.split(".")
    return (int(p[0]) << 24) | (int(p[1]) << 16) | (int(p[2]) << 8) | int(p[3])


def _u32_to_ipv4(val: int) -> str:
    return f"{(val >> 24) & 0xFF}.{(val >> 16) & 0xFF}.{(val >> 8) & 0xFF}.{val & 0xFF}"


def _parse_cidr_ranges(body: str) -> tuple[list[int], list[tuple[int, int]], int]:
    raw: list[tuple[int, int]] = []
    for line in body.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or s.startswith(";"):
            continue
        # IPsum 格式为 "1.2.3.4\t5"
        token = s.split()[0]
        if "/" in token:
            addr_s, plen_s = token.split("/", 1)
            if not plen_s.isdigit():
                continue
            plen = int(plen_s)
        else:
            addr_s, plen = token, 32
        parts = addr_s.split(".")
        if len(parts) != 4 or not all(p.isdigit() and 0 <= int(p) <= 255 for p in parts) or not (0 <= plen <= 32):
            continue
        u = (int(parts[0]) << 24) | (int(parts[1]) << 16) | (int(parts[2]) << 8) | int(parts[3])
        mask = (0xFFFFFFFF << (32 - plen)) & 0xFFFFFFFF if plen > 0 else 0
        start = u & mask
        end = start + (1 << (32 - plen)) - 1
        raw.append((start, end))
    raw.sort()
    merged: list[tuple[int, int]] = []
    for st, en in raw:
        if merged and st <= merged[-1][1] + 1:
            if en > merged[-1][1]:
                merged[-1] = (merged[-1][0], en)
        else:
            merged.append((st, en))
    starts = [r[0] for r in merged]
    total_ips = sum(en - st + 1 for st, en in merged)
    return starts, merged, total_ips


def _get_cidr_lock(list_id: str) -> threading.Lock:
    with _CIDR_GLOBAL_LOCK:
        if list_id not in _CIDR_LOCKS:
            _CIDR_LOCKS[list_id] = threading.Lock()
        return _CIDR_LOCKS[list_id]


def load_cidr_list(entry: dict[str, Any], timeout: float = 5.5) -> tuple[list[int], list[tuple[int, int]], int] | None:
    lid = entry["id"]
    cached = CIDR_CACHE.get(lid)
    if cached is not None:
        return cached
    lock = _get_cidr_lock(lid)
    with lock:
        cached = CIDR_CACHE.get(lid)
        if cached is not None:
            return cached
        try:
            body = _http_text(entry["url"], timeout=timeout)
            parsed = _parse_cidr_ranges(body)
            if not parsed[1]:  # 空体或错误页面不是一次有效的未命中。
                return None
            CIDR_CACHE.set(lid, parsed)
            return parsed
        except Exception:
            return None


def start_cidr_prewarmer() -> None:
    """后台异步预热威胁/机房/VPN 网段列表，使首个用户请求亦能毫秒级命中内存区间树。"""
    def _worker() -> None:
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            list(pool.map(lambda item: load_cidr_list(item, timeout=12.0), CIDR_LISTS))

    t = threading.Thread(target=_worker, daemon=True, name="cidr-prewarmer")
    t.start()


def _intersect_merged(starts: list[int], merged: list[tuple[int, int]], a: int, b: int) -> list[tuple[int, int]]:
    if not merged:
        return []
    idx = bisect.bisect_right(starts, b) - 1
    out: list[tuple[int, int]] = []
    while idx >= 0 and merged[idx][1] >= a:
        out.append(merged[idx])
        idx -= 1
    return out


def _overlap_count(merged_a: list[tuple[int, int]], merged_b: list[tuple[int, int]]) -> int:
    total = 0
    j = 0
    len_b = len(merged_b)
    for st, en in merged_a:
        while j < len_b and merged_b[j][1] < st:
            j += 1
        k = j
        while k < len_b and merged_b[k][0] <= en:
            total += min(en, merged_b[k][1]) - max(st, merged_b[k][0]) + 1
            k += 1
    return total


def _merge_route_cidrs(routes: list[str]) -> tuple[list[tuple[int, int]], int]:
    raw: list[tuple[int, int]] = []
    for cidr in routes:
        if ":" in cidr or "/" not in cidr:
            continue
        addr_s, plen_s = cidr.split("/", 1)
        parts = addr_s.split(".")
        if len(parts) != 4 or not plen_s.isdigit() or not all(p.isdigit() for p in parts):
            continue
        plen = int(plen_s)
        if not (0 <= plen <= 32):
            continue
        u = (int(parts[0]) << 24) | (int(parts[1]) << 16) | (int(parts[2]) << 8) | int(parts[3])
        mask = (0xFFFFFFFF << (32 - plen)) & 0xFFFFFFFF if plen > 0 else 0
        st = u & mask
        raw.append((st, st + (1 << (32 - plen)) - 1))
    raw.sort()
    merged: list[tuple[int, int]] = []
    for st, en in raw:
        if merged and st <= merged[-1][1] + 1:
            if en > merged[-1][1]:
                merged[-1] = (merged[-1][0], en)
        else:
            merged.append((st, en))
    size = sum(en - st + 1 for st, en in merged)
    return merged, size


# ---------------------------------------------------------------------------
# ASN 档案获取、自报冲突核验 (inferASN) 与租赁段判定 (detectLease)
# ---------------------------------------------------------------------------


def fetch_asn_profile(asn: int, prefix: str | None = None) -> dict[str, Any]:
    cache_key = f"AS{asn}:{prefix or ''}"
    cached = ASN_CACHE.get(cache_key)
    if isinstance(cached, dict):
        return cached

    profile: dict[str, Any] = {"asn": asn}

    def _ripe(call: str, params: dict[str, str], t_sec: float = 1.9) -> Any:
        q = urllib.parse.urlencode({**params, "sourceapp": "whoprobe"})
        return _http_json(f"https://stat.ripe.net/data/{call}/data.json?{q}", timeout=t_sec)

    tasks: dict[str, concurrent.futures.Future[Any]] = {
        "overview": _INTEL_POOL.submit(_ripe, "as-overview", {"resource": f"AS{asn}"}, 1.8),
        "pdb": _INTEL_POOL.submit(_http_json, f"https://www.peeringdb.com/api/net?asn={asn}", 1.8),
        "rdap": _INTEL_POOL.submit(_rdap_json, f"autnum/{asn}", 1.9),
        "guide": _INTEL_POOL.submit(_http_json, f"https://ip.guide/AS{asn}", 1.9),
        "ann": _INTEL_POOL.submit(_ripe, "announced-prefixes", {"resource": f"AS{asn}"}, 1.9),
    }
    if prefix:
        tasks["rpki"] = _INTEL_POOL.submit(_ripe, "rpki-validation", {"resource": f"AS{asn}", "prefix": prefix}, 1.7)

    # 硬挂钟上限 1.8 秒，任何超时慢源直接跳过，绝不阻塞 HTTP 响应
    concurrent.futures.wait(list(tasks.values()), timeout=1.8)

    def _done_val(key: str) -> Any | None:
        fut = tasks.get(key)
        if fut and fut.done():
            try:
                return fut.result()
            except Exception:
                return None
        return None

    ov_raw = _done_val("overview")
    if isinstance(ov_raw, dict):
        ov = ov_raw.get("data") or {}
        profile["holder"] = ov.get("holder")

    pdb_raw = _done_val("pdb")
    if isinstance(pdb_raw, dict):
        pdb_data = pdb_raw.get("data") or []
        if pdb_data and isinstance(pdb_data[0], dict):
            n0 = pdb_data[0]
            profile["pdb"] = {
                "name": n0.get("name"),
                "type": n0.get("info_type"),
                "types": n0.get("info_types") if isinstance(n0.get("info_types"), list) else None,
                "ratio": n0.get("info_ratio"),
                "traffic": n0.get("info_traffic"),
                "scope": n0.get("info_scope"),
            }

    rdap_as = _done_val("rdap")
    if isinstance(rdap_as, dict):
        evs = {e.get("eventAction"): e.get("eventDate") for e in (rdap_as.get("events") or []) if isinstance(e, dict)}
        profile["regDate"] = evs.get("registration")
        profile["asCountry"] = _cc(rdap_as.get("country"))
        profile["rdapName"] = rdap_as.get("name")
        profile["asRir"] = _rir_name(rdap_as.get("port43"))

    routes: list[str] = []
    gd = _done_val("guide")
    if isinstance(gd, dict):
        v4_routes = (gd.get("routes") or {}).get("v4")
        if isinstance(v4_routes, list):
            routes = [str(r) for r in v4_routes if isinstance(r, str)]
        if not profile.get("asCountry"):
            profile["asCountry"] = _cc(gd.get("country"))
        if not profile.get("asRir"):
            profile["asRir"] = _rir_name(gd.get("rir"))

    if not routes:
        ann_raw = _done_val("ann")
        if isinstance(ann_raw, dict):
            ann = ann_raw.get("data") or {}
            routes = [
                str(item.get("prefix"))
                for item in (ann.get("prefixes") or [])
                if isinstance(item, dict) and isinstance(item.get("prefix"), str) and ":" not in item["prefix"]
            ]

    if routes:
        merged_routes, v4_count = _merge_route_cidrs(routes)
        profile["v4Prefixes"] = len(routes)
        profile["v4Ips"] = v4_count
        profile["_mergedRoutes"] = merged_routes

    rp_raw = _done_val("rpki")
    if isinstance(rp_raw, dict):
        rp = rp_raw.get("data") or {}
        # RIPEstat 的无效状态是 invalid_asn / invalid_length，下游统一按 invalid 判定。
        status = str(rp.get("status") or "")
        profile["rpki"] = "invalid" if status.startswith("invalid") else status or None
        if status.startswith("invalid_"):
            profile["rpkiReason"] = status[len("invalid_"):]

    # 统一输出前端可直接消费的标准字段别名
    pdb_obj = profile.get("pdb") if isinstance(profile.get("pdb"), dict) else {}
    profile["name"] = profile.get("holder") or pdb_obj.get("name") or profile.get("rdapName")
    profile["peeringdbType"] = pdb_obj.get("type")
    profile["trafficRatio"] = pdb_obj.get("ratio")
    profile["v4Size"] = profile.get("v4Ips")
    profile["prefixesV4Count"] = profile.get("v4Prefixes")
    profile["asnRegDate"] = profile.get("regDate")

    ASN_CACHE.set(cache_key, profile)
    return profile


# 按需查询，与当前 ASN 档案及纯净度评分独立。
_ROUTE_HISTORY_DOC = "https://stat.ripe.net/docs/data-api/api-endpoints/routing-history.html"
_ROUTE_HISTORY_URL = "https://stat.ripe.net/data/routing-history/data.json"
_ROUTE_HISTORY_DAYS = 30
_ROUTE_HISTORY_MIN_PEERS = 1
_ROUTE_HISTORY_MAX_ROWS = 1000
_ROUTE_HISTORY_MAX_BYTES = 1024 * 1024
# is_global 对整个大段只看边界，仍需排除落在段内的特殊用途地址块。
_ROUTE_NONPUBLIC = {
    4: tuple(map(ipaddress.ip_network, (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
        "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
        "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3",
    ))),
    6: tuple(map(ipaddress.ip_network, ("2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20"))),
}
_ROUTE_V6_UNICAST = ipaddress.IPv6Network("2000::/3")


def _public_route_prefix(prefix: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    if not isinstance(prefix, str) or len(prefix) > 49 or not re.fullmatch(r"[0-9a-fA-F:.]+/[0-9]{1,3}", prefix):
        return None
    try:
        # 不将带主机位的输入纠正后发送，也不接受 /32、/128 或默认路由。
        net = ipaddress.ip_network(prefix, strict=True)
    except ValueError:
        return None
    if not 0 < net.prefixlen < net.max_prefixlen or not net.is_global:
        return None
    if isinstance(net, ipaddress.IPv6Network) and not net.subnet_of(_ROUTE_V6_UNICAST):
        return None
    return None if any(net.overlaps(block) for block in _ROUTE_NONPUBLIC[net.version]) else net


class _NoRouteHistoryRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _route_history_json(query: str) -> Any:
    # 只向固定的情报索引发请求，不跟随重定向、不转发访客头部。
    req = urllib.request.Request(f"{_ROUTE_HISTORY_URL}?{query}", headers={
        "User-Agent": "BGP-Routing-History-Client", "Accept": "application/json",
    })
    opener = urllib.request.build_opener(_NoRouteHistoryRedirect())
    with opener.open(req, timeout=3.0) as resp:
        raw = resp.read(_ROUTE_HISTORY_MAX_BYTES + 1)
    if len(raw) > _ROUTE_HISTORY_MAX_BYTES:
        raise ValueError("route history response too large")
    return json.loads(raw)


def _route_time(value: Any) -> datetime:
    if not isinstance(value, str) or len(value) < 19:
        raise ValueError("invalid RIS timestamp")
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    # RIPEstat 通常返回不带后缀的 UTC 时间。
    return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _route_iso(value: datetime) -> str:
    return value.isoformat().replace("+00:00", "Z")


def _route_timeline(
    data: dict[str, Any], net: ipaddress.IPv4Network | ipaddress.IPv6Network, start: datetime, end: datetime,
) -> list[dict[str, Any]]:
    events: dict[datetime, Counter[int]] = {}
    snapshots: dict[datetime, set[int]] = {}
    groups = data.get("by_origin")
    if not isinstance(groups, list):
        raise ValueError("missing RIS origin groups")
    rows = intervals = 0
    for group in groups:
        prefixes = group.get("prefixes") if isinstance(group, dict) else None
        if not isinstance(prefixes, list):
            raise ValueError("invalid RIS prefix list")
        rows += len(prefixes)
        if rows >= _ROUTE_HISTORY_MAX_ROWS:
            raise ValueError("potentially truncated RIS result")
        for item in prefixes:
            if not isinstance(item, dict) or not isinstance(item.get("prefix"), str) or "/" not in item["prefix"]:
                raise ValueError("invalid RIS prefix record")
            if ipaddress.ip_network(item["prefix"]) != net:
                continue  # 覆盖/更细前缀不能算作本前缀宣告。
            origin = re.fullmatch(r"(?:AS)?([0-9]{1,10})", str(group.get("origin")), re.I)
            periods = item.get("timelines")
            if not origin or not 0 < (asn := int(origin[1])) < 2**32 or not isinstance(periods, list):
                raise ValueError("invalid RIS origin or timelines")
            intervals += len(periods)
            if intervals > 256:
                raise ValueError("too many RIS intervals")
            for period in periods:
                if not isinstance(period, dict):
                    raise ValueError("invalid RIS timeline item")
                lo, hi = _route_time(period.get("starttime")), _route_time(period.get("endtime"))
                if hi < lo:
                    raise ValueError("reversed RIS timeline")
                if lo == hi and start <= lo <= end:
                    snapshots.setdefault(lo, set()).add(asn)
                lo, hi = max(lo, start), min(hi, end)
                if lo < hi:
                    events.setdefault(lo, Counter())[asn] += 1
                    events.setdefault(hi, Counter())[asn] -= 1

    # 用半开区间消除相接边界上的假重叠；单时刻记录仍是一个观测。
    active: Counter[int] = Counter()
    timeline: list[dict[str, Any]] = []

    def record(lo: datetime, hi: datetime, origins: list[int]) -> None:
        if not origins:
            return
        start_iso, end_iso = _route_iso(lo), _route_iso(hi)
        if lo != hi and timeline and timeline[-1]["end"] == start_iso and timeline[-1]["origins"] == origins:
            timeline[-1]["end"] = end_iso
        else:
            timeline.append({"start": start_iso, "end": end_iso, "origins": origins})

    previous = None
    for when in sorted(events.keys() | snapshots.keys()):
        if previous is not None and active:
            record(previous, when, sorted(active))
        for asn, delta in events.get(when, {}).items():
            active[asn] += delta
            if not active[asn]:
                del active[asn]
        if when in snapshots:
            record(when, when, sorted(active.keys() | snapshots[when]))
        previous = when
    return timeline


def fetch_route_history(prefix: str) -> dict[str, Any]:
    """近 30 天的精确公共前缀 RIS 观测；没有观测不代表路由不存在或稳定。"""
    net = _public_route_prefix(prefix)
    result: dict[str, Any] = {
        "ok": False, "status": "invalid", "prefix": str(net) if net is not None else None,
        "source": "RIPEstat (RIS)", "sourceUrl": _ROUTE_HISTORY_DOC, "minPeers": _ROUTE_HISTORY_MIN_PEERS,
        "window": None, "origins": [], "multiOrigin": None, "originChanged": None, "timeline": [], "cacheHit": False,
    }
    if net is None:
        return {**result, "error": "invalid-prefix"}

    key = str(net)
    cached = ROUTE_HISTORY_CACHE.get(key)
    if cached is not None:
        return {**deepcopy(cached), "cacheHit": True}

    end = datetime.now(timezone.utc).replace(microsecond=0)
    start = end - timedelta(days=_ROUTE_HISTORY_DAYS)
    result.update(status="unknown", window={"start": _route_iso(start), "end": _route_iso(end)})
    # 省略 endtime，让上游使用最近可用的 BGP 数据；以其返回的窗口为准。
    query = urllib.parse.urlencode({
        "resource": key, "starttime": _route_iso(start), "min_peers": _ROUTE_HISTORY_MIN_PEERS,
        "include_first_hop": "false", "max_rows": _ROUTE_HISTORY_MAX_ROWS,
    })
    try:
        raw = _route_history_json(query)
        if not isinstance(raw, dict) or raw.get("status") != "ok" or not isinstance(raw.get("data"), dict):
            raise ValueError("unsuccessful RIS response")
        data = raw["data"]
        start = max(start, _route_time(data.get("query_starttime")))
        end = min(end, _route_time(data.get("query_endtime")))
        if start >= end:
            raise ValueError("empty RIS observation window")
        timeline = _route_timeline(data, net, start, end)
        states = list({frozenset(row["origins"]) for row in timeline})
        result.update(ok=True, status="observed" if states else "not_observed", timeline=timeline,
                      window={"start": _route_iso(start), "end": _route_iso(end)})
        if states:
            result.update(
                origins=sorted(set().union(*states)),
                multiOrigin=any(len(state) > 1 for state in states),
                # 观察到互不相交的起源集合才算变更；短暂增加第二起源本身不算。
                originChanged=any(state.isdisjoint(other) for i, state in enumerate(states) for other in states[:i]),
            )
    except urllib.error.URLError as err:
        result["error"] = "timeout" if isinstance(err.reason, TimeoutError) else "upstream-error"
    except TimeoutError:
        result["error"] = "timeout"
    except (OSError, http.client.HTTPException):
        result["error"] = "upstream-error"
    except (ValueError, OverflowError, RecursionError):
        result["error"] = "invalid-upstream-response"

    ROUTE_HISTORY_CACHE.set(key, deepcopy(result), ttl_sec=None if result["ok"] else 45.0)
    return result


def infer_asn_class(
    asn: int | None,
    names: list[str],
    pdb: dict[str, Any] | None,
    v4_ips: int | None,
    ipapiis_type: str | None,
    iplocate_type: str | None,
    company_types: list[tuple[str, str]],
    reg_date: str | None,
) -> dict[str, Any]:
    if not asn:
        return {"cls": None, "label": "未知", "hostingShare": 0.0, "confidence": 0.0, "reasons": [], "conflict": None}

    votes: dict[str, float] = {}
    own_votes: dict[str, float] = {}
    own_reasons: list[str] = []
    seen_votes: dict[str, float] = {}
    reasons: list[str] = []
    independent = False

    def _vote(cls: str, w: float, reason: str | None = None, is_self: bool = False) -> None:
        nonlocal independent
        votes[cls] = votes.get(cls, 0.0) + w
        if reason:
            reasons.append(reason)
        if is_self:
            own_votes[cls] = own_votes.get(cls, 0.0) + w
            if reason:
                own_reasons.append(reason)
        else:
            independent = True
            seen_votes[cls] = seen_votes.get(cls, 0.0) + w

    known = KNOWN_ASN_MAP.get(asn)
    if known:
        _vote(known, 3.0, f"AS{asn} 属于已知{ASN_CLASS_LABELS[known]}名单")
    if asn in TRANSIT_HOSTING_ASNS:
        _vote("hosting", 1.2, "该骨干网同时经营大量机房/跨境专线业务")

    if pdb:
        ptypes = pdb.get("types") or ([pdb["type"]] if pdb.get("type") else [])
        for pt in ptypes:
            if pt in PDB_TYPE_MAP:
                mc, mw = PDB_TYPE_MAP[pt]
                _vote(mc, mw, f"PeeringDB 自报：{pt}", is_self=True)
        ratio = str(pdb.get("ratio") or "")
        if ratio in ("Heavy Outbound", "Mostly Outbound"):
            _vote("hosting", 0.8, f"PeeringDB 流量以出向为主 ({ratio})，具服务器特征", is_self=True)
        elif ratio in ("Heavy Inbound", "Mostly Inbound"):
            _vote("isp", 0.8, f"PeeringDB 流量以入向为主 ({ratio})，具宽带接入特征", is_self=True)

    joined_names = " | ".join(n for n in names if n)
    for cls, pat, w in ASN_KEYWORDS:
        m = pat.search(joined_names)
        if m:
            _vote(cls, w, f"机构名称含{ASN_CLASS_LABELS[cls]}特征词 ({m.group(0)})", is_self=True)
            break

    comp_map = {"residential": "isp", "mobile": "mobile", "hosting": "hosting", "business": "business", "education": "education", "government": "government"}
    for by_name, cval in company_types:
        if cval in comp_map:
            _vote(comp_map[cval], 1.0, f"{by_name} 公司类型：{cval}")

    for src_label, raw_t in (("ipapi.is", ipapiis_type), ("IPLocate", iplocate_type)):
        if raw_t:
            rt = str(raw_t).lower()
            mapped = {"isp": "isp", "hosting": "hosting", "business": "business", "education": "education", "government": "government"}.get(rt)
            if mapped:
                _vote(mapped, 1.5, f"{src_label} ASN 类型：{rt}")

    if isinstance(v4_ips, int) and v4_ips > 0:
        if v4_ips >= 1_000_000:
            _vote("isp", 0.5, f"宣告 {v4_ips:,} 个 IPv4 地址（大型运营商规模）")
        elif v4_ips <= 4096:
            _vote("hosting", 0.4, f"仅宣告 {v4_ips:,} 个 IPv4 地址（微型宣告段）")

    if reg_date and not known:
        try:
            yr = int(reg_date[:4])
            if time.gmtime().tm_year - yr < 5:
                _vote("hosting", 0.4, f"ASN 注册于 {reg_date[:10]}（新近注册 ASN）")
        except ValueError:
            pass

    if not votes:
        return {"cls": None, "label": "未知", "hostingShare": 0.0, "confidence": 0.0, "reasons": [], "conflict": None}

    ranked = sorted(votes.items(), key=lambda x: x[1], reverse=True)
    total_w = sum(v for _, v in ranked)
    top_cls, top_w = ranked[0]
    hosting_share = (votes.get("hosting", 0.0) + votes.get("cdn", 0.0) + 0.3 * votes.get("transit", 0.0)) / total_w
    conf = min(1.0, top_w / 4.0) * (top_w / total_w)
    if not independent:
        conf *= 0.65
        reasons.append("仅含 ASN 自报资料（PeeringDB/名称），缺乏独立第三方佐证")

    # 自报与独立证据冲突核验（抓伪家宽 ISP 包装）
    conflict = None
    if own_votes and seen_votes:
        own_top = max(own_votes.items(), key=lambda x: x[1])[0]
        seen_total = sum(seen_votes.values())
        seen_top = max(seen_votes.items(), key=lambda x: x[1])[0]
        if seen_total >= 1.5:
            seen_dc = (seen_votes.get("hosting", 0.0) + seen_votes.get("cdn", 0.0)) / seen_total
            if own_top not in {"hosting", "cdn", "transit"} and seen_top in {"hosting", "cdn"} and seen_dc >= 0.5:
                conflict = f"自报为「{ASN_CLASS_LABELS[own_top]}」，但独立证据指向「{ASN_CLASS_LABELS[seen_top]}」（机房倾向 {round(seen_dc * 100)}%）"

    return {
        "cls": top_cls,
        "label": ASN_CLASS_LABELS.get(top_cls, top_cls),
        "hostingShare": round(hosting_share, 2),
        "confidence": round(conf, 2),
        "reasons": reasons[:6],
        "conflict": conflict,
    }


def detect_ip_lease(
    rdap_ip: dict[str, Any] | None,
    holder: str | None,
    orgs: list[str],
    as_rir: str | None,
    as_country: str | None,
    geo_country: str | None,
) -> dict[str, Any] | None:
    if not rdap_ip:
        return None
    stop_words = {"inc", "ltd", "llc", "limited", "the", "and", "corp", "corporation", "company", "network", "networks", "global", "international", "internet", "services", "asn", "telecom", "communications"}

    def _tokens(s: str | None) -> set[str]:
        words = re.sub(r"[^a-z0-9 ]", " ", str(s or "").lower()).split()
        return {w for w in words if len(w) > 2 and w not in stop_words}

    weights: list[float] = []
    reasons: list[str] = []
    org_name = rdap_ip.get("orgName") or rdap_ip.get("netname")
    holder_toks = _tokens(holder)
    overlap = any(w in holder_toks for w in _tokens(org_name))
    status_str = str(rdap_ip.get("status") or "")
    sub_alloc = bool(re.search(r"SUB-ALLOCATED|ASSIGNED PA|REASSIGNED|REALLOCATED|ALLOCATED-BY-LIR", status_str, re.I))

    if org_name and holder and not overlap and sub_alloc:
        weights.append(0.4)
        reasons.append(f"地址段登记给 {org_name}，与 BGP 宣告方 {holder} 不同")

    reg_date = str(rdap_ip.get("regDate") or "")
    if len(reg_date) >= 4 and reg_date[:4].isdigit() and sub_alloc:
        if time.gmtime().tm_year - int(reg_date[:4]) <= 3:
            weights.append(0.25)
            reasons.append(f"{reg_date[:10]} 新近子分配地址段")

    broker_haystack = " ".join(str(x) for x in [rdap_ip.get("abuseName"), rdap_ip.get("abuseEmail"), rdap_ip.get("netname"), rdap_ip.get("orgName"), *orgs] if x)
    m_brk = BROKER_RE.search(broker_haystack)
    if m_brk:
        weights.append(0.6)
        reasons.append(f"管理/滥用联系人命中 IP 租赁/托管平台 ({m_brk.group(0)})")
        if org_name and holder and not overlap and not sub_alloc:
            reasons.append(f"地址段登记给 {org_name}，挂靠在运营商 {holder} 宣告")

    ip_rir = rdap_ip.get("rir")
    if ip_rir and as_rir and ip_rir.upper() != as_rir.upper():
        weights.append(0.35)
        reasons.append(f"地址段归属 {ip_rir}，而宣告 ASN 归属 {as_rir}")
    elif rdap_ip.get("regCountry") and as_country and geo_country:
        rc = rdap_ip["regCountry"]
        if rc != as_country and rc != geo_country:
            weights.append(0.25)
            reasons.append(f"注册国 ({rc})、ASN 国 ({as_country}) 与定位国 ({geo_country}) 三方分离")

    prod = 1.0
    for w in weights:
        prod *= (1.0 - w)
    conf = round(1.0 - prod, 2)
    return {
        "leased": conf >= 0.5,
        "possible": 0.3 <= conf < 0.5,
        "confidence": conf,
        "reasons": reasons,
    }


# ---------------------------------------------------------------------------
# 多源加权几率投票 (E = H / (H + N)) 与综合纯净度评分
# ---------------------------------------------------------------------------


def _tally_votes(votes: list[dict[str, Any]]) -> dict[str, Any]:
    known = [v for v in votes if isinstance(v.get("value"), bool)]
    pos = [v for v in known if v["value"] is True]
    neg = [v for v in known if v["value"] is False]
    hard = any(v.get("hard") for v in pos)
    H = 0.0
    for v in pos:
        w = min(0.95, float(v.get("w", 0.5)))
        H += (w / (1.0 - w)) if v.get("obs") else w
    N = sum(float(v.get("w", 0.5)) for v in neg)
    E = 1.0 if hard else (H / (H + N) if (H + N) > 0 and H > 0 else 0.0)
    return {
        "E": round(E, 3),
        "yes": len(pos),
        "of": len(known),
        "hard": hard,
        "by": [v["by"] for v in pos],
        "clear": [v["by"] for v in neg],
    }


def _evidence_state(value: Any) -> str:
    return "hit" if value is True else "clear" if value is False else "unknown"


SPAMHAUS_CACHE = SimpleTTLCache(maxsize=4, ttl_sec=43200.0)


def load_spamhaus_drop(name: str) -> list[Any]:
    """drop_v4 / drop_v6 返回 (网段, SBL 编号)，asndrop 返回 ASN；空名单视为下载异常。"""
    cached = SPAMHAUS_CACHE.get(name)
    if cached is None:
        cached = []
        for line in _http_text(f"https://www.spamhaus.org/drop/{name}.json", 5.0).splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if name == "asndrop" and "asn" in row:
                cached.append(row["asn"])
            elif "cidr" in row:
                cached.append((ipaddress.ip_network(row["cidr"]), row.get("sblid")))
        if not cached:
            raise ValueError("empty list")
        SPAMHAUS_CACHE.set(name, cached)
    return cached


def match_spamhaus(ip: str, asn: int | None, drop: list[Any] | None, asndrop: list[Any] | None) -> dict[str, Any]:
    """缺少的名单返回 None（未测），不当作未命中。"""
    addr = ipaddress.ip_address(ip)
    hit = next(((str(net), sbl) for net, sbl in drop or [] if addr in net), None)
    return {
        "listed": None if drop is None else hit is not None,
        "prefix": hit[0] if hit else None, "sbl": hit[1] if hit else None,
        "asn": asn, "asnListed": asn in asndrop if asn and asndrop is not None else None,
    }


def inspect_ip_intelligence(target_ip: str, enable_active_443: bool = True, enable_port_scan: bool = False) -> dict[str, Any]:
    norm_ip, ip_ver = normalize_public_ip(target_ip)
    if not norm_ip or not ip_ver:
        return {"ok": False, "error": "invalid-or-private-ip", "targetIp": target_ip}

    cache_key = f"{norm_ip}:{1 if enable_active_443 else 0}:{1 if enable_port_scan else 0}"
    cached = INTEL_CACHE.get(cache_key)
    if isinstance(cached, dict):
        out = dict(cached)
        out["cacheHit"] = True
        return out

    t_start = time.monotonic()

    # Stage 1: 共享线程池并发拉取 8 大情报源 + RDAP + Shodan + SFS + OTX + Onionoo + 12 项 DNSBL + 15 项 CIDR + :443 握手
    source_specs = [
        ("ipapiis", "ipapi.is", _src_ipapiis, ("vpn", "proxy", "tor", "hosting", "abuser")),
        ("ipquery", "IPQuery", _src_ipquery, ("vpn", "proxy", "tor", "hosting")),
        ("iplocate", "IPLocate", _src_iplocate, ("vpn", "proxy", "tor", "hosting", "abuser")),
        ("blackbox", "Blackbox v3", _src_blackbox, ("vpn", "proxy", "tor", "hosting")),
        ("ipapi", "ip-api.com", _src_ipapi, ("proxy", "hosting")),
        ("ipinfo", "IPinfo", _src_ipinfo, ()),
        ("ipleak", "MaxMind (ipleak)", _src_ipleak, ()),
        ("freeipapi", "FreeIPAPI (DB-IP)", _src_freeipapi, ("proxy",)),
    ]
    if _ipdata_config():
        source_specs.append(("ipdata", "ipdata.co", _src_ipdata, ("vpn", "proxy", "tor", "hosting", "abuser")))
    sources: list[dict[str, Any]] = []

    f_srcs = [_INTEL_POOL.submit(_query_source, sid, fn, norm_ip) for sid, _, fn, _ in source_specs]
    f_bgp = _INTEL_POOL.submit(_fetch_bgp_origin, norm_ip)
    f_rdap = _INTEL_POOL.submit(_fetch_rdap_ip, norm_ip)
    f_shodan = _INTEL_POOL.submit(_fetch_shodan, norm_ip)
    f_sfs = _INTEL_POOL.submit(_fetch_sfs, norm_ip)
    f_otx = _INTEL_POOL.submit(_fetch_otx, norm_ip, ip_ver)
    f_tor = _INTEL_POOL.submit(_fetch_onionoo, norm_ip, ip_ver)
    f_dnsbls = [_INTEL_POOL.submit(_check_single_dnsbl, entry, norm_ip, ip_ver) for entry in DNSBLS]
    f_cidrs = [_INTEL_POOL.submit(load_cidr_list, entry, 2.4) for entry in CIDR_LISTS] if ip_ver == 4 else []
    f_drop = _INTEL_POOL.submit(load_spamhaus_drop, f"drop_v{ip_ver}")
    f_asndrop = _INTEL_POOL.submit(load_spamhaus_drop, "asndrop")
    f_raw443 = _INTEL_POOL.submit(_probe_raw_tls_443, norm_ip) if enable_active_443 else None
    f_ports = _INTEL_POOL.submit(probe_exit_ports, norm_ip) if enable_port_scan else None

    all_s1 = [*f_srcs, f_drop, f_asndrop, f_bgp, f_rdap, f_shodan, f_sfs, f_otx, f_tor, *f_dnsbls, *f_cidrs]
    if f_raw443 is not None:
        all_s1.append(f_raw443)
    if f_ports is not None:
        all_s1.append(f_ports)

    # 硬挂钟预算 2.6 秒：慢源后台自然收尾，绝不调用 shutdown(wait=True) 卡死请求
    concurrent.futures.wait(all_s1, timeout=2.6)

    def _safe_res(fut: concurrent.futures.Future[Any] | None, default: Any = None) -> Any:
        if fut is not None and fut.done():
            try:
                return fut.result()
            except Exception:
                return default
        return default

    for fut in f_srcs:
        res = _safe_res(fut)
        if isinstance(res, dict):
            sources.append(res)

    rdap_ip = _safe_res(f_rdap)
    shodan = _safe_res(f_shodan)
    sfs = _safe_res(f_sfs)
    otx = _safe_res(f_otx)
    onionoo = _safe_res(f_tor)
    dnsbl_results = [
        _safe_res(f, {"id": entry["id"], "name": entry["name"], "kind": entry["kind"], "status": "timeout", "listed": False})
        for entry, f in zip(DNSBLS, f_dnsbls)
    ]
    dnsbl_states = [
        "not_applicable" if ip_ver == 6 else _evidence_state(d.get("listed") if d.get("status") == "ok" else None)
        for d in dnsbl_results
    ]
    listed_dnsbls = [d for d, state in zip(dnsbl_results, dnsbl_states) if state == "hit"]
    loaded_cidrs = [_safe_res(f) for f in f_cidrs]
    raw_tls443 = _safe_res(f_raw443, {"port443Open": False, "tlsActive": False, "certInfo": {}, "rttMs": None})
    exit_ports = _safe_res(f_ports, {"probed": False, "reason": "timeout"}) if f_ports is not None else {"probed": False, "reason": "disabled"}

    # 提取去重定位共识（按底层数据源家族去重）
    family_best: dict[str, dict[str, Any]] = {}
    for s in sources:
        if not s.get("country") or s.get("geoVote") is False:
            continue
        fam = GEO_FAMILY.get(s["id"], s["id"])
        w = float(SOURCE_WEIGHTS.get(s["id"], {}).get("geo", 1.0))
        if fam not in family_best or w > family_best[fam]["w"]:
            family_best[fam] = {
                "country": s["country"],
                "region": s.get("region"),
                "city": s.get("city"),
                "tz": s.get("tz"),
                "w": w,
                "by": s["name"],
            }

    country_weights: dict[str, float] = {}
    country_by: dict[str, list[str]] = {}
    for item in family_best.values():
        cc = item["country"]
        country_weights[cc] = country_weights.get(cc, 0.0) + item["w"]
        country_by.setdefault(cc, []).append(item["by"])

    total_geo_w = sum(country_weights.values()) or 1.0
    ranked_countries = sorted(country_weights.items(), key=lambda x: x[1], reverse=True)
    consensus_country = ranked_countries[0][0] if ranked_countries else None
    country_support = round(ranked_countries[0][1] / total_geo_w, 2) if ranked_countries else 1.0
    # 城市/地区取自同一批源，时区单独加权；避免「首个返回者」决定结果或拼出不存在的城市+地区组合。
    local = [it for it in family_best.values() if it["country"] == consensus_country]
    city_key = _weighted_top([(_name_key(it["city"]) or it["city"], it["w"]) for it in local if it.get("city")])
    city_items = sorted((it for it in local if it.get("city") and (_name_key(it["city"]) or it["city"]) == city_key), key=lambda it: -it["w"])
    consensus_city = city_items[0]["city"] if city_items else None
    consensus_region = next((it["region"] for it in city_items if it.get("region")), None) if city_items else _weighted_top(
        [(it["region"], it["w"]) for it in local if it.get("region")])
    consensus_tz = _weighted_top([(it["tz"], it["w"]) for it in local if it.get("tz")])

    # 主 ASN / 前缀以 BGP 实测为准；RPKI 必须用同一条路由的前缀与起源校验
    bgp_origin = _safe_res(f_bgp)
    primary_asn, primary_prefix = _primary_route(sources, bgp_origin)
    primary_prefix = primary_prefix or (rdap_ip.get("cidr") if rdap_ip else None)
    # Shodan 的 hostnames 混有证书域名，不是 PTR，不能参与主机名分类。
    hostname = next((s.get("hostname") for s in sources if s.get("hostname")), None)
    ptr_hint = classify_ptr_hostname(hostname)

    # Stage 2: 拉取 BGP ASN 档案（硬上限 1.8s）+ 基于已采集 :443 证书执行毫秒级 Reality 归属核验
    asn_prof = fetch_asn_profile(primary_asn, primary_prefix) if primary_asn else {}
    tls443 = _finalize_tls_443(norm_ip, raw_tls443, primary_asn) if enable_active_443 else {"probed": False, "verdict": "skipped"}

    # Stage 3: CIDR 命中、同 /24 脏邻居与全 ASN 滥用密度计算
    cidr_hits: list[dict[str, Any]] = []
    cidr_states = {entry["id"]: "unknown" if ip_ver == 4 else "not_applicable" for entry in CIDR_LISTS}
    neighbour_ips: set[int] = set()
    neighbour_lists: list[str] = []
    whole_block_lists: list[str] = []
    x4b_dc_hit: bool | None = None
    x4b_vpn_hit: bool | None = None
    open_proxy_hit = False
    cidr_tor_hit = False

    if ip_ver == 4:
        ip_u32 = _ipv4_to_u32(norm_ip)
        block_start = ip_u32 & 0xFFFFFF00
        block_end = block_start + 255
        for entry, parsed in zip(CIDR_LISTS, loaded_cidrs):
            if not parsed or not parsed[1]:
                continue
            starts, merged, _ = parsed
            direct = _intersect_merged(starts, merged, ip_u32, ip_u32)
            is_hit = len(direct) > 0
            cidr_states[entry["id"]] = _evidence_state(is_hit)
            kind = entry["kind"]
            if entry["id"] == "x4bdc":
                x4b_dc_hit = is_hit
            elif entry["id"] == "x4bvpn":
                x4b_vpn_hit = is_hit
            elif kind == "proxy" and is_hit:
                open_proxy_hit = True
            elif kind == "tor" and is_hit:
                cidr_tor_hit = True

            if is_hit:
                cidr_hits.append({"id": entry["id"], "name": entry["name"], "kind": kind, "pts": entry["pts"]})

            if kind in {"attack", "spam"}:
                ov = _intersect_merged(starts, merged, block_start, block_end)
                had_nb = False
                for st, en in ov:
                    if st <= block_start and en >= block_end:
                        whole_block_lists.append(entry["name"])
                        continue
                    for addr_u in range(max(st, block_start), min(en, block_end) + 1):
                        if addr_u != ip_u32:
                            neighbour_ips.add(addr_u)
                            had_nb = True
                if had_nb:
                    neighbour_lists.append(entry["name"])

    asn_rep: dict[str, Any] | None = None
    merged_routes = asn_prof.get("_mergedRoutes")
    asn_v4_size = asn_prof.get("v4Ips") or 0
    if ip_ver == 4 and merged_routes and asn_v4_size > 0:
        listed_in_asn = 0
        global_listed = 0
        for entry, parsed in zip(CIDR_LISTS, loaded_cidrs):
            if not entry.get("density") or cidr_states[entry["id"]] == "unknown" or not parsed:
                continue
            _, merged, total_ips = parsed
            listed_in_asn += _overlap_count(merged, merged_routes)
            global_listed += total_ips
        if global_listed > 0:
            per_10k = (listed_in_asn / asn_v4_size) * 10000.0
            baseline = (global_listed / ROUTED_IPV4_SPACE) * 10000.0
            asn_rep = {
                "asnIps": asn_v4_size,
                "listedIps": listed_in_asn,
                "per10k": round(per_10k, 2),
                "ratio": round(per_10k / baseline, 1) if baseline > 0 else 0.0,
            }

    # Stage 4: ASN 类型推断 & 租赁段判定 & 原生/广播判定
    orgs = [str(s["org"]) for s in sources if s.get("org")]
    if asn_prof.get("holder"):
        orgs.append(str(asn_prof["holder"]))
    comp_types = [(s["name"], str(s["companyType"])) for s in sources if s.get("companyType")]
    ipapiis_src = next((s for s in sources if s["id"] == "ipapiis"), {})
    iplocate_src = next((s for s in sources if s["id"] == "iplocate"), {})

    inferred_asn = infer_asn_class(
        primary_asn,
        orgs,
        asn_prof.get("pdb"),
        asn_prof.get("v4Ips"),
        ipapiis_src.get("asnType"),
        iplocate_src.get("asnType"),
        comp_types,
        asn_prof.get("regDate"),
    )
    lease_info = detect_ip_lease(
        rdap_ip,
        asn_prof.get("holder"),
        orgs,
        asn_prof.get("asRir"),
        asn_prof.get("asCountry"),
        consensus_country,
    )

    reg_countries = [c for c in [
        next((s.get("regCountry") for s in sources if s.get("regCountry")), None),
        rdap_ip.get("regCountry") if rdap_ip else None,
        asn_prof.get("asCountry"),
    ] if c]
    reg_country = reg_countries[0] if reg_countries else None
    is_native = (reg_country == consensus_country) if (reg_country and consensus_country) else None

    # Stage 5: 多源加权几率投票 (VPN / Proxy / Tor / Hosting / Abuser)
    def _collect_flag(flag: str) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for s in sources:
            val = (s.get("flags") or {}).get(flag)
            if not isinstance(val, bool):
                continue
            sw = SOURCE_WEIGHTS.get(s["id"], {"flags": 0.5})
            if sw.get("positiveOnly") and val is False:
                continue
            out.append({"by": s["name"], "value": val, "w": sw.get("flags", 0.5), "obs": bool(sw.get("observed")) and val})
        return out

    vpn_votes = _collect_flag("vpn")
    proxy_votes = _collect_flag("proxy")
    tor_votes = _collect_flag("tor")
    hosting_votes = _collect_flag("hosting")
    abuser_votes = _collect_flag("abuser")

    if x4b_vpn_hit is not None:
        vpn_votes.append({"by": "X4BNet VPN 段", "value": x4b_vpn_hit, "w": 0.7 if x4b_vpn_hit else 0.2})
    if x4b_dc_hit is not None:
        hosting_votes.append({"by": "X4BNet 机房段", "value": x4b_dc_hit, "w": 0.7 if x4b_dc_hit else 0.22})
    if isinstance(ptr_hint.get("hosting"), bool):
        hosting_votes.append({"by": "PTR 主机名命名", "value": ptr_hint["hosting"], "w": 0.45})
    if open_proxy_hit:
        proxy_votes.append({"by": "FireHOL 公开代理列表", "value": True, "w": 0.85, "obs": True})
    if any(d.get("proxy") for d in listed_dnsbls):
        proxy_votes.append({"by": "DroneBL 代理特征码", "value": True, "w": 0.9, "obs": True})
    if shodan and "proxy" in (shodan.get("tags") or []):
        proxy_votes.append({"by": "Shodan 代理标签", "value": True, "w": 0.55, "obs": True})
    if shodan and "vpn" in (shodan.get("tags") or []):
        vpn_votes.append({"by": "Shodan VPN 标签", "value": True, "w": 0.55, "obs": True})
    if tls443.get("realitySuspect"):
        proxy_votes.append({"by": f":443 伪装证书 ({tls443.get('realityBrand')})", "value": True, "w": 0.92, "obs": True})
    if exit_ports.get("probed") and not exit_ports.get("synProxyLikely"):
        if exit_ports.get("proxyOpen"):
            ports_txt = ",".join(str(p) for p in exit_ports["proxyOpen"][:4])
            proxy_votes.append({"by": f"出口开放代理端口 ({ports_txt})", "value": True, "w": 0.85, "obs": True})
        if exit_ports.get("vpnOpen"):
            vpn_votes.append({"by": "出口开放 VPN 服务端口", "value": True, "w": 0.75, "obs": True})
        if exit_ports.get("remoteOpen") or exit_ports.get("panelOpen"):
            hosting_votes.append({"by": "出口开放 SSH/RDP/面板端口", "value": True, "w": 0.4, "obs": True})
    if cidr_tor_hit or any(d["id"] == "dantor" for d in listed_dnsbls) or (onionoo and onionoo.get("torExit")):
        tor_votes.append({"by": "Tor 官方共识/出口表", "value": True, "w": 0.95, "hard": True, "obs": True})
    if sfs and sfs.get("appears", 0) > 0:
        abuser_votes.append({"by": "StopForumSpam", "value": True, "w": 0.8, "obs": True})

    t_vpn = _tally_votes(vpn_votes)
    t_proxy = _tally_votes(proxy_votes)
    t_tor = _tally_votes(tor_votes)
    t_hosting = _tally_votes(hosting_votes)
    t_abuser = _tally_votes(abuser_votes)

    # 缺值不归零；只有可用的实际分数才参与聚合。
    risk_vals = {
        s["id"]: val for s in sources
        if (val := _num_or_none(s.get("risk"))) is not None and 0 <= val <= 100
    }
    agg_risk = round(0.6 * (sum(risk_vals.values()) / len(risk_vals)) + 0.4 * max(risk_vals.values()), 1) if risk_vals else None

    # 记录评分所依赖的来源及派生测量，clear 仅表示该项明确未命中。
    evidence: list[dict[str, Any]] = []

    def _record(id_: str, name: str, group: str, status: str, **details: Any) -> None:
        evidence.append({"id": id_, "name": name, "group": group, "status": status, **details})

    sources_by_id = {s["id"]: s for s in sources}
    flag_checks: list[dict[str, str]] = []
    for id_, name, _, flags in source_specs:
        src = sources_by_id.get(id_, {})
        if flags and not src.get("geoOnly"):
            checks = {flag: _evidence_state((src.get("flags") or {}).get(flag)) for flag in flags}
            status = "hit" if "hit" in checks.values() else "unknown" if "unknown" in checks.values() else "clear"
            flag_checks.append(checks)
            _record(id_, name, "ip", status, checks=checks)
        else:
            _record(id_, name, "ip", "observed" if any(src.get(k) for k in ("country", "asn", "regCountry")) else "unknown")

    for entry, state in zip(DNSBLS, dnsbl_states):
        _record(f"dnsbl:{entry['id']}", entry["name"], "dnsbl", state)
    for entry in CIDR_LISTS:
        _record(f"cidr:{entry['id']}", entry["name"], "cidr", cidr_states[entry["id"]])

    shodan_state = "unknown"
    if shodan and not shodan.get("unseen"):
        shodan_state = "hit" if shodan.get("vulns") or {"proxy", "vpn"}.intersection(shodan.get("tags") or []) else "observed"
    _record("shodan", "Shodan InternetDB", "threat", shodan_state)
    appears = (sfs or {}).get("appears")
    _record("sfs", "StopForumSpam", "threat", _evidence_state(appears > 0 if type(appears) is int else None))
    pulses = (otx or {}).get("pulses")
    otx_state = _evidence_state(pulses > 0 if type(pulses) is int else None)
    _record("otx", "AlienVault OTX", "threat", "observed" if otx_state == "hit" and otx.get("benign") else otx_state)
    spamhaus = match_spamhaus(norm_ip, primary_asn, _safe_res(f_drop), _safe_res(f_asndrop))
    spamhaus_flags = (spamhaus["listed"], spamhaus["asnListed"])
    _record("spamhaus", "Spamhaus DROP / ASN-DROP", "threat",
            _evidence_state(True if True in spamhaus_flags else None if None in spamhaus_flags else False))
    _record("onionoo", "Tor Onionoo 出口", "threat", _evidence_state((onionoo or {}).get("torExit")))

    _record("rdap", "IP RDAP 注册资料", "assessment", "observed" if any(
        (rdap_ip or {}).get(k) for k in ("regCountry", "netname", "orgName", "cidr", "rir")
    ) else "unknown")
    # ipapi.is 不带 Key 就不提供风险分，此时只要求 IPQuery。
    keyed = bool(os.environ.get("WHOPROBE_IPAPIIS_KEY", "").strip())
    risk_expected = {"ipapiis", "ipquery"} if keyed else {"ipquery"}
    risk_covered = risk_expected <= risk_vals.keys()
    _record("risk", "欺诈/滥用风险分", "assessment", "observed" if risk_covered else "unknown", sources=sorted(risk_vals))
    _record("asn-type", "ASN 网络类型", "assessment", "observed" if inferred_asn.get("cls") else "unknown")
    _record("registration-geo", "注册地与定位比对", "assessment", _evidence_state(not is_native if is_native is not None else None))
    rpki = asn_prof.get("rpki")
    _record("rpki", "BGP RPKI 校验", "assessment", _evidence_state(rpki == "invalid" if rpki in ("valid", "invalid") else None))

    nb_count = len(neighbour_ips)
    tor_neighbours = (onionoo or {}).get("neighbourRelays")
    neighbour_covered = ip_ver == 4 and type(tor_neighbours) is int and all(
        cidr_states[e["id"]] != "unknown" for e in CIDR_LISTS if e["kind"] in {"attack", "spam"}
    )
    neighbour_hit = bool(nb_count or whole_block_lists or tor_neighbours)
    _record("neighbours", "同 /24 邻居名单与 Tor 中继", "assessment",
            "not_applicable" if ip_ver != 4 else "hit" if neighbour_hit else "clear" if neighbour_covered else "unknown")
    density_covered = asn_rep is not None and all(
        cidr_states[e["id"]] != "unknown" for e in CIDR_LISTS if e.get("density")
    )
    _record("asn-density", "ASN IPv4 滥用密度", "assessment",
            "not_applicable" if ip_ver != 4 else "observed" if density_covered else "unknown")

    _record("tls443", ":443 证书归属核验", "optional",
            "not_applicable" if not enable_active_443 else "hit" if tls443.get("realitySuspect") else
            "observed" if tls443.get("tlsActive") else "unknown")
    _record("ports", "出口端口观测", "optional",
            "not_applicable" if not enable_port_scan else "hit" if exit_ports.get("probed") and
            not exit_ports.get("synProxyLikely") and any(exit_ports.get(k) for k in ("proxyOpen", "vpnOpen", "remoteOpen", "panelOpen"))
            else "unknown")

    not_applicable = sum(item["status"] == "not_applicable" for item in evidence)
    unknown = sum(item["status"] == "unknown" for item in evidence)
    applicable = len(evidence) - not_applicable
    known = applicable - unknown
    coverage = {
        "known": known, "unknown": unknown, "notApplicable": not_applicable, "applicable": applicable,
        "ratio": round(known / applicable, 3) if applicable else None,
    }
    uncertain = not known or unknown > 0 or any("unknown" in checks.values() for checks in flag_checks)

    # Stage 6: 透明扣分与加分引擎（满分 100，基准 92 + 安全加分 ≤ 10 − 分类封顶扣分）
    deductions: list[dict[str, Any]] = []
    bonuses: list[dict[str, Any]] = []
    cat_sums = {"anon": 0.0, "abuse": 0.0, "neighbours": 0.0, "network": 0.0, "geo": 0.0}
    cat_caps = {"anon": 50.0, "abuse": 40.0, "neighbours": 25.0, "network": 20.0, "geo": 8.0}

    def _deduct(cat: str, label: str, pts: float, detail: str) -> None:
        if pts >= 0.3:
            cat_sums[cat] += pts
            deductions.append({"cat": cat, "label": label, "pts": round(pts, 1), "detail": detail})

    # 1) 匿名化
    if t_tor["E"] > 0:
        _deduct("anon", "Tor 匿名出口", 40.0 * t_tor["E"], f"{t_tor['yes']}/{t_tor['of']} 命中：{', '.join(t_tor['by'][:3])}")
    vpn_pts = 24.0 * t_vpn["E"]
    prx_pts = 26.0 * t_proxy["E"]
    if vpn_pts > 0 and prx_pts > 0:
        if prx_pts >= vpn_pts:
            _deduct("anon", "代理 / 伪装转发", prx_pts, f"命中：{', '.join(t_proxy['by'][:4])} (E={round(t_proxy['E']*100)}%)")
            _deduct("anon", "VPN 特征 (重叠折半)", vpn_pts * 0.5, f"命中：{', '.join(t_vpn['by'][:3])}")
        else:
            _deduct("anon", "VPN 隧道出口", vpn_pts, f"命中：{', '.join(t_vpn['by'][:4])} (E={round(t_vpn['E']*100)}%)")
            _deduct("anon", "代理特征 (重叠折半)", prx_pts * 0.5, f"命中：{', '.join(t_proxy['by'][:3])}")
    elif prx_pts > 0:
        _deduct("anon", "代理 / 伪装节点", prx_pts, f"命中：{', '.join(t_proxy['by'][:4])} (E={round(t_proxy['E']*100)}%)")
    elif vpn_pts > 0:
        _deduct("anon", "VPN 隧道出口", vpn_pts, f"命中：{', '.join(t_vpn['by'][:4])} (E={round(t_vpn['E']*100)}%)")

    # 2) 滥用与黑名单
    if agg_risk is not None and agg_risk >= 5:
        _deduct("abuse", "欺诈/滥用风险分", agg_risk * 0.3, f"多库综合风险分 {agg_risk}/100")
    if t_abuser["E"] > 0:
        _deduct("abuse", "滥用源标记", 10.0 * t_abuser["E"], f"命中：{', '.join(t_abuser['by'][:3])}")

    if listed_dnsbls:
        dnsbl_pts = min(20.0, sum(6.0 if d["kind"] == "abuse" else 4.0 for d in listed_dnsbls))
        _deduct("abuse", "DNS 实时黑名单上榜", dnsbl_pts, f"命中 {len(listed_dnsbls)} 家：{', '.join(d['name'] for d in listed_dnsbls[:4])}")

    threat_cidrs = [c for c in cidr_hits if c["pts"] > 0]
    if threat_cidrs:
        threat_cidrs.sort(key=lambda x: x["pts"], reverse=True)
        c_pts = threat_cidrs[0]["pts"] + 2.0 * (len(threat_cidrs) - 1)
        _deduct("abuse", "公开威胁网段命中", c_pts, f"命中：{', '.join(c['name'] for c in threat_cidrs[:4])}")

    # FireHOL Level 1 已收录 DROP 的 IPv4 网段，命中时不重复扣分。
    if spamhaus["listed"] and not any(c["id"] == "firehol1" for c in cidr_hits):
        _deduct("abuse", "Spamhaus DROP 网段", 15.0, " · ".join(filter(None, (spamhaus["prefix"], spamhaus["sbl"]))))
    if spamhaus["asnListed"]:
        _deduct("abuse", "Spamhaus ASN-DROP", 12.0, f"AS{primary_asn}")

    if otx and not otx.get("benign") and otx.get("pulses", 0) > 0:
        pc = otx["pulses"]
        _deduct("abuse", "AlienVault OTX 威胁情报", 10.0 if pc >= 10 else (6.0 if pc >= 3 else 3.0), f"关联 {pc} 份安全脉冲报告")

    if sfs and sfs.get("appears", 0) > 0:
        conf_sfs = (sfs.get("confidence") or 50.0) / 100.0
        _deduct("abuse", "StopForumSpam 垃圾注册记录", min(12.0, 3.0 + 9.0 * conf_sfs), f"历史举报 {sfs.get('frequency', 1)} 次")

    if shodan and shodan.get("vulns"):
        _deduct("abuse", "Shodan 暴露端口含历史 CVE", 6.0, f"涉及 {', '.join(shodan['vulns'][:3])}")

    # 3) 同段邻居与 ASN 信誉
    if whole_block_lists:
        _deduct("neighbours", "整个 /24 网段被封禁", 15.0, f"整段列入 {', '.join(whole_block_lists[:3])}")
    if nb_count > 0:
        nb_pts = 14.0 if nb_count >= 30 else (10.0 if nb_count >= 10 else (6.0 if nb_count >= 3 else 3.0))
        _deduct("neighbours", "同 /24 C 段脏邻居连坐", nb_pts, f"同网段另有 {nb_count} 个 IP 近期上榜 ({', '.join(neighbour_lists[:3])})")
    if onionoo and onionoo.get("neighbourRelays", 0) > 0:
        _deduct("neighbours", "同 /24 网段存在 Tor 中继", 3.0, f"同段发现 {onionoo['neighbourRelays']} 个 Tor 节点")
    if asn_rep and asn_rep["ratio"] >= 2.0:
        r = asn_rep["ratio"]
        ar_pts = 12.0 if r >= 50 else (9.0 if r >= 15 else (6.0 if r >= 5 else 3.0))
        _deduct("neighbours", "所属 ASN 全网滥用密度偏高", ar_pts, f"每万地址 {asn_rep['per10k']} 个上榜，为全网均值 {r} 倍")
    if asn_prof.get("rpki") == "invalid":
        _deduct("neighbours", "BGP RPKI 路由签名无效", 3.0, "路由宣告未通过 ROA 校验")

    # 4) 网络类型、自报冲突与租赁画像
    if t_hosting["E"] > 0:
        _deduct("network", "数据中心 / 机房线路", 15.0 * t_hosting["E"], f"{t_hosting['yes']}/{t_hosting['of']} 来源标记机房 ({', '.join(t_hosting['by'][:3])})")
    elif inferred_asn.get("cls") in {"hosting", "cdn"}:
        _deduct("network", "机房 ASN 推断", 10.0 * max(0.5, inferred_asn.get("hostingShare", 0.7)), inferred_asn["reasons"][0] if inferred_asn["reasons"] else "ASN 属于云服务商")

    if inferred_asn.get("conflict"):
        _deduct("network", "伪家宽 / ASN 自报冲突", 5.0 * max(0.6, inferred_asn.get("hostingShare", 0.6)), str(inferred_asn["conflict"]))

    if lease_info and (lease_info["leased"] or lease_info["possible"]):
        _deduct("network", "租赁 / 转售子分配地址段", 3.0 * min(1.0, lease_info["confidence"] / 0.7), "；".join(lease_info["reasons"][:2]))

    # 5) 原生与定位分歧
    if is_native is False and reg_country and consensus_country:
        _deduct("geo", "广播 IP（非原生注册国）", 3.0, f"RIR 注册于 {reg_country}，当前广播定位在 {consensus_country}")
    if len(ranked_countries) > 1 and country_support < 0.85:
        _deduct("geo", "多库地理位置分歧", min(5.0, 6.0 * (0.85 - country_support) / 0.35), " · ".join(f"{c} ({len(country_by[c])}源)" for c, _ in ranked_countries[:3]))

    # 正面加分需要对应项目的实测佐证；未加载、未查询或缺字段不作否定票。
    anon_clear = not any(t["yes"] for t in (t_vpn, t_proxy, t_tor)) and sum(
        all(checks.get(flag) == "clear" for flag in ("vpn", "proxy", "tor")) for checks in flag_checks
    ) >= 2
    low_risk = len(risk_vals) >= 2 and agg_risk is not None and agg_risk <= 10
    if anon_clear and low_risk:
        bonuses.append({"label": "多库一致无匿名标记", "pts": 2.0})
    if neighbour_covered and not neighbour_hit:
        bonuses.append({"label": "已测同 /24 邻居名单未命中", "pts": 2.0})
    if density_covered and asn_v4_size >= 4096 and asn_rep["ratio"] < 0.5:
        b_asn = round(2.0 + 2.0 * min(1.0, max(0.0, (0.5 - asn_rep["ratio"]) / 0.4)), 1)
        bonuses.append({"label": f"ASN 滥用密度优异 ({asn_rep['ratio']}x)", "pts": b_asn})
    hosting_clear = t_hosting["yes"] == 0 and sum(checks.get("hosting") == "clear" for checks in flag_checks) >= 2
    if (anon_clear and low_risk and hosting_clear and inferred_asn.get("cls") in {"isp", "mobile"}
            and not inferred_asn.get("conflict") and all(state in {"clear", "not_applicable"} for state in dnsbl_states)):
        bonuses.append({"label": "多库佐证宽带/移动接入网", "pts": 2.5})
    if is_native is True:
        bonuses.append({"label": "注册地与定位一致 (原生 IP)", "pts": 0.5})
    if asn_prof.get("rpki") == "valid":
        bonuses.append({"label": "RPKI 路由 ROA 有效", "pts": 0.5})

    bonus_total = min(10.0, sum(b["pts"] for b in bonuses))
    deduct_total = sum(min(cat_caps[k], cat_sums[k]) for k in cat_sums)
    purity_score = max(0, min(100, round(92.0 + bonus_total - deduct_total)))
    if t_tor["hard"] or t_tor["E"] >= 0.7:
        purity_score = min(purity_score, 25)

    grade = (
        "S" if purity_score >= 95 else
        "A" if purity_score >= 85 else
        "B" if purity_score >= 70 else
        "C" if purity_score >= 55 else
        "D" if purity_score >= 40 else "F"
    )

    # 剥离内部大体积路由数组后缓存返回
    asn_clean = {k: v for k, v in asn_prof.items() if not k.startswith("_")}
    payload: dict[str, Any] = {
        "ok": True,
        "targetIp": norm_ip,
        "ipVersion": ip_ver,
        "elapsedMs": round((time.monotonic() - t_start) * 1000.0, 1),
        "cacheHit": False,
        "purity": {
            "score": purity_score,
            "grade": grade,
            "base": 92,
            "uncertain": uncertain,
            "coverage": coverage,
            "evidence": evidence,
            "bonusTotal": round(bonus_total, 1),
            "deductTotal": round(deduct_total, 1),
            "bonuses": bonuses,
            "deductions": sorted(deductions, key=lambda x: x["pts"], reverse=True),
        },
        "consensus": {
            "country": consensus_country,
            "region": consensus_region,
            "city": consensus_city,
            "timezone": consensus_tz,
            "countrySupport": country_support,
            "countries": [{"cc": c, "by": country_by[c]} for c, _ in ranked_countries],
            "regCountry": reg_country,
            "isNative": is_native,
            "aiBlockedRegion": consensus_country in AI_BLOCKED_COUNTRIES if consensus_country else False,
            "asn": primary_asn,
            "org": next((s["org"] for s in sorted(sources, key=lambda s: -_geo_weight(s)) if s.get("org") and s.get("asn") == primary_asn), None) or (orgs[0] if orgs else asn_prof.get("name")),
            "prefix": primary_prefix,
            "bgpOrigins": bgp_origin["asns"] if bgp_origin else None,
            "hostname": hostname,
            "ptrType": ptr_hint.get("type"),
            "riskScore": agg_risk,
            "sourceCount": len(sources),
        },
        "votes": {
            "vpn": t_vpn,
            "proxy": t_proxy,
            "tor": t_tor,
            "hosting": t_hosting,
            "abuser": t_abuser,
        },
        "sources": [
            {
                "id": s["id"],
                "name": s["name"],
                "country": s.get("country"),
                "org": s.get("org"),
                "type": s.get("type"),
                "risk": s.get("risk"),
                "flags": s.get("flags"),
            }
            for s in sources
        ],
        "asnProfile": {
            **asn_clean,
            "inferred": inferred_asn,
            "lease": lease_info,
            "abuseDensity": asn_rep,
        },
        "rdap": rdap_ip,
        "tls443": tls443,
        "ports": exit_ports,
        "shodan": shodan,
        "threat": {
            "sfs": sfs,
            "otx": otx,
            "onionoo": onionoo,
        },
        "dnsbl": {
            "total": sum(state in {"hit", "clear"} for state in dnsbl_states),
            "listedCount": len(listed_dnsbls),
            "abuseCount": sum(d.get("kind") in {"abuse", "tor"} or bool(d.get("proxy")) for d in listed_dnsbls),
            "mailCount": sum(d.get("kind") == "mail" and not d.get("proxy") for d in listed_dnsbls),
            "listed": [d["name"] for d in listed_dnsbls],
            "abuseListed": [d["name"] for d in listed_dnsbls if d.get("kind") in {"abuse", "tor"} or d.get("proxy")],
            "mailListed": [d["name"] for d in listed_dnsbls if d.get("kind") == "mail" and not d.get("proxy")],
            "droneProxy": any(d.get("proxy") for d in listed_dnsbls),
        },
        "cidr": {
            "hits": cidr_hits,
            "x4bDatacenter": x4b_dc_hit,
            "x4bVpn": x4b_vpn_hit,
            "openProxy": open_proxy_hit,
            "neighbours": {
                "prefix": f"{'.'.join(norm_ip.split('.')[:3])}.0/24" if ip_ver == 4 else None,
                "dirtyCount": nb_count,
                "lists": neighbour_lists,
                "wholeBlockListed": whole_block_lists,
            },
        },
    }
    if (coverage.get("ratio") or 0) >= 0.55:
        INTEL_CACHE.set(cache_key, payload)
    return payload
