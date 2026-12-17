"""Phase 2 - passive IP discovery.

Instead of probing every IP of an ASN (impossible + noisy), we download public
blocklists / threat feeds and keep only the entries that fall inside the ASN's
announced prefixes. Everything is passive: no packets are sent to target IPs.
"""
from __future__ import annotations

import bisect
import ipaddress
import json
import re
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Callable, Iterable, Iterator

from .models import Evidence


# --------------------------------------------------------------------------- rows
@dataclass
class Row:
    target: str                      # "1.2.3.4", "1.2.3.0/24" or "AS12345"
    detail: str = ""
    severity: float | None = None    # per-row override of the feed default
    reliability: float | None = None
    observed_at: str | None = None


def parse_plain(text: str) -> Iterator[Row]:
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        parts = re.split(r"[\s,;]+", line, maxsplit=1)
        yield Row(parts[0], parts[1].strip()[:200] if len(parts) > 1 else "")


def parse_ipsum(text: str) -> Iterator[Row]:
    """stamparm/ipsum: 'ip<TAB>number_of_blocklists_that_list_it'."""
    rel = {1: 0.30, 2: 0.50, 3: 0.65}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 2 or not parts[1].isdigit():
            continue
        n = int(parts[1])
        yield Row(parts[0], f"listed on {n} public blocklists", reliability=rel.get(n, 0.80))


def _json_records(text: str) -> Iterator[dict]:
    try:
        body = json.loads(text)
    except ValueError:
        for line in text.splitlines():
            line = line.strip()
            if line:
                try:
                    obj = json.loads(line)
                except ValueError:
                    continue
                if isinstance(obj, dict):
                    yield obj
        return
    if isinstance(body, list):
        for obj in body:
            if isinstance(obj, dict):
                yield obj
    elif isinstance(body, dict):
        yield body


def parse_feodo(text: str) -> Iterator[Row]:
    for rec in _json_records(text):
        ip = rec.get("ip_address") or rec.get("ip")
        if not ip:
            continue
        detail = f"{rec.get('malware', 'botnet')} C2, port {rec.get('port', '?')}, status {rec.get('status', '?')}"
        yield Row(str(ip), detail, observed_at=rec.get("last_online") or rec.get("first_seen"))


def parse_spamhaus_drop(text: str) -> Iterator[Row]:
    for rec in _json_records(text):
        if rec.get("type") == "metadata":
            continue
        cidr = rec.get("cidr")
        if cidr:
            yield Row(str(cidr), f"Spamhaus DROP {rec.get('sblid', '')}".strip())


def parse_spamhaus_asndrop(text: str) -> Iterator[Row]:
    for rec in _json_records(text):
        if rec.get("type") == "metadata" or rec.get("asn") is None:
            continue
        yield Row(f"AS{rec['asn']}", f"Spamhaus ASN-DROP: {rec.get('asname', '')} {rec.get('sblid', '')}".strip())


def parse_threatfox(text: str) -> Iterator[Row]:
    for rec in _json_records(text):
        for ioc in rec.get("data") or []:
            if not isinstance(ioc, dict) or ioc.get("ioc_type") != "ip:port":
                continue
            value = str(ioc.get("ioc", ""))
            host = value.rsplit(":", 1)[0].strip("[]")
            conf = ioc.get("confidence_level")
            rel = min(0.95, max(0.5, (conf or 50) / 100) * 0.9)
            yield Row(host, f"{ioc.get('malware_printable', 'malware')} / {ioc.get('threat_type', '')}".strip(" /"),
                      reliability=rel, observed_at=ioc.get("first_seen") or ioc.get("first_seen_utc"))


# -------------------------------------------------------------------------- feeds
@dataclass
class Feed:
    name: str
    url: str
    category: str
    severity: float
    reliability: float
    parse: Callable[[str], Iterable[Row]]
    info_url: str = ""
    method: str = "GET"
    body: dict | None = None
    needs_key: str | None = None     # name of Config attribute that must be non-empty
    auth_header: str | None = None   # header name that carries that key
    extra: dict = field(default_factory=dict)

    def headers(self, cfg) -> dict:
        if self.needs_key and self.auth_header:
            return {self.auth_header: getattr(cfg, self.needs_key)}
        return {}


def build_feeds(cfg) -> list[Feed]:
    feeds = [
        Feed("feodo", "https://feodotracker.abuse.ch/downloads/ipblocklist.json", "botnet-c2", 0.95, 0.95,
             parse_feodo, "https://feodotracker.abuse.ch/"),
        Feed("spamhaus_drop", "https://www.spamhaus.org/drop/drop_v4.json", "hijacked-netblock", 0.90, 0.95,
             parse_spamhaus_drop, "https://www.spamhaus.org/drop/"),
        Feed("spamhaus_dropv6", "https://www.spamhaus.org/drop/drop_v6.json", "hijacked-netblock", 0.90, 0.95,
             parse_spamhaus_drop, "https://www.spamhaus.org/drop/"),
        Feed("spamhaus_asndrop", "https://www.spamhaus.org/drop/asndrop.json", "malicious-asn", 0.90, 0.95,
             parse_spamhaus_asndrop, "https://www.spamhaus.org/drop/"),
        Feed("blocklist_de", "https://lists.blocklist.de/lists/all.txt", "attack-bruteforce", 0.60, 0.70,
             parse_plain, "https://www.blocklist.de/"),
        Feed("cins_army", "https://cinsscore.com/list/ci-badguys.txt", "attack-scanner", 0.60, 0.70,
             parse_plain, "https://cinsscore.com/"),
        Feed("et_compromised", "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
             "compromised-host", 0.70, 0.65, parse_plain, "https://rules.emergingthreats.net/"),
        Feed("greensnow", "https://blocklist.greensnow.co/greensnow.txt", "attack-bruteforce", 0.55, 0.60,
             parse_plain, "https://greensnow.co/"),
        Feed("binarydefense", "https://www.binarydefense.com/banlist.txt", "attack-bruteforce", 0.55, 0.60,
             parse_plain, "https://www.binarydefense.com/"),
        Feed("ipsum", "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt", "multi-blocklist",
             0.50, 0.30, parse_ipsum, "https://github.com/stamparm/ipsum"),
        Feed("tor_exit", "https://check.torproject.org/torbulkexitlist", "anonymizer-tor", 0.20, 0.95,
             parse_plain, "https://check.torproject.org/"),
        Feed("threatfox", "https://threatfox-api.abuse.ch/api/v1/", "botnet-c2", 0.85, 0.80, parse_threatfox,
             "https://threatfox.abuse.ch/", method="POST", body={"query": "get_iocs", "days": 3},
             needs_key="abusech_key", auth_header="Auth-Key"),
    ]
    return [f for f in feeds if f.name not in cfg.disabled_feeds]


def fetch_feed(http, feed: Feed, cfg, force: bool = False) -> tuple[str, str, str]:
    """Returns (text, origin, note). origin: network | cache | stale-cache."""
    cache = cfg.cache_dir / f"{feed.name}.cache"
    if not force and cache.is_file() and time.time() - cache.stat().st_mtime < cfg.feed_ttl:
        return cache.read_text(encoding="utf-8", errors="replace"), "cache", ""
    try:
        if feed.method == "POST":
            r = http.post(feed.url, json=feed.body, headers=feed.headers(cfg))
        else:
            r = http.get(feed.url, headers=feed.headers(cfg))
        r.raise_for_status()
        text = r.text
        cache.write_text(text, encoding="utf-8")
        return text, "network", ""
    except Exception as exc:  # network error, 4xx/5xx...
        if cache.is_file():
            return cache.read_text(encoding="utf-8", errors="replace"), "stale-cache", f"{type(exc).__name__}: {exc}"[:200]
        raise


# ----------------------------------------------------------------- prefix matching
class PrefixIndex:
    """Fast 'does this IP / network touch any prefix of the ASN' lookups."""

    def __init__(self, prefixes: Iterable[str]) -> None:
        self.nets = [ipaddress.ip_network(p, strict=False) for p in prefixes]
        self._exact: dict[int, dict[int, dict[int, str]]] = {4: defaultdict(dict), 6: defaultdict(dict)}
        self._ranges: dict[int, list[tuple[int, int, str]]] = {4: [], 6: []}
        for n in self.nets:
            self._exact[n.version][n.prefixlen][int(n.network_address)] = str(n)
            self._ranges[n.version].append((int(n.network_address), int(n.broadcast_address), str(n)))
        for v in (4, 6):
            self._ranges[v].sort()
        self._starts = {v: [r[0] for r in self._ranges[v]] for v in (4, 6)}
        self._lens = {v: sorted(self._exact[v], reverse=True) for v in (4, 6)}

    def covering(self, ip: ipaddress._BaseAddress, max_len: int | None = None) -> str | None:
        """Most specific ASN prefix that contains `ip` (optionally with prefixlen <= max_len)."""
        bits = ip.max_prefixlen
        value = int(ip)
        for plen in self._lens[ip.version]:
            if max_len is not None and plen > max_len:
                continue
            shift = bits - plen
            hit = self._exact[ip.version][plen].get((value >> shift) << shift)
            if hit:
                return hit
        return None

    def inside(self, net: ipaddress._BaseNetwork) -> list[str]:
        """ASN prefixes that lie inside `net`."""
        v = net.version
        lo, hi = int(net.network_address), int(net.broadcast_address)
        i = bisect.bisect_left(self._starts[v], lo)
        out = []
        while i < len(self._ranges[v]) and self._ranges[v][i][0] <= hi:
            if self._ranges[v][i][1] <= hi:
                out.append(self._ranges[v][i][2])
            i += 1
        return out


def _classify(target: str):
    t = target.strip()
    if re.fullmatch(r"(?i)AS\d+", t):
        return "asn", int(t[2:])
    try:
        if "/" in t:
            net = ipaddress.ip_network(t, strict=False)
            if net.prefixlen == net.max_prefixlen:
                return "ip", net.network_address
            return "net", net
        return "ip", ipaddress.ip_address(t)
    except ValueError:
        return None, None


@dataclass
class NetFinding:
    prefix: str
    feed_net: str
    relation: str     # 'within-prefix' | 'covers-prefix'
    source: str
    category: str
    detail: str


class Matcher:
    """Collects everything the feeds say about the ASN."""

    def __init__(self, asn: int, index: PrefixIndex) -> None:
        self.asn = asn
        self.index = index
        self.ip_evidence: dict[str, list[Evidence]] = defaultdict(list)
        self.ip_prefix: dict[str, str] = {}
        self.net_findings: list[NetFinding] = []
        self.asn_flags: list[dict] = []

    def feed_rows(self, feed: Feed, rows: Iterable[Row]) -> tuple[int, int]:
        total = matched = 0
        for row in rows:
            total += 1
            kind, obj = _classify(row.target)
            if kind is None:
                continue
            sev = feed.severity if row.severity is None else row.severity
            rel = feed.reliability if row.reliability is None else row.reliability
            ev = Evidence(feed.name, feed.category, sev, rel, row.detail, row.observed_at, feed.info_url or None)
            if kind == "ip":
                prefix = self.index.covering(obj)
                if prefix:
                    key = str(obj)
                    self.ip_evidence[key].append(ev)
                    self.ip_prefix[key] = prefix
                    matched += 1
            elif kind == "net":
                covering = self.index.covering(obj.network_address, max_len=obj.prefixlen)
                if covering:
                    self.net_findings.append(NetFinding(covering, str(obj), "within-prefix", feed.name, feed.category, row.detail))
                    matched += 1
                for p in self.index.inside(obj):
                    self.net_findings.append(NetFinding(p, str(obj), "covers-prefix", feed.name, feed.category, row.detail))
                    matched += 1
            elif kind == "asn" and obj == self.asn:
                self.asn_flags.append({"source": feed.name, "category": feed.category, "detail": row.detail})
                matched += 1
        return total, matched

    def add_ip_evidence(self, ip: str, ev: Evidence) -> bool:
        """Used by non-feed discovery (e.g. AbuseIPDB check-block). Returns False if IP is outside the ASN."""
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        prefix = self.index.covering(addr)
        if not prefix:
            return False
        self.ip_evidence[str(addr)].append(ev)
        self.ip_prefix[str(addr)] = prefix
        return True
