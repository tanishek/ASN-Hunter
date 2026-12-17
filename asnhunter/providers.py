"""Phase 2/3 - per-IP enrichment providers (APIs). All are optional and fail-safe."""
from __future__ import annotations

import time
from dataclasses import dataclass, field

import requests

from .models import Evidence


@dataclass
class Result:
    evidence: list[Evidence] = field(default_factory=list)
    meta: dict = field(default_factory=dict)   # ports, hostnames, tags, vulns, benign


class ProviderStop(Exception):
    """Raised when a provider must be switched off for the rest of the scan."""


class Provider:
    name = ""
    key_attr: str | None = None
    min_interval = 0.0

    def __init__(self, http, cfg) -> None:
        self.http, self.cfg = http, cfg
        self.disabled: str | None = None
        self.calls = self.errors = self._consecutive = 0
        self.last_error = ""
        self._last = 0.0

    @property
    def configured(self) -> bool:
        return self.key_attr is None or bool(getattr(self.cfg, self.key_attr, ""))

    def _throttle(self) -> None:
        wait = self.min_interval - (time.monotonic() - self._last)
        if wait > 0:
            time.sleep(wait)
        self._last = time.monotonic()

    def _get(self, url: str, **kw):
        self._throttle()
        self.calls += 1
        r = self.http.get(url, **kw)
        if r.status_code in (401, 403):
            raise ProviderStop(f"auth failed ({r.status_code}) - check your key")
        if r.status_code == 429:
            raise ProviderStop("rate limit / daily quota exhausted")
        return r

    def lookup(self, ip: str) -> Result:  # pragma: no cover - interface
        raise NotImplementedError

    def safe_lookup(self, ip: str) -> Result | None:
        if self.disabled:
            return None
        try:
            res = self.lookup(ip)
            self._consecutive = 0
            return res
        except ProviderStop as stop:
            self.disabled = str(stop)
        except (requests.RequestException, ValueError, KeyError, TypeError) as exc:
            self.errors += 1
            self._consecutive += 1
            self.last_error = f"{type(exc).__name__}: {exc}"[:200]
            if self._consecutive >= 5:
                self.disabled = f"5 errors in a row ({type(exc).__name__})"
        return None


class InternetDB(Provider):
    """Shodan InternetDB - free, keyless: open ports, hostnames, tags, CVEs."""
    name = "internetdb"
    min_interval = 0.25
    TAGS = {  # tag -> (category, severity)
        "malware": ("malware-host", 0.85), "c2": ("botnet-c2", 0.90),
        "compromised": ("compromised-host", 0.70), "scanner": ("scanner", 0.30),
        "tor": ("anonymizer-tor", 0.20), "proxy": ("open-proxy", 0.25),
        "vpn": ("anonymizer-vpn", 0.10), "honeypot": ("honeypot", 0.0),
    }

    def lookup(self, ip: str) -> Result:
        r = self._get(f"https://internetdb.shodan.io/{ip}")
        if r.status_code == 404:
            return Result()
        r.raise_for_status()
        d = r.json()
        res = Result(meta={"ports": d.get("ports") or [], "hostnames": d.get("hostnames") or [],
                           "tags": d.get("tags") or [], "vulns": d.get("vulns") or []})
        url = f"https://internetdb.shodan.io/{ip}"
        for tag in res.meta["tags"]:
            if tag in self.TAGS:
                cat, sev = self.TAGS[tag]
                res.evidence.append(Evidence(self.name, cat, sev, 0.60, f"Shodan tag '{tag}'", None, url))
        return res


class AbuseIPDB(Provider):
    name = "abuseipdb"
    key_attr = "abuseipdb_key"
    min_interval = 0.2

    def lookup(self, ip: str) -> Result:
        r = self._get("https://api.abuseipdb.com/api/v2/check",
                      params={"ipAddress": ip, "maxAgeInDays": 90},
                      headers={"Key": self.cfg.abuseipdb_key, "Accept": "application/json"})
        r.raise_for_status()
        d = r.json().get("data", {})
        res = Result()
        score = int(d.get("abuseConfidenceScore") or 0)
        reports = int(d.get("totalReports") or 0)
        if d.get("isWhitelisted"):
            res.meta["benign"] = "AbuseIPDB whitelist"
        if reports and score:
            res.evidence.append(Evidence(
                self.name, "abuse-reports", score / 100, 0.80,
                f"{score}% abuse confidence, {reports} reports by {d.get('numDistinctUsers', '?')} users "
                f"({d.get('usageType') or 'n/a'})", d.get("lastReportedAt"),
                f"https://www.abuseipdb.com/check/{ip}"))
        if d.get("hostnames"):
            res.meta["hostnames"] = d["hostnames"]
        return res


class GreyNoise(Provider):
    name = "greynoise"
    key_attr = "greynoise_key"
    min_interval = 0.5

    def lookup(self, ip: str) -> Result:
        r = self._get(f"https://api.greynoise.io/v3/community/{ip}",
                      headers={"key": self.cfg.greynoise_key, "Accept": "application/json"})
        if r.status_code == 404:
            return Result()
        r.raise_for_status()
        d = r.json()
        res = Result()
        url = d.get("link") or f"https://viz.greynoise.io/ip/{ip}"
        cls = d.get("classification")
        if d.get("riot") or cls == "benign":
            res.meta["benign"] = f"GreyNoise {'RIOT' if d.get('riot') else 'benign'}: {d.get('name', '')}".strip(": ")
        elif cls == "malicious":
            res.evidence.append(Evidence(self.name, "mass-scanner-malicious", 0.70, 0.80,
                                         f"GreyNoise: malicious {d.get('name', '')}".strip(), d.get("last_seen"), url))
        elif d.get("noise"):
            res.evidence.append(Evidence(self.name, "scanner", 0.25, 0.80, "GreyNoise: internet background noise",
                                         d.get("last_seen"), url))
        return res


class OTX(Provider):
    name = "otx"
    key_attr = "otx_key"
    min_interval = 0.3

    def lookup(self, ip: str) -> Result:
        kind = "IPv6" if ":" in ip else "IPv4"
        r = self._get(f"https://otx.alienvault.com/api/v1/indicators/{kind}/{ip}/general",
                      headers={"X-OTX-API-KEY": self.cfg.otx_key})
        if r.status_code == 404:
            return Result()
        r.raise_for_status()
        pulses = (r.json().get("pulse_info") or {})
        n = int(pulses.get("count") or 0)
        res = Result()
        if n:
            names = ", ".join(str(p.get("name", ""))[:60] for p in (pulses.get("pulses") or [])[:3])
            res.evidence.append(Evidence(self.name, "threat-intel-pulse", min(0.8, 0.2 + 0.1 * n), 0.50,
                                         f"{n} OTX pulse(s): {names}", None,
                                         f"https://otx.alienvault.com/indicator/ip/{ip}"))
        return res


class VirusTotal(Provider):
    name = "virustotal"
    key_attr = "vt_key"
    min_interval = 15.5   # free tier = 4 requests / minute

    def lookup(self, ip: str) -> Result:
        r = self._get(f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                      headers={"x-apikey": self.cfg.vt_key})
        if r.status_code == 404:
            return Result()
        r.raise_for_status()
        attrs = r.json().get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats") or {}
        mal, sus = int(stats.get("malicious", 0)), int(stats.get("suspicious", 0))
        res = Result()
        if mal or sus:
            res.evidence.append(Evidence(self.name, "multi-engine-detection", min(1.0, (mal + 0.5 * sus) / 8), 0.75,
                                         f"{mal} engines malicious, {sus} suspicious",
                                         None, f"https://www.virustotal.com/gui/ip-address/{ip}"))
        return res


def abuseipdb_check_block(http, cfg, network: str) -> list[dict]:
    """Passive discovery: reported IPs inside a CIDR (free plan: up to /24)."""
    r = http.get("https://api.abuseipdb.com/api/v2/check-block",
                 params={"network": network, "maxAgeInDays": 30},
                 headers={"Key": cfg.abuseipdb_key, "Accept": "application/json"})
    if r.status_code in (401, 403, 429, 422):
        raise ProviderStop(f"abuseipdb check-block HTTP {r.status_code}")
    r.raise_for_status()
    return (r.json().get("data") or {}).get("reportedAddress") or []


def build_providers(http, cfg) -> dict[str, Provider]:
    provs = [InternetDB(http, cfg), GreyNoise(http, cfg), AbuseIPDB(http, cfg), OTX(http, cfg), VirusTotal(http, cfg)]
    return {p.name: p for p in provs}
