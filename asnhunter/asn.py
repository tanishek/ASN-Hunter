"""Phase 1 - ASN discovery: validation, organisation details, announced prefixes."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

RIPESTAT = "https://stat.ripe.net/data"


class AsnError(ValueError):
    pass


def reserved_reason(n: int) -> str | None:
    if n == 0:
        return "reserved (AS0)"
    if n == 23456:
        return "AS_TRANS (reserved)"
    if 64496 <= n <= 64511 or 65536 <= n <= 65551:
        return "reserved for documentation"
    if 64512 <= n <= 65534 or 4200000000 <= n <= 4294967294:
        return "a private-use ASN (not routed on the public internet)"
    if n == 65535 or n == 4294967295:
        return "reserved"
    if 65552 <= n <= 131071:
        return "reserved by IANA"
    return None


def normalize_asn(value) -> int:
    """Accepts 13335, AS13335, as13335 and asdot (e.g. 1.10). Returns the integer ASN."""
    s = str(value).strip().upper().replace(" ", "")
    m = re.fullmatch(r"(?:AS)?(\d{1,10})(?:\.(\d{1,5}))?", s)
    if not m:
        raise AsnError(f"'{value}' is not a valid ASN (examples: AS13335 or 13335)")
    if m.group(2) is not None:
        hi, lo = int(m.group(1)), int(m.group(2))
        if hi > 65535 or lo > 65535:
            raise AsnError(f"'{value}' is outside the asdot range")
        n = hi * 65536 + lo
    else:
        n = int(m.group(1))
    if not 1 <= n <= 4294967295:
        raise AsnError(f"AS{n} is outside the 32-bit ASN range (1..4294967295)")
    reason = reserved_reason(n)
    if reason:
        raise AsnError(f"AS{n} is {reason}; it has no public prefixes")
    return n


@dataclass
class AsnInfo:
    asn: int
    holder: str = ""
    announced: bool = True
    rir: str = ""
    prefixes: list[str] = field(default_factory=list)
    peeringdb: dict = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)


def _ripestat(http, endpoint: str, resource: str) -> dict:
    r = http.get(f"{RIPESTAT}/{endpoint}/data.json",
                 params={"resource": resource, "sourceapp": "asnhunter"})
    r.raise_for_status()
    body = r.json()
    if body.get("status") not in (None, "ok"):
        raise RuntimeError(f"RIPEstat {endpoint}: {body.get('status')} {body.get('messages')}")
    return body.get("data") or {}


def normalize_prefixes(raw) -> list[str]:
    nets = set()
    for p in raw:
        try:
            nets.add(ipaddress.ip_network(str(p).strip(), strict=False))
        except ValueError:
            continue
    return [str(n) for n in sorted(nets, key=lambda n: (n.version, int(n.network_address), n.prefixlen))]


def _peeringdb(http, asn: int) -> dict:
    r = http.get("https://www.peeringdb.com/api/net", params={"asn": asn})
    r.raise_for_status()
    data = (r.json().get("data") or [None])[0]
    if not data:
        return {}
    keep = ("name", "aka", "website", "info_type", "info_scope", "policy_general", "notes")
    return {k: str(data.get(k) or "")[:300] for k in keep if data.get(k)}


def lookup(http, asn: int) -> AsnInfo:
    """RIPEstat (no key needed) for holder + announced prefixes; PeeringDB is best-effort."""
    info = AsnInfo(asn=asn)
    ov = _ripestat(http, "as-overview", f"AS{asn}")
    info.holder = str(ov.get("holder") or "")
    info.announced = bool(ov.get("announced", True))
    info.rir = str((ov.get("block") or {}).get("desc") or "")
    ap = _ripestat(http, "announced-prefixes", f"AS{asn}")
    info.prefixes = normalize_prefixes(p.get("prefix") for p in ap.get("prefixes", []))
    if not info.prefixes:
        info.warnings.append("No announced prefixes found for this ASN right now (is it currently routed?)")
    elif not info.announced:
        info.warnings.append("RIPEstat reports this ASN as not announced; the prefixes may be historic")
    try:
        info.peeringdb = _peeringdb(http, asn)
    except Exception:  # PeeringDB is only a bonus
        pass
    return info
