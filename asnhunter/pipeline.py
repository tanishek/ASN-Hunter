"""Orchestrates Phase 1 -> 3: ASN info, passive discovery, enrichment, scoring, storage."""
from __future__ import annotations

import ipaddress
import json
from collections import defaultdict

from . import asn as asnmod
from . import db, feeds, providers
from .config import Config
from .http import Http
from .models import Evidence
from .scoring import score_ip


def prepare_scan(cfg: Config, asn_input, options: dict | None = None) -> tuple[int, int]:
    """Validate the ASN and create the scan row. Returns (scan_id, asn). Raises AsnError."""
    asn = asnmod.normalize_asn(asn_input)
    conn = db.connect(cfg.db_path)
    try:
        return db.create_scan(conn, asn, options or {}), asn
    finally:
        conn.close()


def _block_candidates(index: feeds.PrefixIndex, limit: int) -> list[str]:
    seen: list[str] = []
    for net in index.nets:
        if net.version != 4:
            continue
        blocks = net.subnets(new_prefix=24) if net.prefixlen < 24 else [net.supernet(new_prefix=24)]
        for b in blocks:
            s = str(b)
            if s not in seen:
                seen.append(s)
            if len(seen) >= limit:
                return seen
    return seen


def execute_scan(scan_id: int, cfg: Config, *, http=None, enrich: bool = True, max_enrich: int = 300,
                 vt_limit: int = 20, block_scan: int = 0, progress=None) -> None:
    http = http or Http(cfg.http_timeout, cfg.user_agent)
    conn = db.connect(cfg.db_path)

    def say(msg: str) -> None:
        db.set_progress(conn, scan_id, msg)
        if progress:
            progress(msg)

    try:
        asn = conn.execute("SELECT asn FROM scans WHERE id=?", (scan_id,)).fetchone()["asn"]
        started = conn.execute("SELECT started_at FROM scans WHERE id=?", (scan_id,)).fetchone()["started_at"]

        # ---- Phase 1: ASN discovery -------------------------------------------------------
        say(f"AS{asn}: organisation + prefixes (RIPEstat)")
        info = asnmod.lookup(http, asn)
        for p in info.prefixes:
            conn.execute("INSERT OR IGNORE INTO prefixes VALUES(?,?,?)",
                         (scan_id, p, ipaddress.ip_network(p).version))
        db.update_scan(conn, scan_id, holder=info.holder, announced=int(info.announced), rir=info.rir,
                       peeringdb=info.peeringdb, prefix_count=len(info.prefixes), warnings=info.warnings)
        if not info.prefixes:
            db.update_scan(conn, scan_id, status="done", finished_at=db.now_iso(), progress="no prefixes",
                           source_status=[], asn_flags=[])
            return

        # ---- Phase 2: passive discovery ---------------------------------------------------
        index = feeds.PrefixIndex(info.prefixes)
        matcher = feeds.Matcher(asn, index)
        status: list[dict] = []
        flist = feeds.build_feeds(cfg)
        for i, feed in enumerate(flist, 1):
            say(f"feed {i}/{len(flist)}: {feed.name}")
            st = {"name": feed.name, "kind": "feed", "ok": False, "origin": "", "rows": 0, "matched": 0, "note": ""}
            if feed.needs_key and not getattr(cfg, feed.needs_key, ""):
                st["note"] = f"skipped: {feed.needs_key.upper()} not set (optional)"
                status.append(st)
                continue
            try:
                text, origin, note = feeds.fetch_feed(http, feed, cfg)
                total, matched = matcher.feed_rows(feed, feed.parse(text))
                st.update(ok=origin != "stale-cache", origin=origin, rows=total, matched=matched, note=note)
            except Exception as exc:
                st["note"] = f"{type(exc).__name__}: {exc}"[:240]
            status.append(st)

        provs = providers.build_providers(http, cfg) if enrich else {}

        if enrich and block_scan > 0 and cfg.abuseipdb_key:
            blocks = _block_candidates(index, block_scan)
            st = {"name": "abuseipdb_check_block", "kind": "discovery", "ok": True, "origin": "api",
                  "rows": 0, "matched": 0, "note": ""}
            for j, block in enumerate(blocks, 1):
                say(f"AbuseIPDB check-block {j}/{len(blocks)}: {block}")
                try:
                    for rec in providers.abuseipdb_check_block(http, cfg, block):
                        st["rows"] += 1
                        score = int(rec.get("abuseConfidenceScore") or 0)
                        if score and matcher.add_ip_evidence(rec.get("ipAddress", ""), Evidence(
                                "abuseipdb", "abuse-reports", score / 100, 0.80,
                                f"{score}% confidence, {rec.get('numReports', '?')} reports (30d)",
                                rec.get("mostRecentReport"), None)):
                            st["matched"] += 1
                except providers.ProviderStop as stop:
                    st.update(ok=False, note=str(stop))
                    break
                except Exception as exc:
                    st.update(ok=False, note=f"{type(exc).__name__}: {exc}"[:200])
            status.append(st)

        # ---- Phase 3: enrichment ----------------------------------------------------------
        meta: dict[str, dict] = defaultdict(lambda: {"ports": set(), "hostnames": set(), "tags": set(),
                                                     "vulns": set(), "benign": ""})
        candidates = sorted(matcher.ip_evidence)
        ranked = sorted(candidates, key=lambda ip: (-score_ip(matcher.ip_evidence[ip]).score, ip))

        def apply(ip: str, res: providers.Result | None) -> None:
            if not res:
                return
            matcher.ip_evidence[ip].extend(res.evidence)
            m = meta[ip]
            for k in ("ports", "hostnames", "tags", "vulns"):
                m[k].update(res.meta.get(k, []))
            if res.meta.get("benign"):
                m["benign"] = res.meta["benign"]
                matcher.ip_evidence[ip].append(Evidence(res.evidence[0].source if res.evidence else "enrichment",
                                                        "benign-service", 0.0, 1.0, m["benign"]))

        if enrich and ranked:
            targets = ranked[:max_enrich]
            for name in ("internetdb", "greynoise", "abuseipdb", "otx"):
                prov = provs[name]
                if not prov.configured:
                    continue
                for n, ip in enumerate(targets, 1):
                    if prov.disabled:
                        break
                    if n % 10 == 1:
                        say(f"{name}: {n}/{len(targets)}")
                    apply(ip, prov.safe_lookup(ip))
            vt = provs["virustotal"]
            if vt.configured and vt_limit > 0:
                top = sorted(targets, key=lambda ip: (-score_ip(matcher.ip_evidence[ip]).score, ip))[:vt_limit]
                for n, ip in enumerate(top, 1):
                    if vt.disabled:
                        break
                    say(f"virustotal: {n}/{len(top)} (free tier is slow, ~15s/IP)")
                    apply(ip, vt.safe_lookup(ip))
            skipped = len(candidates) - len(targets)
            for prov in provs.values():
                note = prov.disabled or (f"{prov.errors} errors, last: {prov.last_error}" if prov.errors else "")
                if not prov.configured:
                    note = f"skipped: {prov.key_attr.upper()} not set (optional)"
                elif skipped > 0 and prov.name != "virustotal":
                    note = (note + f" | top {len(targets)} of {len(candidates)} IPs enriched").strip(" |")
                status.append({"name": prov.name, "kind": "provider", "ok": prov.configured and not prov.disabled,
                               "origin": "api", "rows": prov.calls, "matched": 0, "note": note})

        # ---- scoring + storage ------------------------------------------------------------
        say("scoring + saving")
        prev = conn.execute("SELECT id FROM scans WHERE asn=? AND status='done' AND id<? ORDER BY id DESC LIMIT 1",
                            (asn, scan_id)).fetchone()
        prev_ips = {r["ip"] for r in conn.execute("SELECT ip FROM ips WHERE scan_id=?", (prev["id"],))} if prev else set()
        first_seen = {r["ip"]: r["m"] for r in conn.execute(
            "SELECT i.ip, MIN(s.started_at) m FROM ips i JOIN scans s ON s.id=i.scan_id "
            "WHERE s.asn=? AND s.id<? GROUP BY i.ip", (asn, scan_id))}

        ip_rows, ev_rows, n_mal, n_sus = [], [], 0, 0
        for ip in candidates:
            evs = matcher.ip_evidence[ip]
            m = meta.get(ip) or {"ports": set(), "hostnames": set(), "tags": set(), "vulns": set(), "benign": ""}
            sc = score_ip(evs, benign=bool(m["benign"]))
            n_mal += sc.verdict == "malicious"
            n_sus += sc.verdict == "suspicious"
            ip_rows.append((
                scan_id, ip, ipaddress.ip_address(ip).version, matcher.ip_prefix.get(ip), sc.score, sc.confidence,
                sc.verdict, "," + ",".join(sc.categories) + "," if sc.categories else "",
                "," + ",".join(sc.sources) + "," if sc.sources else "", len(sc.sources),
                ",".join(map(str, sorted(m["ports"]))), ",".join(sorted(m["hostnames"]))[:500],
                ",".join(sorted(m["tags"])), ",".join(sorted(m["vulns"]))[:500],
                first_seen.get(ip, started), int(bool(prev) and ip not in prev_ips), sc.last_observed, int(bool(m["benign"]))))
            for e in evs:
                ev_rows.append((scan_id, ip, e.source, e.category, e.severity, e.reliability,
                                (e.detail or "")[:400], e.observed_at, e.url))
        conn.executemany("INSERT OR REPLACE INTO ips VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", ip_rows)
        conn.executemany("INSERT INTO evidence(scan_id,ip,source,category,severity,reliability,detail,observed_at,url) "
                         "VALUES(?,?,?,?,?,?,?,?,?)", ev_rows)
        conn.executemany("INSERT INTO net_findings(scan_id,prefix,feed_net,relation,source,category,detail) "
                         "VALUES(?,?,?,?,?,?,?)",
                         [(scan_id, f.prefix, f.feed_net, f.relation, f.source, f.category, f.detail)
                          for f in matcher.net_findings])
        feeds_ok = sum(1 for s in status if s["kind"] == "feed" and s["ok"])
        warnings = list(info.warnings)
        if feeds_ok == 0:
            warnings.append("No feed could be fetched - check your internet/proxy (`python -m asnhunter doctor`). "
                            "So 0 results does NOT mean the ASN is clean.")
        db.update_scan(conn, scan_id, status="done", finished_at=db.now_iso(), progress="done",
                       candidate_count=len(candidates), malicious_count=n_mal, suspicious_count=n_sus,
                       source_status=status, asn_flags=matcher.asn_flags, warnings=warnings)
    except Exception as exc:
        db.update_scan(conn, scan_id, status="failed", finished_at=db.now_iso(),
                       error=f"{type(exc).__name__}: {exc}"[:500], progress="failed")
    finally:
        conn.close()
