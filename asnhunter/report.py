"""Phase 4/5 data access + exports (CSV / Excel)."""
from __future__ import annotations

import csv
import io
import json
import sqlite3

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

from .scoring import confidence_label

SORTABLE = {"ip": "ip", "score": "score", "confidence": "confidence", "verdict": "score", "sources": "source_count",
            "prefix": "prefix", "first_seen": "first_seen", "last_observed": "last_observed", "categories": "categories"}
VERDICT_ORDER = ["malicious", "suspicious", "low-risk", "informational", "benign"]
COLUMNS = ["ip", "verdict", "score", "confidence", "confidence_label", "categories", "sources", "prefix",
           "ports", "hostnames", "tags", "vulns", "first_seen", "last_observed", "new_since_last_scan"]


def _loads(value, default):
    try:
        return json.loads(value) if value else default
    except ValueError:
        return default


def scan_meta(conn: sqlite3.Connection, scan_id: int) -> dict | None:
    row = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    if not row:
        return None
    d = dict(row)
    d["options"] = _loads(d.get("options"), {})
    d["peeringdb"] = _loads(d.get("peeringdb"), {})
    d["source_status"] = _loads(d.get("source_status"), [])
    d["asn_flags"] = _loads(d.get("asn_flags"), [])
    d["warnings"] = _loads(d.get("warnings"), [])
    return d


def list_scans(conn: sqlite3.Connection, asn: int | None = None, limit: int = 100) -> list[dict]:
    sql = ("SELECT id, asn, holder, started_at, finished_at, status, progress, prefix_count, candidate_count, "
           "malicious_count, suspicious_count FROM scans")
    args: list = []
    if asn:
        sql += " WHERE asn=?"
        args.append(asn)
    sql += " ORDER BY id DESC LIMIT ?"
    args.append(limit)
    return [dict(r) for r in conn.execute(sql, args)]


def _like(value: str) -> str:
    return "%" + value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def query_ips(conn: sqlite3.Connection, scan_id: int, *, q: str = "", verdict: str = "", category: str = "",
              source: str = "", min_score: int = 0, prefix: str = "", new_only: bool = False,
              sort: str = "score", order: str = "desc", page: int = 1, per: int = 50,
              paginate: bool = True) -> tuple[list[dict], int]:
    where, args = ["scan_id=?"], [scan_id]
    if q:
        where.append("(ip LIKE ? ESCAPE '\\' OR hostnames LIKE ? ESCAPE '\\' OR tags LIKE ? ESCAPE '\\')")
        args += [_like(q)] * 3
    if verdict:
        vs = [v for v in verdict.split(",") if v in VERDICT_ORDER]
        if vs:
            where.append(f"verdict IN ({','.join('?' * len(vs))})")
            args += vs
    if category:
        where.append("categories LIKE ? ESCAPE '\\'")
        args.append(_like("," + category + ","))
    if source:
        where.append("sources LIKE ? ESCAPE '\\'")
        args.append(_like("," + source + ","))
    if min_score:
        where.append("score>=?")
        args.append(int(min_score))
    if prefix:
        where.append("prefix=?")
        args.append(prefix)
    if new_only:
        where.append("is_new=1")
    clause = " AND ".join(where)
    total = conn.execute(f"SELECT COUNT(*) FROM ips WHERE {clause}", args).fetchone()[0]
    col = SORTABLE.get(sort, "score")
    direction = "ASC" if order.lower() == "asc" else "DESC"
    sql = f"SELECT * FROM ips WHERE {clause} ORDER BY {col} {direction}, score DESC, ip ASC"
    if paginate:
        per = max(1, min(int(per), 500))
        sql += " LIMIT ? OFFSET ?"
        args += [per, (max(1, int(page)) - 1) * per]
    return [_row(r) for r in conn.execute(sql, args)], total


def _csvlist(s: str | None) -> list[str]:
    return [x for x in (s or "").split(",") if x]


def _row(r: sqlite3.Row) -> dict:
    d = dict(r)
    for k in ("categories", "sources", "ports", "hostnames", "tags", "vulns"):
        d[k] = _csvlist(d.get(k))
    d["confidence_label"] = confidence_label(d.get("confidence") or 0)
    d["is_new"] = bool(d.get("is_new"))
    d["benign"] = bool(d.get("benign"))
    return d


def ip_detail(conn: sqlite3.Connection, scan_id: int, ip: str) -> dict | None:
    row = conn.execute("SELECT * FROM ips WHERE scan_id=? AND ip=?", (scan_id, ip)).fetchone()
    if not row:
        return None
    d = _row(row)
    d["evidence"] = [dict(e) for e in conn.execute(
        "SELECT source, category, severity, reliability, detail, observed_at, url FROM evidence "
        "WHERE scan_id=? AND ip=? ORDER BY severity*reliability DESC", (scan_id, ip))]
    asn = conn.execute("SELECT asn FROM scans WHERE id=?", (scan_id,)).fetchone()["asn"]
    d["history"] = [dict(h) for h in conn.execute(
        "SELECT s.id scan_id, s.started_at, i.verdict, i.score FROM ips i JOIN scans s ON s.id=i.scan_id "
        "WHERE s.asn=? AND i.ip=? ORDER BY s.id DESC LIMIT 20", (asn, ip))]
    return d


def facets(conn: sqlite3.Connection, scan_id: int) -> dict:
    cats: dict[str, int] = {}
    srcs: dict[str, int] = {}
    prefixes: dict[str, int] = {}
    verdicts: dict[str, int] = {}
    for r in conn.execute("SELECT categories, sources, prefix, verdict FROM ips WHERE scan_id=?", (scan_id,)):
        for c in _csvlist(r["categories"]):
            cats[c] = cats.get(c, 0) + 1
        for s in _csvlist(r["sources"]):
            srcs[s] = srcs.get(s, 0) + 1
        prefixes[r["prefix"]] = prefixes.get(r["prefix"], 0) + 1
        verdicts[r["verdict"]] = verdicts.get(r["verdict"], 0) + 1
    top = sorted(prefixes.items(), key=lambda kv: -kv[1])[:200]
    return {"categories": cats, "sources": srcs, "prefixes": dict(top), "verdicts": verdicts}


def net_findings(conn: sqlite3.Connection, scan_id: int) -> list[dict]:
    return [dict(r) for r in conn.execute(
        "SELECT prefix, feed_net, relation, source, category, detail FROM net_findings WHERE scan_id=? "
        "ORDER BY prefix", (scan_id,))]


def prefixes(conn: sqlite3.Connection, scan_id: int) -> list[dict]:
    rows = conn.execute(
        "SELECT p.prefix, p.version, "
        "(SELECT COUNT(*) FROM ips i WHERE i.scan_id=p.scan_id AND i.prefix=p.prefix) AS ips, "
        "(SELECT COUNT(*) FROM ips i WHERE i.scan_id=p.scan_id AND i.prefix=p.prefix AND i.verdict='malicious') AS malicious, "
        "(SELECT COUNT(*) FROM net_findings n WHERE n.scan_id=p.scan_id AND n.prefix=p.prefix) AS net_findings "
        "FROM prefixes p WHERE p.scan_id=? ORDER BY malicious DESC, ips DESC, p.prefix", (scan_id,))
    return [dict(r) for r in rows]


# ------------------------------------------------------------------------------ export
def _safe(value):
    """Neutralise spreadsheet formula injection (feed data is untrusted)."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def _export_row(r: dict) -> list:
    return [_safe(x) for x in (
        r["ip"], r["verdict"], r["score"], r["confidence"], r["confidence_label"], "; ".join(r["categories"]),
        "; ".join(r["sources"]), r["prefix"], ", ".join(r["ports"]), "; ".join(r["hostnames"]),
        "; ".join(r["tags"]), "; ".join(r["vulns"]), r["first_seen"], r["last_observed"] or "",
        "yes" if r["is_new"] else "no")]


def export_csv(conn: sqlite3.Connection, scan_id: int, **filters) -> str:
    rows, _ = query_ips(conn, scan_id, paginate=False, **filters)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(COLUMNS)
    for r in rows:
        w.writerow(_export_row(r))
    return buf.getvalue()


def export_xlsx(conn: sqlite3.Connection, scan_id: int, **filters) -> bytes:
    meta = scan_meta(conn, scan_id)
    rows, _ = query_ips(conn, scan_id, paginate=False, **filters)
    wb = Workbook()
    head_fill = PatternFill("solid", fgColor="1F2937")
    head_font = Font(bold=True, color="FFFFFF")

    def sheet(ws, header, data, widths=None):
        ws.append(header)
        for c in ws[1]:
            c.fill, c.font = head_fill, head_font
            c.alignment = Alignment(vertical="center")
        for row in data:
            ws.append(row)
        ws.freeze_panes = "A2"
        if data:
            ws.auto_filter.ref = f"A1:{get_column_letter(len(header))}{len(data) + 1}"
        for i, h in enumerate(header, 1):
            ws.column_dimensions[get_column_letter(i)].width = (widths or {}).get(h, max(12, min(40, len(h) + 4)))

    ws = wb.active
    ws.title = "Summary"
    summary = [
        ("ASN", f"AS{meta['asn']}"), ("Organisation", meta["holder"]), ("Scan ID", meta["id"]),
        ("Scan started (UTC)", meta["started_at"]), ("Scan finished (UTC)", meta["finished_at"]),
        ("Status", meta["status"]), ("Announced prefixes", meta["prefix_count"]),
        ("Candidate IPs (found in >=1 source)", meta["candidate_count"]),
        ("Malicious (score >= 70)", meta["malicious_count"]), ("Suspicious (score 40-69)", meta["suspicious_count"]),
        ("ASN-level flags", "; ".join(f["detail"] for f in meta["asn_flags"]) or "none"),
        ("Warnings", "; ".join(meta["warnings"]) or "none"),
        ("Note", "Only IPs listed in public sources are shown. An IP missing from the sources is not proof that it is clean."),
    ]
    for k, v in summary:
        ws.append([k, _safe(v)])
    ws.column_dimensions["A"].width = 38
    ws.column_dimensions["B"].width = 90
    for c in ws["A"]:
        c.font = Font(bold=True)

    sheet(wb.create_sheet("Malicious"), COLUMNS,
          [_export_row(r) for r in rows if r["verdict"] in ("malicious", "suspicious")],
          {"categories": 32, "sources": 28, "ip": 40, "hostnames": 32})
    sheet(wb.create_sheet("All IPs"), COLUMNS, [_export_row(r) for r in rows],
          {"categories": 32, "sources": 28, "ip": 40, "hostnames": 32})
    sheet(wb.create_sheet("Network findings"), ["prefix", "feed_net", "relation", "source", "category", "detail"],
          [[_safe(x) for x in f.values()] for f in net_findings(conn, scan_id)], {"detail": 50})
    sheet(wb.create_sheet("Sources"), ["name", "kind", "ok", "origin", "rows", "matched", "note"],
          [[_safe(s.get(k, "")) for k in ("name", "kind", "ok", "origin", "rows", "matched", "note")]
           for s in meta["source_status"]], {"note": 70})
    evid = [[_safe(x) for x in e] for e in conn.execute(
        "SELECT ip, source, category, severity, reliability, detail, observed_at, url FROM evidence "
        "WHERE scan_id=? ORDER BY ip, severity*reliability DESC", (scan_id,)).fetchall()]
    sheet(wb.create_sheet("Evidence"), ["ip", "source", "category", "severity", "reliability", "detail",
                                        "observed_at", "url"], evid, {"detail": 60, "url": 40, "ip": 40})
    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()
