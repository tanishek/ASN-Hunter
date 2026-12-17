"""Command line interface:  python -m asnhunter <command>"""
from __future__ import annotations

import argparse
import sys

from . import db, feeds, providers, report
from .asn import AsnError, normalize_asn
from .config import Config
from .http import Http
from .pipeline import execute_scan, prepare_scan


def cmd_scan(args, cfg: Config) -> int:
    opts = {"enrich": not args.no_enrich, "max_enrich": args.max_enrich, "vt_limit": args.vt_limit,
            "block_scan": args.block_scan}
    try:
        scan_id, asn = prepare_scan(cfg, args.asn, opts)
    except AsnError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(f"[*] Scan #{scan_id} for AS{asn} started")
    execute_scan(scan_id, cfg, progress=lambda m: print(f"    {m}", flush=True), **opts)
    conn = db.connect(cfg.db_path)
    try:
        meta = report.scan_meta(conn, scan_id)
        if meta["status"] != "done":
            print(f"[!] Scan failed: {meta['error']}", file=sys.stderr)
            return 1
        print(f"\nAS{asn}  {meta['holder']}")
        print(f"prefixes={meta['prefix_count']}  candidates={meta['candidate_count']}  "
              f"malicious={meta['malicious_count']}  suspicious={meta['suspicious_count']}")
        for w in meta["warnings"]:
            print(f"[!] {w}")
        for f in meta["asn_flags"]:
            print(f"[!] ASN-level flag: {f['source']}: {f['detail']}")
        print("\nSources:")
        for s in meta["source_status"]:
            mark = "ok " if s["ok"] else "-- "
            print(f"  {mark}{s['name']:<22} rows={s['rows']:<8} matched={s['matched']:<5} {s['note']}")
        rows, _ = report.query_ips(conn, scan_id, min_score=40, per=args.top)
        if rows:
            print(f"\nTop {len(rows)} (score >= 40):")
            print(f"  {'IP':<40} {'VERDICT':<11} {'SCORE':>5} {'CONF':>5}  CATEGORIES")
            for r in rows:
                print(f"  {r['ip']:<40} {r['verdict']:<11} {r['score']:>5} {r['confidence']:>5}  {', '.join(r['categories'])}")
        if args.csv:
            open(args.csv, "w", encoding="utf-8", newline="").write(report.export_csv(conn, scan_id))
            print(f"\n[+] CSV: {args.csv}")
        if args.xlsx:
            open(args.xlsx, "wb").write(report.export_xlsx(conn, scan_id))
            print(f"[+] Excel: {args.xlsx}")
        return 0
    finally:
        conn.close()


def cmd_serve(args, cfg: Config) -> int:
    from .web import create_app
    print(f"[*] Dashboard: http://{args.host}:{args.port}   (Ctrl+C to stop)")
    create_app(cfg).run(host=args.host, port=args.port, debug=False, threaded=True)
    return 0


def cmd_history(args, cfg: Config) -> int:
    conn = db.connect(cfg.db_path)
    try:
        asn = normalize_asn(args.asn) if args.asn else None
        for s in report.list_scans(conn, asn):
            print(f"#{s['id']:<4} AS{s['asn']:<10} {s['started_at']}  {s['status']:<8} prefixes={s['prefix_count']:<5} "
                  f"cand={s['candidate_count']:<5} mal={s['malicious_count']:<4} sus={s['suspicious_count']:<4} {s['holder'] or ''}")
        return 0
    finally:
        conn.close()


def cmd_export(args, cfg: Config) -> int:
    conn = db.connect(cfg.db_path)
    try:
        if not report.scan_meta(conn, args.scan_id):
            print("scan not found", file=sys.stderr)
            return 1
        if args.format == "csv":
            open(args.out, "w", encoding="utf-8", newline="").write(report.export_csv(conn, args.scan_id))
        else:
            open(args.out, "wb").write(report.export_xlsx(conn, args.scan_id))
        print(f"[+] written {args.out}")
        return 0
    finally:
        conn.close()


def cmd_doctor(args, cfg: Config) -> int:
    """Connectivity + key check, so you know which sources will actually work on your machine."""
    http = Http(cfg.http_timeout, cfg.user_agent)
    print("== RIPEstat / PeeringDB ==")
    try:
        from .asn import lookup
        info = lookup(http, 3333)
        print(f"  ok   AS3333 {info.holder} ({len(info.prefixes)} prefixes)")
    except Exception as exc:
        print(f"  FAIL RIPEstat: {type(exc).__name__}: {exc}")
    print("== Feeds ==")
    for feed in feeds.build_feeds(cfg):
        if feed.needs_key and not getattr(cfg, feed.needs_key, ""):
            print(f"  skip {feed.name:<18} {feed.needs_key.upper()} not set (optional)")
            continue
        try:
            text, origin, note = feeds.fetch_feed(http, feed, cfg, force=True)
            n = sum(1 for _ in feed.parse(text))
            print(f"  ok   {feed.name:<18} {n} rows")
        except Exception as exc:
            print(f"  FAIL {feed.name:<18} {type(exc).__name__}: {str(exc)[:120]}")
    print("== Enrichment providers (test IP 8.8.8.8) ==")
    for name, prov in providers.build_providers(http, cfg).items():
        if not prov.configured:
            print(f"  skip {name:<12} {prov.key_attr.upper()} not set (optional)")
            continue
        if name == "virustotal":
            print(f"  key  {name:<12} configured (free tier is slow, test skipped)")
            continue
        prov.safe_lookup("8.8.8.8")
        bad = bool(prov.disabled or prov.errors)
        print(f"  {'FAIL' if bad else 'ok  '} {name:<12} {prov.disabled or prov.last_error}")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="asnhunter", description="ASN -> malicious IP finder (passive, public sources)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan one ASN")
    s.add_argument("asn", help="AS13335 or 13335")
    s.add_argument("--no-enrich", action="store_true", help="feeds only, no per-IP API lookups")
    s.add_argument("--max-enrich", type=int, default=300, help="how many top-scoring IPs to enrich (default 300)")
    s.add_argument("--vt-limit", type=int, default=20, help="max IPs to look up on VirusTotal (default 20)")
    s.add_argument("--block-scan", type=int, default=0, help="max /24 blocks for AbuseIPDB check-block discovery (needs key)")
    s.add_argument("--top", type=int, default=25)
    s.add_argument("--csv")
    s.add_argument("--xlsx")
    s.set_defaults(fn=cmd_scan)

    s = sub.add_parser("serve", help="start the dashboard")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=5000)
    s.set_defaults(fn=cmd_serve)

    s = sub.add_parser("history", help="list previous scans")
    s.add_argument("asn", nargs="?")
    s.set_defaults(fn=cmd_history)

    s = sub.add_parser("export", help="export a previous scan")
    s.add_argument("scan_id", type=int)
    s.add_argument("--format", choices=["csv", "xlsx"], default="xlsx")
    s.add_argument("--out", required=True)
    s.set_defaults(fn=cmd_export)

    s = sub.add_parser("doctor", help="check which sources/keys work from this machine")
    s.set_defaults(fn=cmd_doctor)

    args = p.parse_args(argv)
    return args.fn(args, Config.load())


if __name__ == "__main__":
    sys.exit(main())
