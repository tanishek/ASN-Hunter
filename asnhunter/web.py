"""Phase 4 - local dashboard (Flask). Binds to 127.0.0.1 by default."""
from __future__ import annotations

import threading
from datetime import datetime, timezone

from flask import Flask, Response, jsonify, render_template, request

from . import db, report
from .asn import AsnError
from .config import Config
from .pipeline import execute_scan, prepare_scan


def create_app(cfg: Config | None = None, http=None) -> Flask:
    cfg = cfg or Config.load()
    app = Flask(__name__)
    app.config["JSON_SORT_KEYS"] = False
    running: set[int] = set()
    lock = threading.Lock()

    def conn():
        return db.connect(cfg.db_path)

    def filters_from_request() -> dict:
        a = request.args
        return dict(q=a.get("q", "").strip(), verdict=a.get("verdict", ""), category=a.get("category", ""),
                    source=a.get("source", ""), min_score=int(a.get("min_score") or 0), prefix=a.get("prefix", ""),
                    new_only=a.get("new_only") in ("1", "true", "on"), sort=a.get("sort", "score"),
                    order=a.get("order", "desc"))

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.get("/api/config")
    def api_config():
        return jsonify({
            "keys": {"abuseipdb": bool(cfg.abuseipdb_key), "greynoise": bool(cfg.greynoise_key),
                     "otx": bool(cfg.otx_key), "virustotal": bool(cfg.vt_key), "abusech": bool(cfg.abusech_key)}})

    @app.get("/api/scans")
    def api_scans():
        c = conn()
        try:
            asn = request.args.get("asn")
            return jsonify(report.list_scans(c, int(asn) if asn and asn.isdigit() else None))
        finally:
            c.close()

    @app.post("/api/scans")
    def api_start():
        body = request.get_json(silent=True) or {}
        try:
            opts = {"enrich": bool(body.get("enrich", True)),
                    "max_enrich": max(0, min(int(body.get("max_enrich", 300)), 5000)),
                    "vt_limit": max(0, min(int(body.get("vt_limit", 20)), 200)),
                    "block_scan": max(0, min(int(body.get("block_scan", 0)), 200))}
            scan_id, asn = prepare_scan(cfg, body.get("asn", ""), opts)
        except (AsnError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400
        with lock:
            if running:
                c = conn()
                db.update_scan(c, scan_id, status="failed", error="another scan is already running", finished_at=db.now_iso())
                c.close()
                return jsonify({"error": "another scan is already running, wait for it to finish"}), 409
            running.add(scan_id)

        def work():
            try:
                execute_scan(scan_id, cfg, http=http, **opts)
            finally:
                with lock:
                    running.discard(scan_id)

        threading.Thread(target=work, daemon=True).start()
        return jsonify({"id": scan_id, "asn": asn}), 202

    @app.get("/api/scans/<int:sid>")
    def api_scan(sid: int):
        c = conn()
        try:
            meta = report.scan_meta(c, sid)
            return (jsonify(meta), 200) if meta else (jsonify({"error": "scan not found"}), 404)
        finally:
            c.close()

    @app.get("/api/scans/<int:sid>/ips")
    def api_ips(sid: int):
        c = conn()
        try:
            rows, total = report.query_ips(c, sid, page=int(request.args.get("page", 1)),
                                           per=int(request.args.get("per", 50)), **filters_from_request())
            return jsonify({"total": total, "rows": rows})
        finally:
            c.close()

    @app.get("/api/scans/<int:sid>/ips/<path:ip>")
    def api_ip(sid: int, ip: str):
        c = conn()
        try:
            d = report.ip_detail(c, sid, ip)
            return (jsonify(d), 200) if d else (jsonify({"error": "ip not found"}), 404)
        finally:
            c.close()

    @app.get("/api/scans/<int:sid>/facets")
    def api_facets(sid: int):
        c = conn()
        try:
            return jsonify(report.facets(c, sid))
        finally:
            c.close()

    @app.get("/api/scans/<int:sid>/net-findings")
    def api_net(sid: int):
        c = conn()
        try:
            return jsonify(report.net_findings(c, sid))
        finally:
            c.close()

    @app.get("/api/scans/<int:sid>/prefixes")
    def api_prefixes(sid: int):
        c = conn()
        try:
            return jsonify(report.prefixes(c, sid))
        finally:
            c.close()

    @app.get("/api/scans/<int:sid>/export.<fmt>")
    def api_export(sid: int, fmt: str):
        c = conn()
        try:
            meta = report.scan_meta(c, sid)
            if not meta:
                return jsonify({"error": "scan not found"}), 404
            stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
            name = f"AS{meta['asn']}-scan{sid}-{stamp}"
            f = filters_from_request()
            if fmt == "csv":
                return Response(report.export_csv(c, sid, **f), mimetype="text/csv",
                                headers={"Content-Disposition": f'attachment; filename="{name}.csv"'})
            if fmt == "xlsx":
                return Response(report.export_xlsx(c, sid, **f),
                                mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                                headers={"Content-Disposition": f'attachment; filename="{name}.xlsx"'})
            return jsonify({"error": "format must be csv or xlsx"}), 400
        finally:
            c.close()

    return app
