"""Offline tests: every network call is served by FakeHttp, nothing leaves the machine.

Run:  python -m unittest discover -s tests -v
"""
import io
import json
import tempfile
import unittest
from pathlib import Path

import requests
from openpyxl import load_workbook

from asnhunter import db, feeds, report
from asnhunter.asn import AsnError, normalize_asn
from asnhunter.config import Config
from asnhunter.models import Evidence
from asnhunter.pipeline import execute_scan, prepare_scan
from asnhunter.scoring import score_ip
from asnhunter.web import create_app


class FakeResp:
    def __init__(self, status=200, body=""):
        self.status_code = status
        self._body = body
        self.headers = {}

    @property
    def text(self):
        return self._body if isinstance(self._body, str) else json.dumps(self._body)

    def json(self):
        return self._body if not isinstance(self._body, str) else json.loads(self._body)

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"{self.status_code}")


class FakeHttp:
    """routes: list of (substring, callable(url, kw) -> FakeResp | FakeResp). First match wins."""

    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def _do(self, url, kw):
        self.calls.append(url)
        for needle, handler in self.routes:
            if needle in url:
                return handler(url, kw) if callable(handler) else handler
        raise requests.ConnectionError(f"no route for {url}")

    get = lambda self, url, **kw: self._do(url, kw)
    post = lambda self, url, **kw: self._do(url, kw)


PREFIXES = ["203.0.113.0/24", "198.51.100.0/24", "2001:db8:abcd::/48", "203.0.113.128/25"]

ROUTES = [
    ("as-overview", FakeResp(200, {"status": "ok", "data": {"holder": "TESTNET - Test Networks Ltd", "announced": True,
                                                              "block": {"desc": "Assigned by TEST"}}})),
    ("announced-prefixes", FakeResp(200, {"status": "ok", "data": {"prefixes": [{"prefix": p} for p in PREFIXES]}})),
    ("peeringdb", FakeResp(200, {"data": [{"name": "TestNet", "website": "https://example.test"}]})),
    ("feodotracker", FakeResp(200, json.dumps([
        {"ip_address": "203.0.113.10", "port": 443, "status": "online", "malware": "QakBot", "last_online": "2099-01-01"},
        {"ip_address": "192.0.2.99", "port": 80, "status": "online", "malware": "Emotet"}]))),
    ("drop_v4", FakeResp(200, '{"type":"metadata","timestamp":1}\n{"cidr":"198.51.100.0/25","sblid":"SBL999","rir":"x"}\n'
                              '{"cidr":"10.0.0.0/8","sblid":"SBL1"}\n')),
    ("drop_v6", FakeResp(200, "")),
    ("asndrop", FakeResp(200, '{"asn":64500,"asname":"OTHER"}\n{"asn":65551,"asname":"BADAS"}\n')),
    ("blocklist.de", FakeResp(200, "# comment\n203.0.113.10\n203.0.113.77\n2001:db8:abcd::5\n8.8.8.8\n")),
    ("cinsscore", FakeResp(200, "203.0.113.77\n")),
    ("emergingthreats", FakeResp(500, "")),            # a failing feed must not break the scan
    ("greensnow", FakeResp(200, "")),
    ("binarydefense", FakeResp(200, "; hdr\n203.0.113.200 ;date\n")),
    ("ipsum", FakeResp(200, "# x\n203.0.113.77\t5\n203.0.113.200\t1\n198.51.100.50\t2\n")),
    ("torbulkexitlist", FakeResp(200, "198.51.100.200\n")),
    ("threatfox", FakeResp(200, {"query_status": "ok", "data": [
        {"ioc": "203.0.113.10:443", "ioc_type": "ip:port", "malware_printable": "QakBot", "threat_type": "botnet_cc",
         "confidence_level": 90, "first_seen": "2099-01-01 00:00:00 UTC"}]})),
    ("internetdb.shodan.io/203.0.113.10", FakeResp(200, {"ports": [443, 8080], "hostnames": ["c2.evil.test"],
                                                        "tags": ["c2", "malware"], "vulns": ["CVE-2024-0001"]})),
    ("internetdb.shodan.io/198.51.100.200", FakeResp(200, {"ports": [9001], "hostnames": [], "tags": ["tor"], "vulns": []})),
    ("internetdb.shodan.io", FakeResp(404, {"detail": "No information available"})),
    ("api.abuseipdb.com/api/v2/check-block", FakeResp(200, {"data": {"reportedAddress": [
        {"ipAddress": "203.0.113.150", "abuseConfidenceScore": 100, "numReports": 12, "mostRecentReport": "2099-01-01T00:00:00+00:00"},
        {"ipAddress": "9.9.9.9", "abuseConfidenceScore": 100, "numReports": 1}]}})),
    ("api.abuseipdb.com/api/v2/check", lambda url, kw: FakeResp(200, {"data": {
        "abuseConfidenceScore": 95 if kw["params"]["ipAddress"] == "203.0.113.77" else 0,
        "totalReports": 40 if kw["params"]["ipAddress"] == "203.0.113.77" else 0, "numDistinctUsers": 9,
        "lastReportedAt": "2099-01-01T00:00:00+00:00", "usageType": "Data Center"}})),
]


def make_cfg(tmp, **kw):
    cache = Path(tmp) / "cache"
    cache.mkdir()
    return Config(db_path=Path(tmp) / "t.db", cache_dir=cache, feed_ttl=0, **kw)


class AsnTests(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(normalize_asn("AS13335"), 13335)
        self.assertEqual(normalize_asn(" as 13335 "), 13335)
        self.assertEqual(normalize_asn("13335"), 13335)
        self.assertEqual(normalize_asn("2.5"), 131077)

    def test_rejects(self):
        for bad in ("", "ASX", "AS0", "AS64512", "AS4200000001", "AS23456", "13335; rm -rf /", "-5", "AS99999999999"):
            with self.assertRaises(AsnError, msg=bad):
                normalize_asn(bad)


class MatchTests(unittest.TestCase):
    def test_prefix_index(self):
        idx = feeds.PrefixIndex(PREFIXES)
        import ipaddress as ia
        self.assertEqual(idx.covering(ia.ip_address("203.0.113.200")), "203.0.113.128/25")  # most specific wins
        self.assertEqual(idx.covering(ia.ip_address("203.0.113.5")), "203.0.113.0/24")
        self.assertIsNone(idx.covering(ia.ip_address("203.0.114.5")))
        self.assertEqual(idx.covering(ia.ip_address("2001:db8:abcd::1")), "2001:db8:abcd::/48")
        self.assertEqual(sorted(idx.inside(ia.ip_network("203.0.0.0/16"))),
                         ["203.0.113.0/24", "203.0.113.128/25"])


class ScoringTests(unittest.TestCase):
    def test_noisy_or_one_vote_per_source(self):
        one = score_ip([Evidence("a", "x", 0.5, 0.5)] * 5)
        self.assertEqual(one.score, 25)
        two = score_ip([Evidence("a", "x", 0.5, 0.5), Evidence("b", "x", 0.5, 0.5)])
        self.assertEqual(two.score, 44)
        self.assertGreater(two.confidence, one.confidence)

    def test_verdicts(self):
        self.assertEqual(score_ip([Evidence("feodo", "c2", 0.95, 0.95)]).verdict, "malicious")
        self.assertEqual(score_ip([Evidence("tor", "tor", 0.2, 0.95)]).verdict, "low-risk")
        self.assertEqual(score_ip([Evidence("x", "y", 0.0, 1.0, "info")]).verdict, "informational")
        self.assertEqual(score_ip([Evidence("x", "y", 0.4, 0.9)], benign=True).verdict, "benign")


class PipelineTests(unittest.TestCase):
    def test_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = make_cfg(tmp, abuseipdb_key="k", abusech_key="k")
            http = FakeHttp(ROUTES)
            sid, asn = prepare_scan(cfg, "AS13335", {})
            execute_scan(sid, cfg, http=http, block_scan=5)
            conn = db.connect(cfg.db_path)
            meta = report.scan_meta(conn, sid)
            self.assertEqual(meta["status"], "done", meta["error"])
            self.assertEqual(meta["holder"], "TESTNET - Test Networks Ltd")
            self.assertEqual(meta["prefix_count"], 4)
            by = {s["name"]: s for s in meta["source_status"]}
            self.assertTrue(by["feodo"]["ok"])
            self.assertFalse(by["et_compromised"]["ok"])               # failing feed isolated
            self.assertIn("500", by["et_compromised"]["note"])
            self.assertTrue(by["threatfox"]["ok"])

            rows, total = report.query_ips(conn, sid)
            ips = {r["ip"]: r for r in rows}
            # 8.8.8.8 / 192.0.2.99 / 9.9.9.9 are outside the ASN -> must never appear
            for outside in ("8.8.8.8", "192.0.2.99", "9.9.9.9"):
                self.assertNotIn(outside, ips)
            c2 = ips["203.0.113.10"]
            self.assertEqual(c2["verdict"], "malicious")
            self.assertGreaterEqual(c2["source_count"], 4)               # feodo, blocklist_de, threatfox, internetdb
            self.assertIn("botnet-c2", c2["categories"])
            self.assertEqual(c2["ports"], ["443", "8080"])
            self.assertEqual(c2["prefix"], "203.0.113.0/24")

            multi = ips["203.0.113.77"]                                   # blocklist.de + cins + ipsum(5) + abuseipdb
            self.assertEqual(multi["verdict"], "malicious")
            self.assertIn("abuseipdb", multi["sources"])
            self.assertEqual(ips["203.0.113.150"]["sources"], ["abuseipdb"])   # found by check-block discovery
            self.assertEqual(ips["203.0.113.200"]["prefix"], "203.0.113.128/25")
            self.assertIn("2001:db8:abcd::5", ips)                        # IPv6 works
            self.assertEqual(ips["198.51.100.200"]["verdict"], "low-risk")  # tor exit only

            # network-level findings: DROP /25 inside 198.51.100.0/24
            nf = report.net_findings(conn, sid)
            self.assertTrue(any(f["feed_net"] == "198.51.100.0/25" and f["relation"] == "within-prefix" for f in nf))
            self.assertFalse(any(f["feed_net"] == "10.0.0.0/8" for f in nf))
            # ASN-DROP: AS65551 is not our ASN (13335) -> no flag
            self.assertEqual(meta["asn_flags"], [])

            # filters
            self.assertEqual(report.query_ips(conn, sid, verdict="malicious")[1],
                             sum(1 for r in rows if r["verdict"] == "malicious"))
            self.assertEqual({r["ip"] for r in report.query_ips(conn, sid, source="cins_army")[0]}, {"203.0.113.77"})
            self.assertEqual(report.query_ips(conn, sid, q="evil.test")[1], 1)
            self.assertEqual(report.query_ips(conn, sid, q="%")[1], 0)     # LIKE wildcard escaped
            self.assertEqual(report.query_ips(conn, sid, per=2)[0].__len__(), 2)
            detail = report.ip_detail(conn, sid, "203.0.113.10")
            self.assertGreaterEqual(len(detail["evidence"]), 4)

            # exports
            csv_text = report.export_csv(conn, sid)
            self.assertTrue(csv_text.startswith("ip,verdict,score"))
            wb = load_workbook(io.BytesIO(report.export_xlsx(conn, sid)))
            self.assertEqual(wb.sheetnames, ["Summary", "Malicious", "All IPs", "Network findings", "Sources", "Evidence"])
            self.assertEqual(wb["All IPs"].max_row - 1, total)

            # second scan -> history / new flag
            routes2 = [("binarydefense", FakeResp(200, "203.0.113.200\n203.0.113.201\n"))] + ROUTES
            sid2, _ = prepare_scan(cfg, "AS13335", {})
            execute_scan(sid2, cfg, http=FakeHttp(routes2))
            rows2 = {r["ip"]: r for r in report.query_ips(conn, sid2)[0]}
            self.assertTrue(rows2["203.0.113.201"]["is_new"])
            self.assertFalse(rows2["203.0.113.10"]["is_new"])
            self.assertEqual(rows2["203.0.113.10"]["first_seen"], report.scan_meta(conn, sid)["started_at"])
            conn.close()

    def test_asn_level_flag_and_no_internet(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = make_cfg(tmp)
            routes = [("asndrop", FakeResp(200, '{"asn":13335,"asname":"BADAS","sblid":"SBL7"}\n'))] + ROUTES
            sid, _ = prepare_scan(cfg, "13335", {})
            execute_scan(sid, cfg, http=FakeHttp(routes), enrich=False)
            conn = db.connect(cfg.db_path)
            meta = report.scan_meta(conn, sid)
            self.assertEqual(meta["asn_flags"][0]["source"], "spamhaus_asndrop")
            conn.close()
        with tempfile.TemporaryDirectory() as tmp:        # everything offline except RIPEstat
            cfg = make_cfg(tmp)
            http = FakeHttp([r for r in ROUTES if r[0] in ("as-overview", "announced-prefixes")])
            sid, _ = prepare_scan(cfg, "13335", {})
            execute_scan(sid, cfg, http=http)
            meta = report.scan_meta(db.connect(cfg.db_path), sid)
            self.assertEqual(meta["status"], "done")
            self.assertTrue(any("feed fetch nahi" in w or "Koi bhi feed" in w for w in meta["warnings"]))

    def test_provider_quota_stops_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = make_cfg(tmp, abuseipdb_key="k")
            routes = [("api.abuseipdb.com/api/v2/check", FakeResp(429, {}))] + ROUTES
            sid, _ = prepare_scan(cfg, "13335", {})
            execute_scan(sid, cfg, http=FakeHttp(routes))
            meta = report.scan_meta(db.connect(cfg.db_path), sid)
            self.assertEqual(meta["status"], "done")
            abuse = [s for s in meta["source_status"] if s["name"] == "abuseipdb"][0]
            self.assertFalse(abuse["ok"])
            self.assertIn("quota", abuse["note"])


class WebTests(unittest.TestCase):
    def test_api(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = make_cfg(tmp)
            app = create_app(cfg, http=FakeHttp(ROUTES))
            c = app.test_client()
            self.assertEqual(c.get("/").status_code, 200)
            self.assertEqual(c.post("/api/scans", json={"asn": "bogus"}).status_code, 400)
            self.assertEqual(c.post("/api/scans", json={"asn": "AS64512"}).status_code, 400)
            r = c.post("/api/scans", json={"asn": "AS13335", "max_enrich": 50})
            self.assertEqual(r.status_code, 202)
            sid = r.get_json()["id"]
            import time
            for _ in range(100):
                m = c.get(f"/api/scans/{sid}").get_json()
                if m["status"] != "running":
                    break
                time.sleep(0.1)
            self.assertEqual(m["status"], "done", m)
            ips = c.get(f"/api/scans/{sid}/ips?verdict=malicious&sort=score&order=desc").get_json()
            self.assertGreaterEqual(ips["total"], 2)
            self.assertEqual(c.get(f"/api/scans/{sid}/ips/203.0.113.10").status_code, 200)
            self.assertEqual(c.get(f"/api/scans/{sid}/ips/1.1.1.1").status_code, 404)
            self.assertEqual(c.get(f"/api/scans/{sid}/facets").status_code, 200)
            self.assertEqual(c.get(f"/api/scans/{sid}/prefixes").status_code, 200)
            self.assertIn("text/csv", c.get(f"/api/scans/{sid}/export.csv").content_type)
            x = c.get(f"/api/scans/{sid}/export.xlsx")
            self.assertEqual(x.data[:2], b"PK")
            self.assertEqual(c.get(f"/api/scans/{sid}/export.pdf").status_code, 400)
            self.assertEqual(c.get("/api/scans/9999").status_code, 404)
            self.assertEqual(len(c.get("/api/scans").get_json()), 1)


class ExportSafetyTests(unittest.TestCase):
    def test_formula_injection_neutralised(self):
        self.assertEqual(report._safe("=HYPERLINK(\"x\")"), "'=HYPERLINK(\"x\")")
        self.assertEqual(report._safe("@SUM(1)"), "'@SUM(1)")
        self.assertEqual(report._safe("normal"), "normal")


if __name__ == "__main__":
    unittest.main()
