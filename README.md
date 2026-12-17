# ASN Hunter

Enter an ASN and see which IPs inside its announced prefixes are listed as malicious or suspicious in public threat sources.
Everything is **passive**: no packets are sent to the target IPs, only public feeds and reputation APIs are queried.

## Setup

```bash
cd asn-hunter
python3 -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env                                    # keys are optional
python -m asnhunter doctor                              # run this first: shows which sources are reachable from your network
```

## Usage

```bash
python -m asnhunter serve                               # dashboard at http://127.0.0.1:5000
python -m asnhunter scan AS13335 --xlsx out.xlsx --csv out.csv
python -m asnhunter scan AS13335 --no-enrich            # feeds only (fast)
python -m asnhunter history AS13335                     # previous scans
python -m asnhunter export 3 --format xlsx --out scan3.xlsx
```

Behind a corporate proxy, set the `HTTPS_PROXY` environment variable.

## Web Dashboard

AS Hunter includes a browser-based dashboard that allows users to interact with the tool through a graphical interface instead of relying entirely on command-line operations.

### Launch the Dashboard

Start the local web server using:

python -m asnhunter serve

Once the server starts, open your web browser and navigate to:

http://127.0.0.1:5000

The dashboard runs locally on your system and provides a convenient interface for accessing AS Hunter features.

No cloud deployment or external hosting is required.

## Dashboard Access

Local URL: http://127.0.0.1:5000

Default Host: 127.0.0.1

Default Port: 5000

Execution: Local system

To stop the dashboard, press Ctrl + C in the terminal.

Note: The dashboard is intended for local access by default. It does not include authentication, so avoid exposing it to untrusted networks.


## Roadmap -> code

| Phase | What | File |
|---|---|---|
| 1 ASN Discovery | validation (AS13335 / 13335 / asdot, private and reserved ASNs rejected), holder, announced prefixes (RIPEstat), PeeringDB extras | `asn.py` |
| 2 IP Intelligence | 12 public feeds matched against the ASN prefixes (IPv4 + IPv6), deduplication, optional AbuseIPDB check-block discovery | `feeds.py`, `providers.py` |
| 3 Reputation | per-IP enrichment (InternetDB, GreyNoise, AbuseIPDB, OTX, VirusTotal), classification and confidence scoring | `providers.py`, `scoring.py`, `pipeline.py` |
| 4 Dashboard | search, filters, sortable table, IP detail panel, network findings, prefix view | `web.py`, `templates/index.html` |
| 5 Reporting | CSV and Excel export, timestamps, scan history, "new since last scan" | `report.py`, SQLite |

## Sources

Work without any key: RIPEstat, PeeringDB, Feodo Tracker, Spamhaus DROP / DROPv6 / ASN-DROP, blocklist.de, CINS Army, Emerging Threats compromised IPs, GreenSnow, Binary Defense, stamparm/ipsum, Tor exit list, Shodan InternetDB.

Optional keys (put them in `.env`, all have free tiers):

| Key | Where to get it | What it adds |
|---|---|---|
| `ABUSEIPDB_KEY` | abuseipdb.com/register | per-IP abuse score, plus `--block-scan N` to discover reported IPs inside /24 blocks |
| `GREYNOISE_KEY` | viz.greynoise.io | benign (RIOT) vs malicious scanner classification, fewer false positives |
| `OTX_KEY` | otx.alienvault.com | threat intel pulses |
| `VT_KEY` | virustotal.com | multi-engine detections (free tier: 4 req/min, so only the top `--vt-limit` IPs) |
| `ABUSECH_KEY` | auth.abuse.ch | ThreatFox C2 indicators |

If a source fails (timeout, 403, quota), the scan continues: that source shows as a red chip in the dashboard and the others keep working. A stale cached copy of a feed is used when available.
Use `DISABLE_FEEDS=name1,name2` in `.env` to switch off feeds that are blocked on your network.

## Scoring (`scoring.py`)

Each piece of evidence has a **severity** (how bad the activity is: C2 0.95, scanner 0.3, Tor 0.2) and a **reliability** (how much the source/record is trusted).

- `score` = noisy-OR over sources of `severity x reliability` (one vote per source, so a feed listing an IP five times does not inflate it)
- `confidence` = noisy-OR over sources of `reliability x freshness` (1.0 up to 7 days, 0.9 up to 30, 0.7 up to 90, then 0.5)
- verdict: `>=70 malicious`, `40-69 suspicious`, `15-39 low-risk`, otherwise `informational`; IPs flagged benign (GreyNoise RIOT, AbuseIPDB whitelist) with score < 70 become `benign`
- Network-level listings such as Spamhaus DROP appear in the "Network findings" tab, not in the IP table. If the ASN itself is in ASN-DROP, a banner is shown.

Weights and thresholds can be tuned in `feeds.py` (`build_feeds`), `providers.py` and `scoring.py`.

## Limitations

- Only IPs listed in public sources are shown. **An IP missing from the results is not proof that it is clean.** Target IPs are deliberately not probed.
- Blocklists contain false positives (shared hosting, CGNAT, recycled IPs). Check `confidence`, `sources` and the evidence panel before acting on a single weak feed.
- Free API quotas are limited; `--max-enrich` (default 300) enriches only the top-scoring IPs on big ASNs.
- Feed URLs and formats change over time. Run `doctor` to check them; the parsers in `feeds.py` are small and easy to fix.
- The dashboard binds to `127.0.0.1` and has no login. Only use `--host 0.0.0.0` on a trusted network.

## Tests

```bash
PYTHONPATH=. python -m unittest discover -s tests -v     # fully offline, uses fake HTTP responses
```
