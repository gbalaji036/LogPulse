# LogPulse: Brute-Force Detection Dashboard

LogPulse is a learning project that shows the core loop of a SIEM and a simple SOAR action on a small scale: read authentication logs, detect SSH-style brute-force attempts, enrich the alert, take an automatic response, and report it.

**Live demo:** https://logpulse-yaxi.onrender.com (free hosting, so the first load can take up to a minute)

> The demo uses **simulated** log data. A background thread writes fake login events, including a repeated brute-force pattern, so the dashboard always has something to show.

## How it works

```text
server.log (simulated auth events)
      │   read incrementally: each new line is processed once
      ▼
Regex parser  ──►  timestamp, IP, user, status
      │
      ▼
Sliding window per IP (deque)  ──►  5 failed logins within 30 s (by log time)
      │
      ├─►  GeoIP lookup (ip-api.com, public IPs only)
      ▼
Response: add the IP to blocklist.txt
      │
      ▼
Web dashboard (auto-refresh) and PDF incident report
```

## Features

- **Detection rule:** 5 or more failed logins from one IP within 30 seconds raises a critical alert. The window uses the timestamp in the log line, so the result does not depend on when the log is read.
- **Enrichment:** country, city and network owner for the attacker IP. Private and internal addresses are never sent to the lookup API.
- **Automated response:** the attacker IP is appended to `blocklist.txt`, the kind of file a firewall or fail2ban rule could read.
- **Reporting:** `/api/report` produces a PDF summary with alert details and the first octet of each IP masked.

## Tech stack

Python, FastAPI, Uvicorn, Jinja2, Tailwind CSS, ReportLab. Deployed on Render.

## Run locally

```bash
git clone https://github.com/gbalaji036/LogPulse.git
cd LogPulse
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
uvicorn main:app --reload --port 8000
```

Open http://127.0.0.1:8000. The built-in simulator starts with the app. `simulator.py` is the same generator as a separate script.

## Limitations and next steps

- Reads a simulated log file. Next step: ingest real `/var/log/auth.log` lines, for example from my [Wazuh home SOC lab](https://github.com/gbalaji036/Soc_Home_Lab).
- The blocklist is written but not enforced. Next step: feed it to `ufw` or fail2ban.
- ip-api.com's free tier only supports plain HTTP, so the GeoIP request is unencrypted. Only the public attacker IP is sent. A paid HTTPS endpoint or a local GeoLite2 database would fix this.
- Alerts are kept in memory and reset when the app restarts.
- One detection rule. Next steps: password spraying (one IP, many users) and success-after-failures, the pattern Wazuh rates as level 12.

## What I learned

- Why detection windows should use event time, not processing time: an earlier version re-read the whole log on every refresh, counting old failures again and raising false alerts.
- The SIEM pipeline order: parse → correlate → enrich → respond → report.
