<p align="center">
  <img src="docs/images/banner.webp" alt="EMET, defensive vulnerability intelligence. Nmap, Nuclei, Trivy, Semgrep and other scanners feed in. Each finding is enriched with CVSS from NVD, EPSS from FIRST and CISA's KEV list, then given a risk score from 0 to 10." width="100%">
</p>

EMET runs several security scanners, puts their results in one list, and works out which ones matter. It checks each finding against public threat data, and the optional AI explains it in plain words. It's built for defenders: it never writes or runs exploit code.

> **Winner, CyberShield 2026.** Built by Francis Reuben R, Aryan Dubey, Gopreet Shaharsh and Niharika KP.

<p align="center">
  <img src="docs/images/scan-console.webp" alt="The scan console: a target box, the list of scanners to run, and a live progress panel." width="100%">
</p>

## How it works

```mermaid
flowchart LR
  A["Your target"] --> B["Scanners"]
  B --> C["One format,<br/>duplicates removed"]
  C --> D["Threat data<br/>NVD, EPSS, CISA KEV"]
  D --> E["Risk score<br/>0 to 10"]
  E --> F["Console, reports<br/>and chat"]
```

The risk score is easy to check by hand:

```text
risk = CVSS x 0.5  +  EPSS x 10 x 0.3  +  2 if it's on CISA's known-exploited list
       (never above 10)
```

If a data source can't be reached, its part stays at zero. EMET doesn't guess.

## What's inside

| | |
|---|---|
| **Scanners** | Nmap, RustScan, Nuclei, Trivy, Semgrep, Gitleaks and ZAP, plus Nessus and OpenVAS. If one isn't installed, EMET says so and carries on with the rest |
| **Threat data** | CVSS scores from the NVD, exploit likelihood from EPSS, and CISA's list of flaws being exploited right now |
| **AI, if you want it** | Google Gemini sums up findings, and a chat answers from known CVEs and your own scans. Without a key, it tells you it's unavailable |
| **Access** | Sign-in with roles, read and write permissions, and separate tenants |
| **Compliance hints** | Links findings to SOC 2, PCI DSS and HIPAA controls by a simple severity rule. It's a pointer, not an audit |

## Run it

You need Docker.

```bash
git clone https://github.com/francisreubenr-rvu/Emet.git
cd Emet
cp .env.example .env        # set SECRET_KEY and the other keys marked "change-this"
docker compose up --build
```

| | |
|---|---|
| Console | http://localhost:3000 |
| API reference | http://localhost:8000/docs |
| Demo sign-in | `admin` / `emet`, or continue as a guest, who can only read |

> [!WARNING]
> The demo sign-in is written into the code. Replace it before anyone else can reach your copy.

[docs/scanner-setup.md](docs/scanner-setup.md) covers installing the scanners.

<details>
<summary><b>Run it without Docker</b></summary>

You need Redis running. SQLite is fine for the database.

```bash
# API
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --reload

# Scan worker, in a second terminal
cd backend && source .venv/bin/activate
python worker.py

# Console, in a third
cd frontend
npm install
npm run dev
```

To refresh the CISA list, run `python scripts/download_cisa_kev.py` from `backend/`.

</details>

<details>
<summary><b>Run the tests</b></summary>

```bash
cd backend
pip install -r requirements-dev.txt
pytest
```

There are 76 tests. Start Redis first, and stay online: some tests look up a public address, and the threat data ones read the live EPSS and CISA feeds.

</details>

## Optional connections

| Connection | Set these | Without them |
|---|---|---|
| Jira tickets | `JIRA_BASE_URL`, `JIRA_EMAIL`, `JIRA_API_TOKEN`, `JIRA_PROJECT_KEY` | The ticket is kept in EMET and marked as not synced |
| Patching with Ansible | `EMET_PATCH_PLAYBOOK`, and `ansible-playbook` installed | Nothing is patched, and EMET says so |
| Cloud accounts | AWS, Google Cloud or Azure credentials | Shown as not configured |

## Files

```text
backend/        the API and scan worker (FastAPI)
  scanners/     one adapter per scanner
  services/     enrichment, scoring, queues, exports
  ai/           Gemini and retrieval
  tests/
frontend/       the console (Next.js)
agent/          a small client that reports in from other machines
docs/           scanner setup and planning notes
```

GitHub Pages can publish the console as a preview, but it has no backend there, so nothing can be scanned from it.

## Use it responsibly

Only scan systems you own or have written permission to test. EMET checks targets before a scan and blocks internal addresses unless you allow them. It can also encrypt stored data and sign its audit log.

Adapters for Nikto and Wapiti are in the repository, but they aren't connected to the scan pipeline yet.
