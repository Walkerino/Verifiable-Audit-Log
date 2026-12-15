# CorpOps AppSec Lab — Application Security Attack & Defense Scenarios

**Course:** `[F26] Network and Cyber Security` — Group Project Assignment (Category 3.1: Application Security)  
**Team Members:** Egor Maiorov, Islam Gainullin, Aminat Dzhamalova, Kirill Fadeev

---

- **Project Report:** [docs/REPORT.md](docs/REPORT.md) | [docs/CorpOps_AppSec_Project_Report.pdf](docs/CorpOps_AppSec_Project_Report.pdf) | [docs/CorpOps_AppSec_Project_Report.docx](docs/CorpOps_AppSec_Project_Report.docx)

---

## Overview

**CorpOps AppSec Lab** demonstrates three classic, high-impact software vulnerability classes from the MITRE **CWE** taxonomy inside isolated **Docker** virtual environments. Each scenario runs a **Vulnerable** service alongside a **Patched** hardened counterpart so attacks and mitigations can be reproduced and verified side by side.

| Scenario | CWE Category | Reference CVE / Exploit-DB | CVSS v3.1 Base Score | Vulnerable Port | Patched Port |
| :--- | :--- | :--- | :--- | :---: | :---: |
| **1. CorpOps Employee & Auth Portal** | `CWE-89` (SQL Injection) | `CVE-2023-34362` / `CVE-2023-23156` | **9.8 Critical** | `8101` | `8102` |
| **2. CorpOps Document Gateway** | `CWE-22` (Path Traversal) | `CVE-2021-41773` (`EDB-50383`) & Nginx Off-by-Slash | **7.5 High** | `8201` | `8202` |
| **3. CorpOps Network Diagnostics API** | `CWE-78` (OS Command Injection) | `CVE-2023-6019` (`EDB-51914`) | **9.8 Critical** | `8301` | `8302` |

---

## Team Responsibilities

| Member | Role | Owned Deliverables |
| :--- | :--- | :--- |
| **Egor Maiorov** | Team Lead & AppSec Engineer | Overall architecture, Scenario 1 (`01_sqli`), SQLi PoC exploit (`exploit_sqli.py`), parameterized query & PBKDF2 patches |
| **Islam Gainullin** | Infrastructure & Docker Engineer | Isolated Docker networks, compose orchestration, Scenario 2 (`02_path_traversal` Nginx + backend), traversal PoC (`exploit_path_traversal.py`) |
| **Aminat Dzhamalova** | Threat Researcher & Remediation Lead | CWE/CVE/Exploit-DB mapping, CVSS v3.1 scoring, Scenario 3 (`03_cmd_injection`), RCE PoC (`exploit_cmdi.py`), security logging |
| **Kirill Fadeev** | Security QA & Documentation Lead | Automated verification suite (`tests/verify_security.py`), architectural & CVSS diagrams, final project report, demo script |

---

## Quick Start

### 1. Start all scenarios together
```bash
docker compose up -d --build
```

*(Alternatively, run any scenario in isolation via `cd scenarios/01_sqli && docker compose up -d --build`.)*

### 2. Run the automated PoC exploit comparison
```bash
python3 exploits/run_all_exploits.py
```

### 3. Run the automated functional & security test suite
```bash
python3 tests/verify_security.py
```

### 4. Interactive Browser UIs
- Scenario 1 (SQLi): `http://localhost:8101` (Vulnerable) vs `http://localhost:8102` (Patched)
- Scenario 2 (Path Traversal): `http://localhost:8201` (Vulnerable) vs `http://localhost:8202` (Patched)
- Scenario 3 (OS Command Injection): `http://localhost:8301` (Vulnerable) vs `http://localhost:8302` (Patched)

### 5. Tear down containers
```bash
docker compose down
```

---

## Repository Structure

```text
netsec-appsec-lab/
├── docker-compose.yml              # Root orchestration across 3 isolated bridge networks
├── README.md
├── scenarios/
│   ├── 01_sqli/                    # CWE-89: SQL Injection (Python + SQLite)
│   ├── 02_path_traversal/          # CWE-22: Path Traversal (Nginx + Python backend)
│   └── 03_cmd_injection/           # CWE-78: OS Command Injection (Python Diagnostics API)
├── exploits/
│   ├── http_helper.py              # Standard-library HTTP client preserving literal paths
│   ├── exploit_sqli.py             # Auth bypass + UNION secret/credential extraction
│   ├── exploit_path_traversal.py   # Nginx off-by-slash + backend ../ traversal
│   ├── exploit_cmdi.py             # Chained commands + secret read + subshell RCE
│   └── run_all_exploits.py         # Unified vulnerable vs patched comparison runner
├── tests/
│   └── verify_security.py          # 6 automated tests verifying baseline + security blocks
└── docs/
    ├── generate_diagrams.py        # Matplotlib generator for report figures
    ├── build_report.py             # Builds styled PDF and DOCX from HTML/report source
    ├── REPORT.md                   # Complete Markdown technical report
    ├── CorpOps_AppSec_Project_Report.pdf
    ├── CorpOps_AppSec_Project_Report.docx
    └── diagrams/
        ├── architecture.png
        ├── exploit_vs_defense.png
        └── cvss_comparison.png
```
