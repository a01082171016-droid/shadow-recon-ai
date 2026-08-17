# 🛡️ ShadowRecon-AI

[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![Fast AsyncIO](https://img.shields.io/badge/AsyncIO-High--Performance-00A98F?style=for-the-badge&logo=fastapi&logoColor=white)](https://docs.python.org/3/library/asyncio.html)
[![Pydantic](https://img.shields.io/badge/Pydantic-v2-E92063?style=for-the-badge&logo=pydantic&logoColor=white)](https://docs.pydantic.dev)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=for-the-badge)](LICENSE)
[![Security: RedTeam](https://img.shields.io/badge/Red%20Team-Approved-red?style=for-the-badge&logo=hackthebox&logoColor=white)](https://github.com)

> **Next-Generation AI-Augmented Attack Surface Reconnaissance & Automated Vulnerability Discovery Engine.**

---

## 📖 Overview

**ShadowRecon-AI** is a high-speed, asynchronous reconnaissance and attack surface mapping framework tailored for **Red Teams, Bug Bounty Hunters (BI.ZONE, HackerOne), and AppSec Engineers**.

Unlike traditional sequential scanners, `ShadowRecon-AI` merges **concurrent asynchronous network probing** with **AI-driven heuristic payload triage**, automatically discovering perimeter misconfigurations, exposed secrets, dangerous CORS policies, and potential injection vectors with zero manual overhead.

```mermaid
graph LR
    Target[Target Domain] --> Recon[Async Subdomain & DNS Resolver]
    Recon --> Endpoints[Multi-threaded Endpoint Prober]
    Endpoints --> Heuristics[Vulnerability & Heuristic Engines]
    Heuristics --> AI[AI Triage & Attack Path Analyzer]
    AI --> Report[Automated Executive & Tech Reports (MD / JSON)]
```

---

## ✨ Key Features

- ⚡ **High-Concurrency Async Engine:** Built on top of Python `asyncio` and `aiohttp` to probe hundreds of assets in seconds.
- 🎯 **Automated Asset Discovery:** Probes active subdomains, hidden API endpoints, Swagger/OpenAPI docs, and debug routes (`/.env`, `/actuator`, `/debug/vars`).
- 🔍 **Heuristic Vulnerability Detectors:**
  - **CORS Misconfiguration:** Pinpoints wildcard origins coupled with credential exposure.
  - **SQLi & Traceback Leaks:** Deep regex engine for database syntax disclosures.
  - **Hardened Security Headers:** Audits CSP, HSTS, X-Frame-Options.
  - **Information Disclosure:** Identifies exposed environmental and secret configurations.
- 🧠 **AI-Assisted Triage:** Correlates multiple low-level anomalies into chained attack vectors and computes standard CVSS-aligned risk scores.
- 📊 **Multi-Format Export:** Produces actionable Markdown reports, JSON for CI/CD integration, or Rich CLI console dashboards.

---

## 🚀 Quick Start

### 1. Installation

```bash
# Clone repository
git clone https://github.com/your-username/shadow-recon-ai.git
cd shadow-recon-ai

# Install dependencies
pip install -r requirements.txt
```

### 2. Usage

```bash
# Scan a domain with default settings
python3 main.py -t example.com

# High-concurrency scan with Markdown report export
python3 main.py -t example.com -c 50 -o audit_report.md
```

### 3. Docker Usage

```bash
docker build -t shadow-recon-ai .
docker run --rm shadow-recon-ai -t example.com
```

---

## 📋 CLI Options

| Argument | Flag | Description | Default |
| :--- | :--- | :--- | :--- |
| `--target` | `-t` | Target domain to analyze (*Required*) | - |
| `--concurrency` | `-c` | Number of simultaneous async connections | `20` |
| `--output` | `-o` | Export report path (`.md` or `.json`) | `None` |
| `--timeout` | | HTTP timeout per request (seconds) | `6` |

---

## 🧪 Testing

```bash
pytest tests/
```

---

## ⚖️ Legal & Ethical Disclaimer

*ShadowRecon-AI is created exclusively for authorized penetration testing, security auditing, and Bug Bounty research within authorized scopes. The authors assume no liability for misuse or unauthorized activities.*
