# Small and Medium Enterprises (SME) Cybersecurity Risk Monitor (v2.0 — Complete)

An enterprise-ready, lightweight **Cybersecurity Posture, Continuous Monitoring & Risk Management Platform** designed specifically for Small and Medium Enterprises (SMEs). Built with **Java 21 (LTS)**, **Spring Boot 3.3.4**, **Spring Security 6 (RBAC)**, **Spring Data JPA**, embedded **H2 Database**, **Thymeleaf + Tailwind CSS + Chart.js**, and **Docker**.

---

## 🎯 The SME Cybersecurity Problem

SMEs face an asymmetrical cybersecurity landscape:
1. **Targeted Attacks**: Over 43% of cyberattacks hit small businesses—primarily through **Business Email Compromise (BEC)**, **exposed Remote Desktop (RDP 3389)**, **WannaCry/EternalBlue SMB (445)**, **SSL/TLS misconfigurations**, and **unpatched web services**.
2. **Resource Constraints**: SMEs lack dedicated Security Operations Centers (SOCs) or expensive enterprise SIEM licenses (Splunk, Tenable, Qualys).
3. **Complex Compliance**: Insurance providers and enterprise clients demand proof of compliance with **NIST CSF 2.0** or **CIS Controls**.

This platform delivers automated non-intrusive scanning, live NIST NVD CVE intelligence, 5-vector SSL failure diagnostics, role-based access control, scheduled continuous monitoring with trend charts, and plain-English executive reporting.

---

## 🚀 Complete Feature Set (Phase-1 + Phase-2)

### 1. 🔐 Role-Based Access Control (Spring Security 6 + BCrypt)
- **`ROLE_ADMIN` (`admin` / `admin123`)**: Full access to register/delete assets, execute security audits, update NIST CSF controls, sync live NIST NVD CVEs, manage scheduled scans, acknowledge alerts, and inspect H2 DB.
- **`ROLE_OWNER` (`owner` / `owner123`)**: Executive read-only view for business owners, board members, and cyber insurers—access dashboards, trendlines, playbooks, and printable PDF reports while preventing accidental mutations.

### 2. 🛡️ Executive Posture Dashboard & Historical Trendlines
- **Cyber Health Score (0 – 100)** and Posture Letter Grade (**A+, A, B, C, D, F**).
- **30-Day Historical Health & Compliance Trendline** (Chart.js line chart updated automatically by scheduled & manual audits).
- **Live SME Threat Vector Risk Distribution** computed directly from active findings across all 5 categories.
- **NIST CSF 2.0 Compliance Gauge** (Identify, Protect, Detect, Respond, Recover).

### 3. 🔍 Multi-Vector Automated Security Auditor + 5-Vector SSL Failure Analysis
- **Parallel Network Port Scanner**: Non-intrusive concurrent TCP probes across 15 high-risk SME ports (RDP 3389, SMB 445, FTP 21, Telnet 23, SSH 22, MSSQL 1433, MySQL 3306, Postgres 5432, MongoDB 27017, HTTP/HTTPS, etc.).
- **5-Vector SSL/TLS Failure Diagnostics**: Diagnoses certificate expiration, self-signed/untrusted CAs, hostname/SAN mismatch, weak cryptographic signatures (SHA-1/MD5) & short RSA keys (<2048 bits), deprecated protocols (SSLv3/TLS 1.0/1.1), and handshake/timeout/closed-port failures.
- **HTTP Security Headers Auditor**: Checks HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, and server version banner leakage.
- **Resilient Email Spoofing Defense (DNS Analyzer)**: Queries system DNS first (with Cloudflare `1.1.1.1` and Google `8.8.8.8` fallbacks) plus RFC 7489 apex domain fallback for SPF and DMARC (`p=reject`/`p=quarantine`/`p=none`).
- **Live NIST NVD REST API 2.0 CVE Matcher**: Queries the NIST National Vulnerability Database API 2.0 for CVSS v3.1 vulnerabilities, caches results in embedded H2, and falls back seamlessly to the curated offline catalog when air-gapped.

### 4. ⏰ Automated Continuous Monitoring & Security Alerts
- **Spring `@Scheduled` Nightly Audits**: Configurable cron schedule (`sme.scheduler.cron`) with Pause/Resume and on-demand trigger controls in `/alerts`.
- **Automated Threshold & Critical Alerts**: Logs and dispatches alerts whenever CRITICAL exposures appear or asset health drops below threshold (`sme.alerts.health-threshold=70`).

### 5. 📋 NIST CSF 2.0 Compliance, Remediation Playbook & Executive Report
- Interactive 13-control NIST CSF 2.0 assessment with instant risk score & trend recalculation.
- Copy-paste remediation recipes (Nginx/Apache headers, DNS SPF/DMARC records, firewall rules, 3-2-1 immutable backups).
- Print-ready Executive Risk Posture Report (`/report`) with `@media print` styling for 1-click PDF export.

---

## 💻 How to Run the Application

### Option A: 1-Click Batch Script (Windows)
```cmd
run.bat
```

### Option B: Maven Wrapper
```cmd
mvnw.cmd spring-boot:run
```

### Option C: Docker & Docker Compose (Production Container)
```bash
docker compose up --build -d
```
Data persists automatically in `./data:/app/data`.

---

## 🔑 Default Demo Login Credentials

Open **[http://localhost:8085/login](http://localhost:8085/login)**:

| Role | Username | Password | Permissions |
| :--- | :--- | :--- | :--- |
| **IT Security Admin** | `admin` | `admin123` | Full control (Scan, Asset CRUD, Compliance Edit, NVD Sync, Alerts, H2 Console) |
| **SME Business Owner** | `owner` | `owner123` | Executive Read-Only (Dashboard, Trends, Playbook, Printable PDF Report) |

---

## 🌐 Application URL Directory

| Page / Endpoint | URL | Description |
| :--- | :--- | :--- |
| **Sign In** | `http://localhost:8085/login` | Role-based authentication portal with quick-fill demo accounts. |
| **Dashboard** | `http://localhost:8085/dashboard` | Executive health score, 30-day trendline, live vector chart & inventory. |
| **Asset Inventory** | `http://localhost:8085/assets` | Register, audit, inspect SSL failure diagnostics, and manage assets. |
| **NIST CSF Audit** | `http://localhost:8085/compliance` | Interactive 13-control NIST CSF 2.0 cyber hygiene assessment. |
| **Alerts & NVD Intel** | `http://localhost:8085/alerts` | Security alerts, `@Scheduled` automation controls, and live NIST NVD sync. |
| **Remediation Playbook** | `http://localhost:8085/playbook` | Plain-English copy-paste security hardening guides. |
| **Executive Report** | `http://localhost:8085/report` | Board & cyber-insurance printable summary report. |
| **REST API** | `http://localhost:8085/api/v1/stats` | JSON API (`/stats`, `/assets`, `/trends`, `/alerts`, `/scheduler/status`). |
| **H2 Console (Admin)** | `http://localhost:8085/h2-console` | JDBC URL: `jdbc:h2:file:./data/smedb;AUTO_SERVER=TRUE`, User: `sa`. |

---

## 🧪 Automated Testing & JaCoCo Code Coverage

Run the full JUnit 5 + Spring Security MockMvc test suite and generate the JaCoCo coverage report:
```cmd
mvnw.cmd test
```
Open the generated JaCoCo HTML coverage report at:
```text
target/site/jacoco/index.html
```
