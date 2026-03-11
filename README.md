# 🛡️ PhishGuard Pro — Enterprise Phishing Detection System

A full-stack, production-ready phishing detection platform built with Python Flask,
MongoDB, Bootstrap 5, Chart.js, and D3.js. **Zero cost. Zero paid APIs required.**

---

## 🚀 Quick Start

### 1. Prerequisites
- Python 3.11+
- MongoDB (local install or [Atlas free tier](https://www.mongodb.com/atlas))
- pip

### 2. Clone / Extract
```bash
cd phishing-detector
```

### 3. Install dependencies
```bash
pip install -r requirements.txt
```

### 4. Configure environment
```bash
cp .env.example .env
# Edit .env with your MongoDB URI and (optional) Gmail SMTP credentials
```

### 5. Run
```bash
python run.py
```

Open your browser at **http://localhost:5000**

---

## 🔑 Default Admin Login

| Email | Password |
|---|---|
| admin@phishguard.com | Admin@1234 |

> ⚠️ Change this immediately after first login via Settings → Change Password.

---

## 🗂️ Project Structure

```
phishing-detector/
├── run.py                    # Entry point
├── app.py                    # Flask app factory
├── config.py                 # All configuration
├── requirements.txt
├── .env.example              # Environment template
│
├── engine/                   # Detection engine
│   ├── url_analyzer.py       # URL heuristics (50+ signals)
│   ├── email_analyzer.py     # SPF/DKIM/DMARC + header analysis
│   ├── sms_analyzer.py       # Smishing detection
│   ├── file_analyzer.py      # PDF/DOCX/XLSX/ZIP scanning
│   └── scorer.py             # Master scoring + blacklist check
│
├── routes/                   # Flask blueprints
│   ├── auth.py               # Login/register/logout/language
│   ├── dashboard.py          # Overview
│   ├── scan.py               # All scan endpoints + comments
│   ├── history.py            # Scan history with filtering
│   ├── analytics.py          # Charts + heatmap data
│   ├── threats.py            # Threat feed + blacklist
│   ├── reports.py            # PDF report generation
│   ├── users.py              # Admin user management
│   ├── audit.py              # Audit trail
│   ├── notifications.py      # Bell notifications API
│   └── settings.py           # Profile + password
│
├── utils/
│   ├── decorators.py         # Auth, roles, audit logging
│   ├── email_alert.py        # Flask-Mail threat alerts
│   ├── pdf_generator.py      # ReportLab PDF builder
│   └── scheduler.py          # APScheduler weekly/monthly jobs
│
└── templates/                # Jinja2 HTML templates
    ├── base.html             # Master layout (navy/cyan dark theme)
    ├── auth/                 # Login, register
    ├── dashboard/            # Overview
    ├── scan/                 # Scan center + result detail
    ├── history/              # Scan history
    ├── analytics/            # Charts + heatmap
    ├── threats/              # Threat feed + blacklist
    ├── reports/              # PDF reports
    ├── users/                # User management
    ├── audit/                # Audit logs
    └── settings/             # Profile + password
```

---

## 🔬 Detection Engine

### Scoring System (0–100)

| Signal | Max Points |
|---|---|
| Blacklist match (instant flag) | 100 |
| Domain age < 30 days | 20 |
| Typosquatting / homograph attack | 20 |
| Suspicious keywords in URL | 20 |
| No HTTPS / invalid SSL | 15 |
| IP address as hostname | 15 |
| SPF/DKIM/DMARC missing (email) | 30 |
| Display name spoofing (email) | 25 |
| Smishing patterns (SMS) | 30 |
| Redirect chain depth > 3 | 10 |
| URL entropy (obfuscation) | 10 |
| Macro patterns in files | 20 |
| JavaScript in PDF | 20 |
| Executable files in ZIP | 15 |

### Risk Labels

| Score | Label |
|---|---|
| 0–30 | ✅ SAFE |
| 31–60 | ⚠️ SUSPICIOUS |
| 61–85 | 🔴 DANGEROUS |
| 86–100 | ☠️ CONFIRMED PHISHING |

### Free Threat Intelligence Sources
- **OpenPhish** — https://openphish.com/feed.txt (no API key needed)
- **PhishTank** — free API key at phishtank.com
- **Internal MongoDB blacklist** — fully manageable via the dashboard

---

## 👥 Role Permissions

| Feature | Super Admin | Analyst | Auditor | Employee |
|---|---|---|---|---|
| Scan (all types) | ✅ | ✅ | ❌ | ✅ |
| View all scans | ✅ | ✅ | ✅ | Own only |
| Analytics dashboard | ✅ | ✅ | ✅ | ❌ |
| Threat feed | ✅ | ✅ | ✅ | ❌ |
| Blacklist manager | ✅ | ✅ | ❌ | ❌ |
| PDF reports | ✅ | ✅ | ✅ | ❌ |
| User management | ✅ | ❌ | ❌ | ❌ |
| Audit logs | ✅ | ❌ | ✅ | ❌ |
| Comment on scans | ✅ | ✅ | ✅ | ❌ |

---

## 📧 Email Alerts (Optional)

1. Enable 2FA on your Gmail account
2. Generate an **App Password** at https://myaccount.google.com/apppasswords
3. Set in `.env`:
```
MAIL_USERNAME=your@gmail.com
MAIL_PASSWORD=your-app-password
```

---

## 🗄️ MongoDB Collections

| Collection | Purpose |
|---|---|
| `users` | User accounts, roles, preferences |
| `scans` | All scan records with full results |
| `threats` | Blacklisted indicators |
| `notifications` | In-app bell notifications |
| `reports` | Generated PDF report metadata |
| `audit_logs` | Full compliance audit trail |

---

## 🔧 Environment Variables

| Variable | Description |
|---|---|
| `SECRET_KEY` | Flask secret key |
| `JWT_SECRET_KEY` | JWT signing key |
| `MONGO_URI` | MongoDB connection string |
| `MAIL_USERNAME` | Gmail address for alerts |
| `MAIL_PASSWORD` | Gmail app password |
| `PHISHTANK_API_KEY` | PhishTank free API key (optional) |
| `APP_NAME` | App display name |
| `ORG_NAME` | Your organization name |

---

## 📊 Automated Reports

Weekly reports are auto-generated every Monday at 08:00 UTC.
Monthly reports are auto-generated on the 1st of each month at 08:00 UTC.
All eligible users (Admin, Analyst, Auditor) receive an in-app notification.

---

## 🌍 Supported Languages
English · Français · Kiswahili · Español · العربية

---

## ⚡ Tech Stack (100% Free)

| Layer | Technology |
|---|---|
| Backend | Python 3.11 + Flask 3.0 |
| Database | MongoDB + PyMongo |
| Auth | Flask-JWT-Extended + bcrypt |
| Email | Flask-Mail (Gmail SMTP) |
| PDF | ReportLab |
| Charts | Chart.js 4 + D3.js (via SVG) |
| UI | Bootstrap 5 + Bootstrap Icons |
| Fonts | Rajdhani + Inter + JetBrains Mono |
| Scheduler | APScheduler |
| URL Analysis | requests + whois + dnspython + tldextract |
| File Analysis | PyMuPDF + python-docx + openpyxl |

---

Built with ❤️ — PhishGuard Pro Edition
