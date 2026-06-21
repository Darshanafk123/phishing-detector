# 🛡️ PhishGuard — AI-Powered Phishing Email Detector

A full-stack cybersecurity tool that detects phishing emails using NLP, heuristic analysis, and machine learning techniques.

![Python](https://img.shields.io/badge/Python-3.10+-blue)
![Flask](https://img.shields.io/badge/Flask-3.0-lightgrey)
![React](https://img.shields.io/badge/React-18-61dafb)
![License](https://img.shields.io/badge/License-MIT-green)

---

## 🚀 Features

- **Email Scanner** — Paste any email and get an instant risk score (0–100%)
- **URL Analyzer** — Check if a link is suspicious before clicking
- **Sender Reputation** — Detects lookalike domains impersonating trusted brands
- **NLP Keyword Detection** — Flags phishing language like "urgent", "verify now", "account suspended"
- **Dashboard** — Live stats and full scan history
- **REST API** — Flask backend that can be integrated into any system

---

## 🧠 How It Works

Each email is scored across 4 detection modules:

| Module | Max Score | What it checks |
|---|---|---|
| Keyword NLP | 40 | Phishing phrases, urgency language, credential requests |
| URL Analysis | 30 | Suspicious TLDs, lookalike domains, IP-based URLs, shorteners |
| Sender Reputation | 30 | Domain spoofing, suspicious TLDs, hyphenated domains |
| Structure | 20 | ALL CAPS subject, generic greetings, personal info requests |

Final score → **SAFE** (0–39) / **SUSPICIOUS** (40–69) / **PHISHING** (70–100)

---

## 🗂️ Project Structure

```
phishing-detector/
├── backend/
│   ├── app.py          # Flask REST API
│   ├── analyzer.py     # Core phishing detection engine
│   └── requirements.txt
├── frontend/
│   └── src/
│       └── App.jsx     # React dashboard
├── start.bat           # One-click startup script
└── README.md
```

---

## ⚙️ Setup & Installation

### Prerequisites
- Python 3.10+
- Node.js 18+
- Git

### Backend

```bash
cd backend
python -m venv venv
venv\Scripts\activate        # Windows
pip install -r requirements.txt
python -c "import nltk; nltk.download('punkt'); nltk.download('stopwords')"
python app.py
```

Backend runs on `http://localhost:5000`

### Frontend

```bash
cd frontend
npm install
npm run dev
```

Frontend runs on `http://localhost:5173`

### One-click Start (Windows)
Double-click `start.bat` to launch both servers at once.

---

## 🔌 API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| POST | `/api/analyze` | Analyze an email |
| POST | `/api/analyze-url` | Analyze a single URL |
| GET | `/api/stats` | Get scan statistics |
| GET | `/api/history` | Get recent scan history |

### Example Request
```bash
POST /api/analyze
{
  "subject": "URGENT! Verify your account",
  "body": "Your account has been suspended. Click here: http://paypal-login.xyz",
  "sender": "support@paypal-security.xyz"
}
```

### Example Response
```json
{
  "risk_score": 92,
  "classification": "PHISHING",
  "reasons": [
    "Phishing keyword: \"urgent\"",
    "Lookalike domain mimicking paypal.com",
    "Sender domain impersonates paypal.com",
    "Urgent language in subject line"
  ],
  "urls_found": ["http://paypal-login.xyz"]
}
```

---

## 🛠️ Tech Stack

| Layer | Technology |
|---|---|
| Frontend | React 18, Vite |
| Backend | Python, Flask, Flask-CORS |
| NLP | NLTK |
| ML | scikit-learn |
| URL Parsing | tldextract, urllib |
| Data | pandas, numpy |

---

## 🗺️ Roadmap

- [ ] BERT/transformer model for deeper NLP
- [ ] Train on Kaggle phishing dataset
- [ ] PostgreSQL for persistent storage
- [ ] User authentication
- [ ] Gmail IMAP integration
- [ ] Chrome extension
- [ ] Live deployment (Render + Vercel)

---

## 👤 Author

**Darshan Sanjay**  
[GitHub](https://github.com/YOUR_USERNAME)

---

## 📄 License

MIT License — free to use and modify.
