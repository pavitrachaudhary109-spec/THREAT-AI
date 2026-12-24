# THREAT-AI

A **local FastAPI scam and phishing message detector** combining a `scikit-learn` text classifier (`TF-IDF` + `LogisticRegression`) with keyword-based threat categorization and URL heuristic checks — plus a built-in web interface.

---

## Features

- **ML Scam Classification:** Loads a local `scam_model.joblib` pipeline (1–2 gram TF-IDF + Logistic Regression) to estimate scam probability.
- **Threat Category Detection:** Flags common categories including Banking Scam, Phishing, OTP Scam, Prize/Lottery Scam, Investment Scam, Job Scam, Delivery Scam, and Refund Scam.
- **URL Heuristic Inspection:** Checks for `@` redirects, IP-literal hosts, suspicious keywords, deeply nested subdomains, percent-encoding, non-standard ports, and punycode (`xn--`) domains.
- **Risk Levels & Recommendations:** Returns `LOW`, `MEDIUM`, or `HIGH` risk with practical safety guidance.
- **Local Web UI & REST API:** Powered by FastAPI (`/`, `/health`, `/analyze`).

## Project Structure

```text
THREAT-AI/
├── app.py              # FastAPI server (/, /health, /analyze)
├── detector.py         # ML inference, threat categories & URL checks
├── train_model.py      # Trains TF-IDF + LogisticRegression pipeline
├── evaluate_model.py   # Evaluates model accuracy, precision, recall & F1
├── test_ai.py          # Quick local inference check
├── scam_model.joblib   # Saved scikit-learn pipeline
├── web.html            # Single-file web UI served at /
├── requirements.txt    # Python dependencies
└── .gitignore          # Excludes Python cache & virtual environments
```

## Getting Started

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Run the API & Web UI
```bash
uvicorn app:app --reload
```
Open `http://127.0.0.1:8000` in your browser, or test the API directly:
```bash
curl -X POST http://127.0.0.1:8000/analyze \
  -H "Content-Type: application/json" \
  -d '{"message": "Urgent! Verify your bank OTP immediately to avoid suspension."}'
```

### 3. Training & Evaluation
`train_model.py` and `evaluate_model.py` expect a CSV file at `data/examples.csv` with `text` and `label` columns (not bundled in this repository). Once provided:
```bash
python train_model.py
python evaluate_model.py
```

## Notes

- Compiled `.pyc` cache files have been removed from version control and ignored via `.gitignore`.
- Intended for educational and defensive awareness purposes.

## Author

**Pavitra Chaudhary** — [GitHub](https://github.com/pavitrachaudhary109-spec)
