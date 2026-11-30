# PhishShield

A first‑year CSE Cybersecurity project that classifies URLs (including QR‑code‑derived “quishing”) as phishing or legitimate, using a LightGBM model with SHAP explainability.  The repo includes:

- `data/` – sample dataset and feature engineering code
- `src/` – training pipeline, model artefact, and SHAP explanations
- `app/` – a minimal Streamlit web app for live URL scanning
- `README.md` – this file
- `requirements.txt` – required Python packages

## Quick start

```bash
# 1. Clone / cd into the project
cd PhishShield

# 2. Create a virtual environment (optional but recommended)
python -m venv venv
source venv/bin/activate   # Windows: venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Generate a small synthetic dataset (or replace with your own CSV)
python generate_dataset.py

# 5. Train the model and produce artefacts
python src/train_model.py

# 6. Launch the Streamlit demo
streamlit run app.py
```

## Project structure

```
PhishShield/
├── data/
│   └── urls.csv              # columns: url, label (0=legit,1=phishing), qr_source
├── notebooks/
│   └── exploratory_analysis.ipynb
├── src/
│   └── train_model.py        # trains LightGBM, saves model.pkl + shap plot
├── app/
│   └── app.py               # Streamlit UI
├── requirements.txt
└── README.md
```

## Why this stands out

- **Quishing focus** – includes a `qr_source` feature that captures the platform (Instagram, Twitter, etc.) where the QR code was found.
- **URL expansion** – automatically resolves shorteners (bit.ly, tinyurl) before classification.
- **Explainable AI** – SHAP waterfall chart per prediction, showing which features drove the decision.
- **Deployable demo** – a one‑command Streamlit app that any reviewer can run in a browser.
- **Ethical disclaimer** – a short `ethics.txt` note about responsible use.
```
