# Phishing Website Detection System

A Flask demonstration that extracts URL-structure features and classifies a URL with a scikit-learn Random Forest. Optional signals can inspect pasted HTML and perform limited TLS/RDAP checks.

## What it does

- Accepts an HTTP or HTTPS URL (the scheme may be omitted).
- Extracts URL length, hostname structure, IP address usage, HTTPS, port, query, punycode, and suspicious-word signals.
- Displays a model prediction, an uncalibrated phishing risk estimate, and observable URL indicators.
- Optionally analyzes pasted HTML for forms, password inputs, external links/resources, inline handlers, and selected JavaScript patterns. Pasted scripts are never executed.
- Offers an explicit opt-in for TLS certificate verification and public RDAP registration-date lookup.
- Provides a training script that prints holdout accuracy, a confusion matrix, and a classification report.

**Safety and scope:** By default, the app parses the URL locally and makes no network requests. Pasted HTML is analyzed as inert text and is never executed. Local development enables optional TLS/RDAP checks; when enabled, the app blocks non-public IPs, verifies TLS on port 443 without downloading the page, and sends the registrable domain to public IANA/RDAP services. RDAP lookup may disclose the domain being checked; use only with permission. Network checks do not change the ML score. The hosted Render demo disables live network checks to avoid exposing a public network-probing service. The included CSV is a tiny illustrative sample, not a representative phishing dataset. Its evaluation metrics must not be used to claim real-world performance. A low score does not mean a site is safe.

## Setup

Use Python 3.10 or later:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Train the demo model, then start the app:

```powershell
python train_model.py
python app.py
```

Open `http://127.0.0.1:5000` in a browser. The model file is included in the repository and can be regenerated from the CSV.

## Deploy the public web demo

This project uses Flask and a Python model, so GitHub Pages cannot run it directly. The repository includes a Render Blueprint for a live Flask service:

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/patheditor-shekhar/phishing-website-detection)

1. Select **Deploy to Render** and sign in to Render.
2. Review and approve the `phantom-trace` web service.
3. Wait for the build and deploy to finish; Render will provide a public `onrender.com` URL.
4. Add that URL to the repository's **About** website field so visitors can open and try the demo.

The Blueprint uses Render's free web-service plan, trains the model during the build, and starts the app with Gunicorn. Free services spin down after 15 minutes without traffic, so the first visit after idle may take about a minute. Live TLS/RDAP checks are disabled on this public deployment; URL scoring and pasted-HTML analysis remain available. Do not submit private URLs or sensitive HTML to a public demo. The Render service uses manual deploys by default so a repository push does not unexpectedly redeploy every user's service.

## Use a better dataset

For meaningful evaluation, replace or extend `data\sample_urls.csv` with a large, current, deduplicated and independently labeled dataset. Keep the two-column CSV schema (`url,label`) and use only `legitimate` or `phishing` labels. Avoid training and testing on duplicate or near-duplicate domains; split by domain or time to reduce leakage. Run:

```powershell
python train_model.py --data data\your_urls.csv --model models\phishing_model.joblib
```

The printed holdout metrics use a random row split and should be treated as a basic demo only. For a credible evaluation, build a domain/time-separated test set and report precision, recall, F1, and the confusion matrix.

## Tests

```powershell
python -m unittest discover -s tests -v
```

## Project structure

- `phishing_detector.py` — URL validation, feature extraction, prediction, pasted-HTML analysis, and opt-in TLS/RDAP helpers.
- `train_model.py` — CSV loading, model training, holdout metrics, and model export.
- `app.py`, `templates\index.html` — local web interface.
- `render.yaml` — Render web-service Blueprint for public deployment.
- `data\sample_urls.csv` — small, explicitly illustrative training sample.
- `tests\test_phishing_detector.py` — feature extraction tests.
