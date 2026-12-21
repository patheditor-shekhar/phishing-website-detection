# Phishing Website Detection System

A Flask demonstration that extracts URL-structure features and classifies a URL with a scikit-learn Random Forest. Optional signals can inspect pasted HTML and perform limited TLS/RDAP checks.

## What it does

- Accepts an HTTP or HTTPS URL (the scheme may be omitted).
- Extracts URL length, hostname structure, IP address usage, HTTPS, port, query, punycode, and suspicious-word signals.
- Displays a model prediction, an uncalibrated phishing risk estimate, and observable URL indicators.
- Optionally analyzes pasted HTML for forms, password inputs, external links/resources, inline handlers, and selected JavaScript patterns. Pasted scripts are never executed.
- Offers an explicit opt-in for TLS certificate verification and public RDAP registration-date lookup.
- Provides a training script that prints holdout accuracy, a confusion matrix, and a classification report.

**Safety and scope:** By default, the app parses the URL locally and makes no network requests. Pasted HTML is analyzed as inert text and is never executed. If the user opts in, the app resolves the host, blocks non-public IP addresses, verifies TLS on port 443 without downloading the page, and sends the registrable domain to the public IANA RDAP bootstrap and authoritative RDAP service to retrieve registration data. RDAP lookup may disclose the domain being checked to those public services; use only with permission. Network checks do not change the ML score. The included CSV is a tiny illustrative sample, not a representative phishing dataset. Its evaluation metrics must not be used to claim real-world performance. A low score does not mean a site is safe.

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

Open `http://127.0.0.1:5000` in a browser. The generated `models\phishing_model.joblib` is ignored by Git and can be recreated from the CSV.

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
- `data\sample_urls.csv` — small, explicitly illustrative training sample.
- `tests\test_phishing_detector.py` — feature extraction tests.
