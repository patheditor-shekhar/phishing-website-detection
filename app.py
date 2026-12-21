from pathlib import Path

import joblib
from flask import Flask, render_template, request
from werkzeug.exceptions import RequestEntityTooLarge

from phishing_detector import MAX_HTML_LENGTH, analyze_submission


ROOT = Path(__file__).resolve().parent
MODEL_PATH = ROOT / "models" / "phishing_model.joblib"


def create_app(model_path=MODEL_PATH):
    model_path = Path(model_path)
    if not model_path.is_file():
        raise FileNotFoundError(
            f"Model not found at {model_path}. Run 'python train_model.py' first."
        )

    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 256 * 1024
    model = joblib.load(model_path)

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.post("/check")
    def check_url():
        url = request.form.get("url", "")
        html = request.form.get("page_html", "")
        network_checks = request.form.get("network_checks") == "on"
        try:
            result = analyze_submission(model, url, html, network_checks)
        except ValueError as exc:
            return render_template(
                "index.html",
                error=str(exc),
                submitted_url=url,
                submitted_html=html,
                network_checks=network_checks,
                max_html_length=MAX_HTML_LENGTH,
            ), 400
        return render_template(
            "index.html",
            result=result,
            submitted_url=url,
            submitted_html=html,
            network_checks=network_checks,
            max_html_length=MAX_HTML_LENGTH,
        )

    @app.errorhandler(RequestEntityTooLarge)
    def request_too_large(_error):
        return render_template(
            "index.html",
            error="The submitted form is too large. Keep pasted HTML under 200,000 characters.",
            max_html_length=MAX_HTML_LENGTH,
        ), 413

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5000, debug=False)
