"""PrivShare Flask application factory and WSGI entrypoint."""

import logging
import os
from flask import Flask, jsonify, redirect, render_template, request, url_for
from flask_wtf.csrf import CSRFError, CSRFProtect

from admin import admin_bp
from auth import auth_bp
from config import DevelopmentConfig, ProductionConfig, TestingConfig
from documents import documents_bp
from encryption.cpabe_service import get_cpabe_service
from models.database import close_db, init_db
from security.decorators import get_current_user
from security.headers import register_security_headers

csrf = CSRFProtect()


def _select_config(config_name: str | None = None):
    env = (config_name or os.environ.get("FLASK_ENV") or os.environ.get("PRIVSHARE_ENV") or "development").lower()
    if env == "production":
        return ProductionConfig
    if env == "testing":
        return TestingConfig
    return DevelopmentConfig


def create_app(config_object=None, config_overrides: dict | None = None) -> Flask:
    """Create and configure the PrivShare Flask application."""
    app = Flask(__name__)

    cfg = config_object or _select_config()
    app.config.from_object(cfg)
    if config_overrides:
        app.config.update(config_overrides)

    if not app.config.get("SECRET_KEY"):
        raise RuntimeError(
            "PRIVSHARE_SECRET_KEY is not configured. Set it in the environment before starting PrivShare."
        )

    log_level = getattr(logging, str(app.config.get("LOG_LEVEL", "INFO")).upper(), logging.INFO)
    logging.basicConfig(
        level=log_level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    for folder in (app.config["ENCRYPTED_FOLDER"], app.config["KEY_FOLDER"]):
        os.makedirs(folder, mode=0o700, exist_ok=True)
        try:
            os.chmod(folder, 0o700)
        except OSError:
            pass

    init_db(app.config["DATABASE_PATH"])
    get_cpabe_service(
        key_folder=app.config["KEY_FOLDER"],
        pairing_group=app.config["PAIRING_GROUP"],
    )

    csrf.init_app(app)
    register_security_headers(app)
    app.teardown_appcontext(close_db)

    app.register_blueprint(auth_bp)
    app.register_blueprint(documents_bp)
    app.register_blueprint(admin_bp)

    @app.route("/")
    def home():
        if get_current_user():
            return redirect(url_for("documents.dashboard"))
        return render_template("index.html")

    @app.route("/health")
    def health():
        return jsonify({"status": "ok"}), 200

    @app.errorhandler(CSRFError)
    def handle_csrf_error(_exc):
        if request.path.startswith("/api/"):
            return jsonify({"error": "CSRF validation failed."}), 400
        return (
            render_template(
                "error.html",
                code=400,
                title="Security Token Invalid",
                message="Your form session expired or failed CSRF verification. Please refresh and try again.",
            ),
            400,
        )

    @app.errorhandler(404)
    def handle_404(_exc):
        return (
            render_template(
                "error.html",
                code=404,
                title="Page Not Found",
                message="The page or resource you requested could not be found.",
            ),
            404,
        )

    @app.errorhandler(413)
    def handle_413(_exc):
        max_mb = int(app.config.get("MAX_UPLOAD_SIZE", 16 * 1024 * 1024)) // (1024 * 1024)
        return (
            render_template(
                "error.html",
                code=413,
                title="File Too Large",
                message=f"Uploaded payload exceeds the maximum allowed size ({max_mb} MB).",
            ),
            413,
        )

    @app.errorhandler(500)
    def handle_500(_exc):
        app.logger.exception("Unhandled server error")
        return (
            render_template(
                "error.html",
                code=500,
                title="Internal Server Error",
                message="An unexpected error occurred while processing your request safely.",
            ),
            500,
        )

    return app


app = create_app()

if __name__ == "__main__":
    app.run(debug=False, host="127.0.0.1", port=int(os.environ.get("PORT", 5000)))
