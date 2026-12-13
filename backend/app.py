"""
MFBAS Flask API Gateway Application
- Locked CORS to FRONTEND_URL (and localhost/127.0.0.1 dev alias) with credentials=True
- Global Exception handler ensuring JSON + CORS headers are ALWAYS returned even in debug mode
- Security response headers, structured JSON logging, and Flask-Limiter
"""
import json
import logging
import os
import threading

from flask import Flask, jsonify
from flask_cors import CORS
from werkzeug.exceptions import HTTPException

from config import Config
from extensions import limiter
from middleware.auth_required import public_route, register_central_security_guard
from routes.accounts import accounts_bp
from routes.analytics import analytics_bp
from routes.auth import auth_bp
from routes.dashboard import dashboard_bp
from routes.lockdown import lockdown_bp
from routes.otp import otp_bp
from routes.profile import profile_bp
from routes.recovery import recovery_bp
from routes.vault import vault_bp
from services.notify import warm_mail_workers
from services.supabase_client import classify_supabase_error, warm_supabase_clients


class JsonLogFormatter(logging.Formatter):
    def format(self, record):
        payload = {
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        return json.dumps(payload)


def create_app() -> Flask:
    app = Flask(__name__)
    app.config["JSON_SORT_KEYS"] = False
    # Allow batch multipart Vault imports up to VAULT_MAX_REQUEST_BYTES (avatar keeps strict 5 MB check)
    app.config["MAX_CONTENT_LENGTH"] = Config.VAULT_MAX_REQUEST_BYTES
    # Never let unhandled route errors bypass JSON/CORS @app.errorhandler(Exception)
    app.config["PROPAGATE_EXCEPTIONS"] = False

    handler = logging.StreamHandler()
    handler.setFormatter(JsonLogFormatter())
    app.logger.handlers = [handler]
    app.logger.setLevel(logging.INFO)
    mfbas_logger = logging.getLogger("mfbas")
    mfbas_logger.handlers = [handler]
    mfbas_logger.setLevel(logging.INFO)
    mfbas_logger.propagate = False

    allowed_origins = sorted(
        {
            Config.FRONTEND_URL,
            Config.FRONTEND_URL.replace("localhost", "127.0.0.1"),
            Config.FRONTEND_URL.replace("127.0.0.1", "localhost"),
            Config.FRONTEND_URL.replace("localhost", "[::1]"),
        }
    )

    CORS(
        app,
        origins=allowed_origins,
        supports_credentials=True,
        allow_headers=["Content-Type", "X-CSRF-Token", "X-Device-Class"],
        expose_headers=["Content-Disposition"],
        # Include PATCH so /api/profile edits succeed cleanly across browsers
        methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    )

    limiter.init_app(app)
    # Central deny-by-default session/lockdown/session_version guard across all non-public routes
    register_central_security_guard(app)

    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(otp_bp)
    app.register_blueprint(profile_bp)
    app.register_blueprint(analytics_bp)
    app.register_blueprint(lockdown_bp)
    app.register_blueprint(accounts_bp)
    app.register_blueprint(recovery_bp)
    app.register_blueprint(vault_bp)

    @app.after_request
    def apply_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        if Config.COOKIE_SECURE:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response

    @app.errorhandler(413)
    def handle_payload_too_large(_err):
        return jsonify({"code": "TOO_LARGE", "message": "Uploaded payload exceeds maximum request size limit."}), 413

    @app.errorhandler(429)
    def handle_rate_limit(_err):
        return jsonify({"code": "RATE_LIMITED", "message": "Too many requests. Please slow down."}), 429

    @app.errorhandler(404)
    def handle_not_found(_err):
        return jsonify({"code": "NOT_FOUND", "message": "Endpoint not found."}), 404

    @app.errorhandler(Exception)
    def handle_unexpected_error(err):
        if isinstance(err, HTTPException):
            return jsonify({"code": "HTTP_ERROR", "message": err.description}), err.code

        app.logger.error(f"unhandled_api_error: {type(err).__name__}")
        status, code, message = classify_supabase_error(
            err, default_code="INTERNAL_ERROR", default_message="Unexpected server error."
        )
        return jsonify({"code": code, "message": message}), status

    @app.get("/api/health")
    @public_route("Public health probe")
    def health():
        return jsonify({"status": "ok", "service": "mfbas-api"}), 200

    # Warm Supabase clients & SMTP worker connections once at startup without delaying tests
    if os.getenv("PYTEST_CURRENT_TEST") is None and not app.config.get("TESTING"):
        def _startup_warmup():
            warm_supabase_clients()
            warm_mail_workers()

        threading.Thread(target=_startup_warmup, daemon=True, name="mfbas-warmup").start()

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001, debug=Config.DEBUG)
