"""
MFBAS Flask API Gateway Application
- Locked CORS to FRONTEND_URL (and localhost/127.0.0.1 dev alias) with credentials=True
- Global Exception handler ensuring JSON + CORS headers are ALWAYS returned even in debug mode
- Security response headers, structured JSON logging, and Flask-Limiter
"""
import json
import logging

from flask import Flask, jsonify
from flask_cors import CORS
from werkzeug.exceptions import HTTPException

from config import Config
from extensions import limiter
from routes.auth import auth_bp
from routes.dashboard import dashboard_bp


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
    app.config["MAX_CONTENT_LENGTH"] = 256 * 1024
    # Never let unhandled route errors bypass JSON/CORS @app.errorhandler(Exception)
    app.config["PROPAGATE_EXCEPTIONS"] = False

    handler = logging.StreamHandler()
    handler.setFormatter(JsonLogFormatter())
    app.logger.handlers = [handler]
    app.logger.setLevel(logging.INFO)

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
        allow_headers=["Content-Type", "X-CSRF-Token"],
        methods=["GET", "POST", "DELETE", "OPTIONS"],
    )

    limiter.init_app(app)

    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)

    @app.after_request
    def apply_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        if Config.COOKIE_SECURE:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response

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

        err_str = str(err)
        app.logger.error(f"unhandled_api_error: {type(err).__name__}")
        if "PGRST205" in err_str or "Could not find the table" in err_str:
            return (
                jsonify(
                    {
                        "code": "SCHEMA_NOT_READY",
                        "message": "Supabase database tables are not created yet. Run backend/supabase_migration.sql in your Supabase SQL Editor.",
                    }
                ),
                503,
            )

        return jsonify({"code": "INTERNAL_ERROR", "message": "Unexpected server error."}), 500

    @app.get("/api/health")
    def health():
        return jsonify({"status": "ok", "service": "mfbas-api"}), 200

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001, debug=Config.DEBUG)
