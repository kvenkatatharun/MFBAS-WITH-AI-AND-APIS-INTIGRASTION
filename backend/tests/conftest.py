"""Pytest fixtures configuring deterministic test secrets and Flask test client."""
import base64
import os
import sys
from pathlib import Path

import pytest

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from config import Config  # noqa: E402
from app import create_app  # noqa: E402


@pytest.fixture
def app_client(monkeypatch):
    monkeypatch.setattr(Config, "JWT_SECRET", "pytest-jwt-secret-key-at-least-32-chars")
    monkeypatch.setattr(
        Config,
        "KEYSTROKE_ENC_KEY",
        base64.b64encode(os.urandom(32)).decode("ascii"),
    )
    app = create_app()
    app.config["TESTING"] = True
    with app.test_client() as client:
        yield client
