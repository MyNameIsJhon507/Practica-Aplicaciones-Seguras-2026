import logging
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_health():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_security_headers():
    response = client.get("/health")
    assert response.headers["Content-Security-Policy"] == "default-src 'self'"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Strict-Transport-Security"] == "max-age=31536000"


def test_docs():
    response = client.get("/docs")
    assert response.status_code == 200
    assert "https://cdn.jsdelivr.net" in response.headers["Content-Security-Policy"]


def test_login_fallido(caplog):
    with caplog.at_level(logging.WARNING, logger="seguridad"):
        response = client.post(
            "/login",
            json={"usuario": "prueba", "password": "dato-ficticio"}
        )

    assert response.status_code == 401
    assert "login_fallido" in caplog.text
    assert "dato-ficticio" not in caplog.text
def test_redireccion_inicio():
    response = client.get("/", follow_redirects=False)
    assert response.status_code == 307
    assert response.headers["location"] == "/docs"