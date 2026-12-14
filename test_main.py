import os
import pytest
import jwt
from datetime import datetime, timedelta, timezone

os.environ["SECRET_KEY"] = "test-secret-key-for-testing-only-123456"

import importlib.util
from pathlib import Path

file_path = Path(__file__).parent / "Login_&_Signup.py"

spec = importlib.util.spec_from_file_location("main", file_path)
main = importlib.util.module_from_spec(spec)
spec.loader.exec_module(main)
from fastapi.testclient import TestClient


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB_NAME", str(tmp_path / "test.db"))
    main.init_db()
    return TestClient(main.app)


def test_signup(client):
    response = client.post("/signup", json={
        "email": "test@example.com",
        "password": "Password123"
    })

    assert response.status_code == 201
    assert response.json()["email"] == "test@example.com"
    assert "password_hash" not in response.json()


def test_duplicate_signup(client):
    data = {
        "email": "test@example.com",
        "password": "Password123"
    }

    client.post("/signup", json=data)
    response = client.post("/signup", json=data)

    assert response.status_code == 409


def test_invalid_email(client):
    response = client.post("/signup", json={
        "email": "invalid-email",
        "password": "Password123"
    })

    assert response.status_code == 422


def test_short_password(client):
    response = client.post("/signup", json={
        "email": "test@example.com",
        "password": "123"
    })

    assert response.status_code == 422


def test_login(client):
    data = {
        "email": "test@example.com",
        "password": "Password123"
    }

    client.post("/signup", json=data)
    response = client.post("/login", json=data)

    assert response.status_code == 200
    assert "access_token" in response.json()


def test_wrong_password(client):
    client.post("/signup", json={
        "email": "test@example.com",
        "password": "Password123"
    })

    response = client.post("/login", json={
        "email": "test@example.com",
        "password": "WrongPassword"
    })

    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid credentials"


def test_unknown_email(client):
    response = client.post("/login", json={
        "email": "unknown@example.com",
        "password": "Password123"
    })

    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid credentials"


def test_me_with_token(client):
    data = {
        "email": "test@example.com",
        "password": "Password123"
    }

    client.post("/signup", json=data)

    login_response = client.post("/login", json=data)
    token = login_response.json()["access_token"]

    response = client.get("/me", headers={
        "Authorization": f"Bearer {token}"
    })

    assert response.status_code == 200
    assert response.json()["email"] == "test@example.com"


def test_me_without_token(client):
    response = client.get("/me")

    assert response.status_code == 401


def test_me_with_invalid_token(client):
    response = client.get("/me", headers={
        "Authorization": "Bearer invalid-token"
    })

    assert response.status_code == 401


# ---------- New tests ----------
def test_password_too_long_in_bytes(client):
    response = client.post("/signup", json={
        "email": "test@example.com",
        "password": "é" * 50   # 50 characters, 100 bytes
    })

    assert response.status_code == 422


def test_login_long_password(client):
    # the user must EXIST, otherwise bcrypt is never reached
    client.post("/signup", json={
        "email": "test@example.com",
        "password": "Password123"
    })

    response = client.post("/login", json={
        "email": "test@example.com",
        "password": "é" * 50   # 100 bytes
    })

    assert response.status_code == 401


def test_password_is_hashed(client):
    client.post("/signup", json={
        "email": "test@example.com",
        "password": "Password123"
    })

    conn = main.get_connection()
    row = conn.execute("SELECT password_hash FROM users").fetchone()
    conn.close()

    assert row["password_hash"] != "Password123"
    assert row["password_hash"].startswith("$2")


def test_login_email_case(client):
    client.post("/signup", json={
        "email": "Test@Example.com",
        "password": "Password123"
    })

    response = client.post("/login", json={
        "email": "test@example.com",
        "password": "Password123"
    })

    assert response.status_code == 200


def test_me_expired_token(client):
    token = jwt.encode(
        {"sub": "1", "exp": datetime.now(timezone.utc) - timedelta(minutes = 1)},
        main.SECRET_KEY,
        algorithm = main.ALGORITHM
    )

    response = client.get("/me", headers={
        "Authorization": f"Bearer {token}"
    })

    assert response.status_code == 401