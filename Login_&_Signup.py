import sqlite3
import bcrypt
import uvicorn
import os
import jwt

from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi import FastAPI, Depends, HTTPException
from pydantic import BaseModel, EmailStr, Field, field_validator
from datetime import datetime, timedelta, timezone

DB_NAME = "users.db"
app = FastAPI()
SECRET_KEY = os.environ["SECRET_KEY"]
ALGORITHM = "HS256"

security = HTTPBearer(auto_error = False)


# ---------- Models ----------
class SignupRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length = 8, max_length = 72)

    @field_validator("password")
    @classmethod
    def password_max_72_bytes(cls, value):
        if len(value.encode()) > 72:
            raise ValueError("Password too long")
        return value


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class UserResponse(BaseModel):
    id: int
    email: EmailStr


# ---------- Database ----------
def get_connection():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_connection()

    conn.execute('''CREATE TABLE IF NOT EXISTS users (
    id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP)
    ''')

    conn.commit()
    conn.close()


# ---------- Password helpers ----------
def hash_password(password: str) -> str:
    password_bytes = password.encode()
    password_hash = bcrypt.hashpw(password_bytes, bcrypt.gensalt())
    return password_hash.decode()


def verify_password(password: str, password_hash: str) -> bool:
    if len(password.encode()) > 72:
        return False

    return bcrypt.checkpw(password.encode(), password_hash.encode())


# ---------- Token helper ----------
def create_token(user_id: int) -> str:
    payload = {
        "sub": str(user_id),
        "exp": datetime.now(timezone.utc) + timedelta(minutes = 30)
    }

    return jwt.encode(payload, SECRET_KEY, algorithm = ALGORITHM)


# ---------- Endpoints ----------
@app.post("/signup", response_model = UserResponse, status_code = 201)
def signup(data: SignupRequest):
    email = data.email.strip().lower()

    conn = get_connection()

    user = conn.execute(
        "SELECT * FROM users WHERE email = ?",
        (email,)
    ).fetchone()

    if user is not None:
        conn.close()
        raise HTTPException(status_code=409, detail="Email already registered")

    password_hash = hash_password(data.password)

    try:
        cursor = conn.execute(
            "INSERT INTO users (email, password_hash) VALUES (?, ?)",
            (email, password_hash)
        )
        conn.commit()
        user_id = cursor.lastrowid
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="Email already registered")
    finally:
        conn.close()

    return {"id": user_id, "email": email}


@app.post("/login")
def login(data: LoginRequest):
    email = data.email.strip().lower()

    conn = get_connection()

    user = conn.execute(
        "SELECT * FROM users WHERE email = ?",
        (email,)
    ).fetchone()

    conn.close()

    if user is None or not verify_password(data.password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    token = create_token(user["id"])

    return {
        "access_token": token,
        "token_type": "bearer"
    }


@app.get("/me", response_model=UserResponse)
def get_me(
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    if credentials is None:
        raise HTTPException(status_code=401, detail="Token required")

    try:
        payload = jwt.decode(
            credentials.credentials,
            SECRET_KEY,
            algorithms=[ALGORITHM],
            options={"require": ["sub", "exp"]}
        )

        user_id = int(payload["sub"])

    except (jwt.InvalidTokenError, ValueError, TypeError):
        raise HTTPException(status_code=401, detail="Invalid token")

    conn = get_connection()

    user = conn.execute(
        "SELECT id, email FROM users WHERE id = ?",
        (user_id,)
    ).fetchone()

    conn.close()

    if user is None:
        raise HTTPException(status_code=401, detail="Invalid token")

    return {"id": user["id"], "email": user["email"]}


# ---------- Run application ----------
if __name__ == "__main__":
    init_db()
    uvicorn.run(app)