# Login & Signup API

A REST API for user sign-up and login, built with FastAPI and SQLite.
Passwords are hashed with bcrypt, and login returns a JWT token that unlocks a protected endpoint.

This is Project 19 of my 50 Python projects.

## Features

- Sign up with email and password
- Login with email and password
- Protected `/me` endpoint (needs a valid token)
- Input validation with Pydantic
- Automated tests with pytest

## Tech stack

- Python
- FastAPI + Uvicorn
- SQLite (`sqlite3`)
- bcrypt (password hashing)
- PyJWT (tokens)
- Pydantic (validation)
- pytest

## Security

- Passwords are **never** stored as plain text. Only the bcrypt hash is saved.
- Wrong email and wrong password give the **same** error (`Invalid credentials`), so attackers can't find out which emails exist.
- Emails are cleaned (stripped, lowercase) and must be unique.
- Passwords must be 8 to 72 bytes (bcrypt limit).
- Tokens expire after 30 minutes.
- The secret key comes from an environment variable, not from the code.
- Responses never contain the password or the hash.

## Setup

1. Clone the repo and open it in PyCharm.
2. Create a virtual environment and install the packages:
   ```
   pip install -r requirements.txt
   ```
3. Set the `SECRET_KEY` environment variable.
   In PyCharm: **Run → Edit Configurations → Environment variables**, then add:
   ```
   SECRET_KEY=your-long-random-secret
   ```
   To make a good key, run:
   ```
   python -c "import secrets; print(secrets.token_hex(32))"
   ```

## Run

Run `Login_&_Signup.py` in PyCharm, or in the terminal:

```
python "Login_&_Signup.py"
```

The API runs at http://127.0.0.1:8000.
Interactive docs: http://127.0.0.1:8000/docs

## Endpoints

| Method | Path | Description | Success |
|---|---|---|---|
| POST | `/signup` | Create a new user | 201 |
| POST | `/login` | Get an access token | 200 |
| GET | `/me` | Get the current user (needs token) | 200 |

### Sign up

Request:
```json
{
  "email": "user@example.com",
  "password": "Password123"
}
```

Response (201):
```json
{
  "id": 1,
  "email": "user@example.com"
}
```

### Login

Request: same body as sign-up.

Response (200):
```json
{
  "access_token": "<token>",
  "token_type": "bearer"
}
```

### Current user

Send the token in the header:
```
Authorization: Bearer <token>
```

Response (200):
```json
{
  "id": 1,
  "email": "user@example.com"
}
```

### Error codes

| Code | Meaning |
|---|---|
| 401 | Wrong credentials, or missing/invalid/expired token |
| 409 | Email already registered |
| 422 | Invalid input (bad email, password too short or too long) |

## Tests

Run from the project folder:

```
python -m pytest
```

The tests use a temporary database, so your real `users.db` is never touched.

## Project structure

```
19_Login_&_Signup/
├── Login_&_Signup.py
├── test_main.py
├── requirements.txt
├── README.md
└── .gitignore
```
