# backend_fastapi.py
from fastapi import FastAPI, Request, HTTPException, Form
from fastapi.responses import JSONResponse,RedirectResponse
from fastapi.middleware.cors import CORSMiddleware
from passlib.hash import pbkdf2_sha256
from typing import Optional
import traceback
import sqlite3

def get_db():
    conn = sqlite3.connect("db.sqlite")
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT,
        email TEXT UNIQUE,
        password_hash TEXT
    )
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS enrollments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT,
        course TEXT
    )
    """)
    conn.commit()
    conn.close()

init_db()

app = FastAPI(title="E-learning Platform Backend (No DB) - Safe")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# in-memory lists
users = []
enrollments = []

def safe_response_error(exc: Exception):
    # print traceback to server console for debugging
    print("=== ERROR TRACEBACK ===")
    traceback.print_exc()
    print("=== END TRACEBACK ===")
    # Return minimal info to client (avoid leaking internal details)
    return JSONResponse(status_code=500, content={"status": "error", "detail": "internal server error"})

# --- SIGNUP ---


@app.post("/signup")
async def signup(request: Request):
    try:
        form = await request.form()
        name = form.get("name") or form.get("username")
        email = form.get("email")
        password = form.get("password")

        if not email or not password:
            raise HTTPException(status_code=400, detail="email and password are required")

        hashed = pbkdf2_sha256.hash(password)
        conn = get_db()
        try:
            conn.execute("INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)", (name, email, hashed))
            conn.commit()
        except sqlite3.IntegrityError:
            return JSONResponse(status_code=409, content={"status": "error", "detail": "email already exists"})
        finally:
            conn.close()

        response = RedirectResponse(url="http://127.0.0.1:5500/frontend/login.html", status_code=303)
        return response

    except HTTPException:
        raise
    except Exception as exc:
        return safe_response_error(exc)


# --- LOGIN ---
@app.post("/login")
async def login(request: Request):
    try:
        form = await request.form()
        email = form.get("email")
        password = form.get("password")
        if not email or not password:
            raise HTTPException(status_code=400, detail="email and password are required")
        conn = get_db()
        user = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        conn.close()
        if not user:
            raise HTTPException(status_code=404, detail="user not found")
        ok = pbkdf2_sha256.verify(password, user["password_hash"])
        if ok:
            return JSONResponse({"status": "ok", "message": "Login successful", "user": {"name": user["name"], "email": email}})
        else:
            raise HTTPException(status_code=401, detail="invalid password")
    except HTTPException:
        raise
    except Exception as exc:
        return safe_response_error(exc)


# --- ENROLL ---
@app.post("/enroll")
async def enroll(request: Request):
    try:
        form = await request.form()
        email = form.get("email")
        course = form.get("course") or form.get("course_id")
        if not (email and course):
            raise HTTPException(status_code=400, detail="email and course are required")
        conn = get_db()
        conn.execute("INSERT INTO enrollments (email, course) VALUES (?, ?)", (email, course))
        conn.commit()
        conn.close()
        return JSONResponse({"status": "ok", "message": "Enrollment recorded"})
    except HTTPException:
        raise
    except Exception as exc:
        return safe_response_error(exc)


# Admin
@app.get("/admin/users")
def list_users():
    print(f"[ADMIN] Current users: {users}")
    return {"users": users}

@app.get("/admin/enrollments")
def list_enrollments():
    print(f"[ADMIN] Current enrollments: {enrollments}")
    return {"enrollments": enrollments}
