import os
import jwt
import certifi
import datetime
from functools import wraps
from flask import (
    Flask, redirect, render_template, request,
    url_for, session, jsonify, flash
)
from flask_bcrypt import Bcrypt
from pymongo import MongoClient
from pymongo.errors import ConnectionFailure, OperationFailure, ServerSelectionTimeoutError
from bson import ObjectId

# ─── Config ────────────────────────────────────────────────────────────────────
MONGO_URI  = os.environ.get("MONGO_URI",  "mongodb://localhost:27017/")
DB_NAME    = os.environ.get("MONGO_DB",   "skillrank_db")
SECRET_KEY = os.environ.get("SECRET_KEY", "skillrank-super-secret-change-in-prod")
JWT_SECRET = os.environ.get("JWT_SECRET", "skillrank-jwt-secret-change-in-prod")

# ─── App setup ─────────────────────────────────────────────────────────────────
app = Flask(__name__)
app.secret_key = SECRET_KEY
bcrypt = Bcrypt(app)


# ─── MongoDB ───────────────────────────────────────────────────────────────────
def create_mongo_client():
    options = {"serverSelectionTimeoutMS": 5000}
    if MONGO_URI.startswith("mongodb+srv://"):
        options["tlsCAFile"] = certifi.where()
    return MongoClient(MONGO_URI, **options)

client = create_mongo_client()
db     = client[DB_NAME]
users  = db["users"]


# ─── Helpers ───────────────────────────────────────────────────────────────────
def dicebear_url(seed: str) -> str:
    """Generate a DiceBear avataaars URL for a given seed (email)."""
    safe = seed.replace("@", "").replace(".", "")
    return f"https://api.dicebear.com/7.x/avataaars/svg?seed={safe}&backgroundColor=b6e3f4,c0aede,d1d4f9"


def user_to_dict(u) -> dict:
    """Serialize a MongoDB user document to a safe dict."""
    return {
        "id":         str(u["_id"]),
        "name":       u.get("name", ""),
        "email":      u.get("email", ""),
        "phone":      u.get("phone", ""),
        "dob":        u.get("dob", ""),
        "bio":        u.get("bio", ""),
        "role":       u.get("role", "user"),
        "avatar_url": u.get("avatar_url") or dicebear_url(u.get("email", u.get("name", "user"))),
        "created_at": u.get("created_at", "").strftime("%d %b %Y") if isinstance(u.get("created_at"), datetime.datetime) else str(u.get("created_at", "")),
    }


def generate_jwt(user_id: str, role: str) -> str:
    payload = {
        "sub":  user_id,
        "role": role,
        "iat":  datetime.datetime.utcnow(),
        "exp":  datetime.datetime.utcnow() + datetime.timedelta(hours=12),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm="HS256")


def decode_jwt(token: str) -> dict | None:
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
    except jwt.PyJWTError:
        return None


# ─── Auth decorators ───────────────────────────────────────────────────────────
def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        if session.get("role") != "admin":
            flash("Admin access required.", "danger")
            return redirect(url_for("profile"))
        return f(*args, **kwargs)
    return decorated


def jwt_required(f):
    """Decorator for API endpoints that require a valid JWT."""
    @wraps(f)
    def decorated(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return jsonify({"error": "Missing or invalid Authorization header"}), 401
        token = auth_header.split(" ", 1)[1]
        payload = decode_jwt(token)
        if payload is None:
            return jsonify({"error": "Invalid or expired token"}), 401
        request.jwt_payload = payload
        return f(*args, **kwargs)
    return decorated


def jwt_admin_required(f):
    """Decorator for API endpoints that require a valid admin JWT."""
    @wraps(f)
    @jwt_required
    def decorated(*args, **kwargs):
        if request.jwt_payload.get("role") != "admin":
            return jsonify({"error": "Admin privilege required"}), 403
        return f(*args, **kwargs)
    return decorated


# ─── Page routes ───────────────────────────────────────────────────────────────
@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if "user_id" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        email    = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        user = users.find_one({"email": email})
        if user and bcrypt.check_password_hash(user["password_hash"], password):
            session["user_id"] = str(user["_id"])
            session["role"]    = user.get("role", "user")
            session["name"]    = user.get("name", "")
            return redirect(url_for("dashboard"))
        else:
            flash("Invalid email or password.", "danger")

    return render_template("login.html")


@app.route("/signup", methods=["GET", "POST"])
def signup():
    if "user_id" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        name     = request.form.get("name", "").strip()
        email    = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        phone    = request.form.get("phone", "").strip()
        dob      = request.form.get("dob", "").strip()
        bio      = request.form.get("bio", "").strip()

        if not all([name, email, password]):
            flash("Name, email, and password are required.", "danger")
            return redirect(url_for("login"))

        if users.find_one({"email": email}):
            flash("An account with that email already exists.", "danger")
            return redirect(url_for("login"))

        hashed = bcrypt.generate_password_hash(password).decode("utf-8")
        users.insert_one({
            "name":          name,
            "email":         email,
            "password_hash": hashed,
            "phone":         phone,
            "dob":           dob,
            "bio":           bio,
            "role":          "user",
            "avatar_url":    dicebear_url(email),
            "created_at":    datetime.datetime.utcnow(),
        })
        flash("Account created! Please log in.", "success")
        return redirect(url_for("login"))

    return redirect(url_for("login"))


@app.route("/logout")
@login_required
def logout():
    session.clear()
    flash("You've been logged out.", "info")
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    if session.get("role") == "admin":
        return redirect(url_for("admin_dashboard"))
    return redirect(url_for("profile"))


@app.route("/admin")
@admin_required
def admin_dashboard():
    all_users = [user_to_dict(u) for u in users.find().sort("created_at", -1)]
    stats = {
        "total":  len(all_users),
        "admins": sum(1 for u in all_users if u["role"] == "admin"),
        "newest": all_users[0]["name"] if all_users else "—",
    }
    return render_template("dashboard_admin.html",
                           all_users=all_users,
                           stats=stats,
                           admin_name=session.get("name", "Admin"))


@app.route("/profile")
@login_required
def profile():
    user = users.find_one({"_id": ObjectId(session["user_id"])})
    if not user:
        session.clear()
        return redirect(url_for("login"))
    return render_template("dashboard_user.html", user=user_to_dict(user))


# ─── API routes ────────────────────────────────────────────────────────────────
@app.get("/api/token")
def api_token():
    """
    POST /api/token  with JSON {"email": "...", "password": "..."}
    Returns a signed JWT for use with the protected API endpoints.
    """
    data     = request.get_json(silent=True) or {}
    email    = data.get("email", "").strip().lower()
    password = data.get("password", "")

    user = users.find_one({"email": email})
    if user and bcrypt.check_password_hash(user["password_hash"], password):
        token = generate_jwt(str(user["_id"]), user.get("role", "user"))
        return jsonify({"token": token, "role": user.get("role", "user")})
    return jsonify({"error": "Invalid credentials"}), 401


@app.post("/api/token")
def api_token_post():
    """Alias — accept both GET-with-body and POST."""
    data     = request.get_json(silent=True) or {}
    email    = data.get("email", "").strip().lower()
    password = data.get("password", "")
    user = users.find_one({"email": email})
    if user and bcrypt.check_password_hash(user["password_hash"], password):
        token = generate_jwt(str(user["_id"]), user.get("role", "user"))
        return jsonify({"token": token, "role": user.get("role", "user")})
    return jsonify({"error": "Invalid credentials"}), 401


@app.get("/api/users")
@jwt_admin_required
def api_users():
    """Return all users. Requires admin JWT."""
    all_users = [user_to_dict(u) for u in users.find().sort("created_at", -1)]
    return jsonify({"count": len(all_users), "users": all_users})


@app.get("/api/me")
@jwt_required
def api_me():
    """Return the currently authenticated user's profile."""
    user_id = request.jwt_payload.get("sub")
    user    = users.find_one({"_id": ObjectId(user_id)})
    if not user:
        return jsonify({"error": "User not found"}), 404
    return jsonify(user_to_dict(user))


# ─── Entry point ───────────────────────────────────────────────────────────────
if __name__ == "__main__":
    try:
        client.admin.command("ping")
    except OperationFailure as exc:
        print("Error: MongoDB authentication failed.")
        print(f"Details: {exc}")
    except (ConnectionFailure, ServerSelectionTimeoutError) as exc:
        print("Error: Could not connect to MongoDB.")
        print(f"URI in use: {MONGO_URI}")
        print(f"Details: {exc}")
    else:
        print("[OK] Connected to MongoDB.")
        print("     Running at http://localhost:5000")
        app.run(debug=True)
