import os, re, sqlite3, secrets
from datetime import datetime, timedelta, timezone
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash, g
from werkzeug.security import generate_password_hash, check_password_hash

from dotenv import load_dotenv
from supabase import create_client, Client

load_dotenv()

SUPABASE_URL = os.getenv("SUPABASE_URL")
SUPABASE_KEY = os.getenv("SUPABASE_PUBLISHABLE_KEY")

if not SUPABASE_URL or not SUPABASE_KEY:
    raise RuntimeError("Supabase environment variables are missing")

supabase: Client = create_client(SUPABASE_URL, SUPABASE_KEY)

APP_DIR = os.path.dirname(os.path.abspath(__file__))

if os.environ.get("VERCEL"):
    DB_PATH = "/tmp/loginguard.db"
else:
    DB_PATH = os.environ.get(
        "DATABASE_PATH",
        os.path.join(APP_DIR, "tmp/loginguard.db")
    )
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)

LOCKOUT_THRESHOLD = 5
LOCKOUT_MINUTES = 5

app = Flask(__name__)

# SECRET_KEY must be set in Vercel (use 32 random bytes = 64 hex chars).
SECRET_KEY = os.environ.get("SECRET_KEY")
if not SECRET_KEY:
    if os.environ.get("VERCEL"):
        raise RuntimeError("SECRET_KEY environment variable is not set")
    SECRET_KEY = "dev-only-change-this-secret"

app.config["SECRET_KEY"] = SECRET_KEY
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("COOKIE_SECURE", "0") == "1"


def utcnow():
    return datetime.now(timezone.utc)


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_error=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE COLLATE NOCASE,
        password_hash TEXT NOT NULL,
        failed_attempts INTEGER NOT NULL DEFAULT 0,
        locked_until TEXT,
        created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        username TEXT NOT NULL,
        event_type TEXT NOT NULL,
        detail TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE SET NULL
    );
    CREATE TABLE IF NOT EXISTS feedback (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        rating INTEGER NOT NULL CHECK(rating BETWEEN 1 AND 5),
        ease_of_use TEXT NOT NULL,
        helpful_feature TEXT NOT NULL,
        comments TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL
    );
    """)
    conn.commit()
    conn.close()


def log_event(user_id, username, event_type, detail):
    try:
        db().execute(
            "INSERT INTO events(user_id, username, event_type, detail, created_at) VALUES (?, ?, ?, ?, ?)",
            (user_id, username, event_type, detail, utcnow().isoformat())
        )
        db().commit()
    except sqlite3.Error:
        pass  # logging must never crash a page


def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(32)
    return session["_csrf"]


@app.context_processor
def inject_csrf():
    return {"csrf_token": csrf_token}


@app.before_request
def protect_post_requests():
    if request.method == "POST":
        supplied = request.form.get("_csrf", "")
        expected = session.get("_csrf", "")
        if not expected or not secrets.compare_digest(supplied, expected):
            return "Invalid or expired form token. Go back and try again.", 400


def password_feedback(password):
    checks = [
        (len(password) >= 12, "At least 12 characters"),
        (bool(re.search(r"[a-z]", password)), "A lowercase letter"),
        (bool(re.search(r"[A-Z]", password)), "An uppercase letter"),
        (bool(re.search(r"\d", password)), "A number"),
        (bool(re.search(r"[^A-Za-z0-9]", password)), "A symbol")
    ]
    return all(ok for ok, _ in checks), [label for ok, label in checks if not ok]


def login_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        uid = session.get("user_id")
        exists = uid and db().execute(
            "SELECT 1 FROM users WHERE id = ?", (uid,)
        ).fetchone()
        if not exists:
            session.clear()
            flash("Please sign in to continue.", "warning")
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapped


@app.route("/")
def index():
    return render_template("index.html")


# HEALTH CHECK ROUTE
@app.route("/check/health", methods=["GET"])
def health_check():
    return {
        "status": "healthy",
        "message": "LoginGuard server is running",
        "timestamp": utcnow().isoformat()
    }, 200


@app.route("/about")
def about():
    return render_template("about.html")


@app.route("/team")
def team():
    return render_template("team.html")


@app.route("/feedback", methods=["GET", "POST"])
def feedback():
    if request.method == "POST":
        try:
            rating = int(request.form.get("rating", "0"))
        except ValueError:
            rating = 0
        ease = request.form.get("ease_of_use", "").strip()
        feature = request.form.get("helpful_feature", "").strip()
        comments = request.form.get("comments", "").strip()[:1000]
        if rating not in range(1, 6) or ease not in {"Very easy", "Easy", "Okay", "Difficult"} or feature not in {"Password checker", "Login protection", "Security dashboard", "Activity history", "Educational information"}:
            flash("Please complete the rating and feedback selections.", "danger")
        else:
            db().execute(
                "INSERT INTO feedback(rating, ease_of_use, helpful_feature, comments, created_at) VALUES (?, ?, ?, ?, ?)",
                (rating, ease, feature, comments, utcnow().isoformat())
            )
            db().commit()
            flash("Thank you. Your feedback has been saved for this project evaluation.", "success")
            return redirect(url_for("feedback"))
    return render_template("feedback.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        valid, missing = password_feedback(password)

        if not re.fullmatch(r"[A-Za-z0-9_.-]{3,30}", username):
            flash("Username must be 3–30 characters and use letters, numbers, dots, underscores or hyphens.", "danger")

        elif not valid:
            flash("Password does not meet the policy: " + ", ".join(missing) + ".", "danger")

        else:
            try:
                cur = db().execute(
                    "INSERT INTO users(username, password_hash, created_at) VALUES (?, ?, ?)",
                    (username, generate_password_hash(password), utcnow().isoformat())
                )
                db().commit()

                log_event(cur.lastrowid, username, "ACCOUNT_CREATED", "A demonstration account was created.")
                flash("Account created. You can now sign in.", "success")
                return redirect(url_for("login"))

            except sqlite3.IntegrityError:
                flash("That username is already registered.", "danger")

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = db().execute(
            "SELECT * FROM users WHERE username = ? COLLATE NOCASE",
            (username,)
        ).fetchone()

        if user is None:
            log_event(None, username or "(blank)", "FAILED_LOGIN", "Unknown username; response kept generic.")
            flash("Invalid username or password.", "danger")
            return render_template("login.html"), 401

        if user["locked_until"]:
            locked_until = datetime.fromisoformat(user["locked_until"])

            if utcnow() < locked_until:
                log_event(user["id"], user["username"], "LOGIN_BLOCKED", "Login rejected during temporary account lockout.")
                flash("This account is temporarily locked after repeated failed sign-in attempts. Try again later.", "danger")
                return render_template("login.html"), 429

            db().execute(
                "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?",
                (user["id"],)
            )
            db().commit()

            user = db().execute(
                "SELECT * FROM users WHERE id = ?",
                (user["id"],)
            ).fetchone()

        if check_password_hash(user["password_hash"], password):
            db().execute(
                "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?",
                (user["id"],)
            )
            db().commit()

            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]

            log_event(user["id"], user["username"], "SUCCESSFUL_LOGIN", "Successful sign-in; failed-attempt counter reset.")
            return redirect(url_for("dashboard"))

        attempts = user["failed_attempts"] + 1

        if attempts >= LOCKOUT_THRESHOLD:
            until = (utcnow() + timedelta(minutes=LOCKOUT_MINUTES)).isoformat()

            db().execute(
                "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
                (attempts, until, user["id"])
            )
            db().commit()

            log_event(user["id"], user["username"], "ACCOUNT_LOCKED", f"Temporary lockout activated after {attempts} failed attempts.")
            flash("Security alert: repeated failed sign-ins detected. The account is temporarily locked.", "danger")
            return render_template("login.html"), 429

        db().execute(
            "UPDATE users SET failed_attempts = ? WHERE id = ?",
            (attempts, user["id"])
        )
        db().commit()

        log_event(user["id"], user["username"], "FAILED_LOGIN", f"Incorrect password; failed-attempt count is {attempts}.")
        flash(f"Invalid username or password. Failed attempts: {attempts}/{LOCKOUT_THRESHOLD}.", "danger")

    return render_template("login.html")


@app.route("/dashboard")
@login_required
def dashboard():
    user_id = session["user_id"]

    stats = {
        "total": db().execute(
            "SELECT COUNT(*) n FROM events WHERE user_id = ?",
            (user_id,)
        ).fetchone()["n"],

        "failed": db().execute(
            "SELECT COUNT(*) n FROM events WHERE user_id = ? AND event_type IN ('FAILED_LOGIN','LOGIN_BLOCKED')",
            (user_id,)
        ).fetchone()["n"],

        "locked": db().execute(
            "SELECT COUNT(*) n FROM events WHERE user_id = ? AND event_type = 'ACCOUNT_LOCKED'",
            (user_id,)
        ).fetchone()["n"]
    }

    events = db().execute(
        "SELECT event_type, detail, created_at FROM events WHERE user_id = ? ORDER BY id DESC LIMIT 12",
        (user_id,)
    ).fetchall()

    user = db().execute(
        "SELECT failed_attempts, locked_until FROM users WHERE id = ?",
        (user_id,)
    ).fetchone()

    return render_template("dashboard.html", stats=stats, events=events, user=user)


@app.route("/password-check", methods=["GET", "POST"])
@login_required
def password_check():
    result = None

    if request.method == "POST":
        value = request.form.get("password", "")
        valid, missing = password_feedback(value)

        result = {"valid": valid, "missing": missing}

        log_event(
            session["user_id"],
            session["username"],
            "PASSWORD_CHECK",
            "Password policy check performed; entered password was not stored."
        )

    return render_template("password_check.html", result=result)


@app.route("/history")
@login_required
def history():
    events = db().execute(
        "SELECT event_type, detail, created_at FROM events WHERE user_id = ? ORDER BY id DESC LIMIT 100",
        (session["user_id"],)
    ).fetchall()

    return render_template("history.html", events=events)


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    log_event(
        session["user_id"],
        session["username"],
        "LOGOUT",
        "User signed out."
    )

    session.clear()
    flash("You have signed out.", "success")

    return redirect(url_for("index"))


@app.errorhandler(404)
def not_found(_error):
    return render_template(
        "error.html",
        code=404,
        message="The requested page was not found."
    ), 404


@app.errorhandler(500)
def server_error(_error):
    return render_template(
        "error.html",
        code=500,
        message="An unexpected error occurred."
    ), 500


init_db()


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=int(os.environ.get("PORT", 5000)),
        debug=False
    )
