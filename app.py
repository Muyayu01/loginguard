import os
import re
import secrets
import logging
from datetime import datetime, timedelta, timezone
from functools import wraps

from dotenv import load_dotenv
from flask import Flask, render_template, request, redirect, url_for, session, flash
from werkzeug.security import generate_password_hash, check_password_hash
from supabase import create_client, Client
from postgrest.exceptions import APIError

load_dotenv()

# ---------------------------------------------------------
# Supabase configuration
# ---------------------------------------------------------
SUPABASE_URL = os.environ.get("SUPABASE_URL")
# Use a server-only secret key (sb_secret_...), NOT the publishable key.
SUPABASE_KEY = os.environ.get("SUPABASE_SECRET_KEY")

if not SUPABASE_URL or not SUPABASE_KEY:
    raise RuntimeError(
        "Set SUPABASE_URL and SUPABASE_SECRET_KEY in your environment."
    )

supabase: Client = create_client(SUPABASE_URL, SUPABASE_KEY)

# ---------------------------------------------------------
# Flask configuration
# ---------------------------------------------------------
app = Flask(__name__)

SECRET_KEY = os.environ.get("SECRET_KEY")
if not SECRET_KEY:
    if os.environ.get("VERCEL"):
        raise RuntimeError("SECRET_KEY environment variable is not set.")
    SECRET_KEY = "dev-only-change-this-secret"

app.config["SECRET_KEY"] = SECRET_KEY
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = (
    os.environ.get("COOKIE_SECURE", "0") == "1"
    or bool(os.environ.get("VERCEL"))
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

LOCKOUT_THRESHOLD = 5
LOCKOUT_MINUTES = 5


def utcnow():
    return datetime.now(timezone.utc)


def iso_now():
    return utcnow().isoformat()


# ---------------------------------------------------------
# Supabase helpers
# ---------------------------------------------------------
def get_user_by_id(user_id):
    result = (
        supabase.table("users")
        .select("*")
        .eq("id", user_id)
        .limit(1)
        .execute()
    )
    return result.data[0] if result.data else None


def get_user_by_username(username):
    result = (
        supabase.table("users")
        .select("*")
        .ilike("username", username)
        .limit(1)
        .execute()
    )
    return result.data[0] if result.data else None


def log_event(user_id, username, event_type, detail):
    """Write a security event without breaking the page if logging fails."""
    try:
        supabase.table("events").insert({
            "user_id": user_id,
            "username": username,
            "event_type": event_type,
            "detail": detail,
            "created_at": iso_now(),
        }).execute()
    except Exception:
        logger.exception("Could not save LoginGuard event.")


# ---------------------------------------------------------
# CSRF protection
# ---------------------------------------------------------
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


# ---------------------------------------------------------
# Password policy and login protection
# ---------------------------------------------------------
def password_feedback(password):
    checks = [
        (len(password) >= 12, "At least 12 characters"),
        (bool(re.search(r"[a-z]", password)), "A lowercase letter"),
        (bool(re.search(r"[A-Z]", password)), "An uppercase letter"),
        (bool(re.search(r"\d", password)), "A number"),
        (bool(re.search(r"[^A-Za-z0-9]", password)), "A symbol"),
    ]
    return all(ok for ok, _ in checks), [
        label for ok, label in checks if not ok
    ]


def login_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        user_id = session.get("user_id")
        user = get_user_by_id(user_id) if user_id else None

        if not user:
            session.clear()
            flash("Please sign in to continue.", "warning")
            return redirect(url_for("login"))

        # Keep the current username synchronized with the database.
        session["username"] = user["username"]
        return fn(*args, **kwargs)

    return wrapped


# ---------------------------------------------------------
# Public pages
# ---------------------------------------------------------
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/check/health", methods=["GET"])
def health_check():
    # This checks the Flask process only; it does not guarantee
    # that the Supabase database is reachable.
    return {
        "status": "healthy",
        "message": "LoginGuard server is running",
        "timestamp": iso_now(),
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

        valid_ease = {"Very easy", "Easy", "Okay", "Difficult"}
        valid_features = {
            "Password checker",
            "Login protection",
            "Security dashboard",
            "Activity history",
            "Educational information",
        }

        if (
            rating not in range(1, 6)
            or ease not in valid_ease
            or feature not in valid_features
        ):
            flash("Please complete the rating and feedback selections.", "danger")
        else:
            try:
                supabase.table("feedback").insert({
                    "rating": rating,
                    "ease_of_use": ease,
                    "helpful_feature": feature,
                    "comments": comments,
                    "created_at": iso_now(),
                }).execute()

                flash(
                    "Thank you. Your feedback has been saved for this project evaluation.",
                    "success",
                )
                return redirect(url_for("feedback"))
            except Exception:
                logger.exception("Could not save feedback.")
                flash("Feedback could not be saved. Please try again.", "danger")

    return render_template("feedback.html")


# ---------------------------------------------------------
# Registration
# ---------------------------------------------------------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        valid, missing = password_feedback(password)

        if not re.fullmatch(r"[A-Za-z0-9_.-]{3,30}", username):
            flash(
                "Username must be 3–30 characters and use letters, numbers, dots, underscores or hyphens.",
                "danger",
            )
        elif not valid:
            flash(
                "Password does not meet the policy: " + ", ".join(missing) + ".",
                "danger",
            )
        else:
            try:
                # The SQL schema below creates a case-insensitive unique index.
                created = supabase.table("users").insert({
                    "username": username,
                    "password_hash": generate_password_hash(password),
                    "failed_attempts": 0,
                    "locked_until": None,
                    "created_at": iso_now(),
                }).execute()

                user = created.data[0] if created.data else get_user_by_username(username)
                if not user:
                    raise RuntimeError("Supabase did not return the created user.")

                log_event(
                    user["id"],
                    username,
                    "ACCOUNT_CREATED",
                    "A demonstration account was created.",
                )
                flash("Account created. You can now sign in.", "success")
                return redirect(url_for("login"))

            except APIError as error:
                # PostgreSQL unique-constraint violation.
                if getattr(error, "code", None) == "23505":
                    flash("That username is already registered.", "danger")
                else:
                    logger.exception("Supabase registration error.")
                    flash("Registration could not be completed. Please try again.", "danger")
            except Exception:
                logger.exception("Registration error.")
                flash("Registration could not be completed. Please try again.", "danger")

    return render_template("register.html")


# ---------------------------------------------------------
# Login and account lockout
# ---------------------------------------------------------
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        try:
            user = get_user_by_username(username) if username else None

            if user is None:
                log_event(
                    None,
                    username or "(blank)",
                    "FAILED_LOGIN",
                    "Unknown username; response kept generic.",
                )
                flash("Invalid username or password.", "danger")
                return render_template("login.html"), 401

            if user.get("locked_until"):
                locked_until = datetime.fromisoformat(user["locked_until"])
                if locked_until.tzinfo is None:
                    locked_until = locked_until.replace(tzinfo=timezone.utc)

                if utcnow() < locked_until:
                    log_event(
                        user["id"],
                        user["username"],
                        "LOGIN_BLOCKED",
                        "Login rejected during temporary account lockout.",
                    )
                    flash(
                        "This account is temporarily locked after repeated failed sign-in attempts. Try again later.",
                        "danger",
                    )
                    return render_template("login.html"), 429

                supabase.table("users").update({
                    "failed_attempts": 0,
                    "locked_until": None,
                }).eq("id", user["id"]).execute()

                user = get_user_by_id(user["id"])

            if check_password_hash(user["password_hash"], password):
                supabase.table("users").update({
                    "failed_attempts": 0,
                    "locked_until": None,
                }).eq("id", user["id"]).execute()

                session.clear()
                session["user_id"] = user["id"]
                session["username"] = user["username"]

                log_event(
                    user["id"],
                    user["username"],
                    "SUCCESSFUL_LOGIN",
                    "Successful sign-in; failed-attempt counter reset.",
                )
                return redirect(url_for("dashboard"))

            attempts = int(user.get("failed_attempts") or 0) + 1

            if attempts >= LOCKOUT_THRESHOLD:
                until = (
                    utcnow() + timedelta(minutes=LOCKOUT_MINUTES)
                ).isoformat()

                supabase.table("users").update({
                    "failed_attempts": attempts,
                    "locked_until": until,
                }).eq("id", user["id"]).execute()

                log_event(
                    user["id"],
                    user["username"],
                    "ACCOUNT_LOCKED",
                    f"Temporary lockout activated after {attempts} failed attempts.",
                )
                flash(
                    "Security alert: repeated failed sign-ins detected. The account is temporarily locked.",
                    "danger",
                )
                return render_template("login.html"), 429

            supabase.table("users").update({
                "failed_attempts": attempts,
            }).eq("id", user["id"]).execute()

            log_event(
                user["id"],
                user["username"],
                "FAILED_LOGIN",
                f"Incorrect password; failed-attempt count is {attempts}.",
            )
            flash(
                f"Invalid username or password. Failed attempts: {attempts}/{LOCKOUT_THRESHOLD}.",
                "danger",
            )

        except Exception:
            logger.exception("Login database error.")
            flash("Sign-in is temporarily unavailable. Please try again.", "danger")
            return render_template("login.html"), 503

    return render_template("login.html")


# ---------------------------------------------------------
# Authenticated dashboard
# ---------------------------------------------------------
@app.route("/dashboard")
@login_required
def dashboard():
    user_id = session["user_id"]

    try:
        all_events = (
            supabase.table("events")
            .select("id,event_type,detail,created_at")
            .eq("user_id", user_id)
            .order("id", desc=True)
            .limit(1000)
            .execute()
            .data
        )

        stats = {
            "total": len(all_events),
            "failed": sum(
                1 for event in all_events
                if event["event_type"] in ("FAILED_LOGIN", "LOGIN_BLOCKED")
            ),
            "locked": sum(
                1 for event in all_events
                if event["event_type"] == "ACCOUNT_LOCKED"
            ),
        }

        events = all_events[:12]
        user = get_user_by_id(user_id)

        return render_template(
            "dashboard.html",
            stats=stats,
            events=events,
            user=user,
        )
    except Exception:
        logger.exception("Dashboard database error.")
        flash("Could not load your dashboard. Please try again.", "danger")
        return redirect(url_for("index"))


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
            "Password policy check performed; entered password was not stored.",
        )

    return render_template("password_check.html", result=result)


@app.route("/history")
@login_required
def history():
    try:
        events = (
            supabase.table("events")
            .select("event_type,detail,created_at")
            .eq("user_id", session["user_id"])
            .order("id", desc=True)
            .limit(100)
            .execute()
            .data
        )
        return render_template("history.html", events=events)
    except Exception:
        logger.exception("History database error.")
        flash("Could not load your activity history.", "danger")
        return redirect(url_for("dashboard"))


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    log_event(
        session["user_id"],
        session["username"],
        "LOGOUT",
        "User signed out.",
    )
    session.clear()
    flash("You have signed out.", "success")
    return redirect(url_for("index"))


# ---------------------------------------------------------
# Error handlers
# ---------------------------------------------------------
@app.errorhandler(404)
def not_found(_error):
    return render_template(
        "error.html",
        code=404,
        message="The requested page was not found.",
    ), 404


@app.errorhandler(500)
def server_error(_error):
    return render_template(
        "error.html",
        code=500,
        message="An unexpected error occurred.",
    ), 500


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=int(os.environ.get("PORT", 5000)),
        debug=False,
    )
