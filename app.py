def log_event(user_id, username, event_type, detail):
    try:
        db().execute(
            "INSERT INTO events(user_id, username, event_type, detail, created_at) VALUES (?, ?, ?, ?, ?)",
            (user_id, username, event_type, detail, utcnow().isoformat())
        )
        db().commit()
    except sqlite3.Error:
        pass  # logging must never crash a page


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