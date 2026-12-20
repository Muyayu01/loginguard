# LoginGuard — CYB 203 Group 1

A Flask/SQLite teaching prototype demonstrating protection against password-based account takeover.

## Features
- Password policy enforcement (12+ characters, upper/lowercase, number and symbol).
- Password hashing using Werkzeug's password-hashing utilities.
- Login attempt monitoring and five-failure/five-minute temporary account lockout.
- Security event history and per-account dashboard.
- About page, project team directory and locally stored user-experience feedback.
- Live password-policy checklist with show/hide control and server-side re-check.
- CSRF tokens on POST forms, parameterised SQL, generic login errors and secure cookie options.

## Local setup
1. Install Python 3.10+.
2. Create and activate a virtual environment.
3. Run `pip install -r requirements.txt`.
4. Copy `.env.example` to `.env`, then set a long random `SECRET_KEY`. Load environment variables using your preferred method.
5. Run `python app.py`.
6. Open `http://127.0.0.1:5000`.

The database is created automatically at first run. For a clean test, stop the app and delete `loginguard.db` (this deletes all demo accounts and logs).

## Additional project pages
- `/about` explains the project background, aim, objectives, scope and technology.
- `/team` lists the ten Group 1 members and registration numbers from the submitted report.
- `/feedback` stores a 1–5 rating, ease-of-use response, helpful feature and optional comments in SQLite. Feedback is local to the deployed database and is not sent to an external service.

## Hosting
Use a Python web host that supports Flask and Gunicorn. Set:
- `SECRET_KEY`: long random secret, stored in host environment settings.
- `DATABASE_PATH`: persistent writable database path if SQLite is used.
- `COOKIE_SECURE=1` when HTTPS is enabled.
- `PORT`: supplied by the host where applicable.

Start command: `gunicorn app:app`

For multi-instance or high-traffic production use, replace SQLite with a managed database and add distributed rate limiting, MFA, password breach screening, account recovery controls, monitoring and security review. This prototype is for controlled academic demonstration, not production identity infrastructure.

## Safe demonstration
Create a test account using a unique demonstration password. Sign out and enter an incorrect password five times. The application should activate a five-minute lockout and record the event. Do not test against third-party accounts or services.

## Important limitations
- Lockout is per account; distributed IP-based rate limiting is not implemented.
- No email/SMS notifications or MFA are implemented.
- SQLite is suitable for a small demonstration, not a multi-node production deployment.
- The password checker does not query breached-password databases.
- No administrator/superuser role is included; users see only their own account events.
