import base64
import hashlib
import os
import re
import secrets
import smtplib
from datetime import datetime, timedelta
from decimal import Decimal, InvalidOperation
from email.message import EmailMessage
from functools import wraps

import bcrypt
import mysql.connector
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from dotenv import load_dotenv
from flask import Flask, render_template, request, redirect, url_for, flash, session
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFProtect, CSRFError

load_dotenv()  # reads secrets from the .env file

# ---------------- Settings ----------------
MAX_ATTEMPTS = 3            # wrong passwords before account lock
LOCK_MINUTES = 5            # how long the account stays locked
OTP_VALID_MINUTES = 5       # OTP expiry
OTP_MAX_TRIES = 3           # wrong OTP entries allowed
RESET_VALID_MINUTES = 15    # password reset link expiry
SESSION_MINUTES = 5         # idle session timeout
CLASS_LEVELS = [f"Class {i}" for i in range(1, 13)]

# Patterns that look like SQL injection / XSS attempts (we only LOG them; queries are safe anyway)
SUSPICIOUS = re.compile(r"(--|;|'|\"|<script|union\s+select|\bor\b\s+\d+\s*=\s*\d+)", re.IGNORECASE)

# ---------------- App setup ----------------
app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY")
if not app.secret_key:
    raise RuntimeError("SECRET_KEY is missing. Check your .env file.")

_aes_hex = os.getenv("AES_KEY")
if not _aes_hex or len(_aes_hex) != 64:
    raise RuntimeError("AES_KEY is missing or not 64 hex characters. Check your .env file.")
AES_KEY = bytes.fromhex(_aes_hex)

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,     # JavaScript cannot read the session cookie
    SESSION_COOKIE_SAMESITE="Lax",    # cookie not sent on cross-site POST requests
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=SESSION_MINUTES),  # idle timeout
)

csrf = CSRFProtect(app)   # every POST request must carry a valid CSRF token

limiter = Limiter(key_func=get_remote_address, app=app, storage_uri="memory://")


# ---------------- Security headers & error pages ----------------
CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; "
    "font-src 'self' https://cdn.jsdelivr.net https://fonts.gstatic.com; "
    "img-src 'self' data:; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "object-src 'none'"
)


@app.after_request
def set_security_headers(resp):
    resp.headers["Content-Security-Policy"] = CSP
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if request.endpoint != "static":
        resp.headers["Cache-Control"] = "no-store"
    return resp


@app.errorhandler(CSRFError)
def handle_csrf_error(e):
    return render_template("csrf_error.html"), 400


@app.errorhandler(429)
def handle_rate_limit(e):
    log_event("RATE_LIMITED", session.get("user_id"), session.get("username"))
    return render_template("rate_limited.html"), 429


# ---------------- Helpers ----------------

def get_db():
    return mysql.connector.connect(
        host="localhost",
        user="root",
        password="",
        database="secure_tutor"
    )


def encrypt_text(plain):
    """AES-256-GCM encryption. Output = base64(nonce + ciphertext)."""
    nonce = os.urandom(12)
    ciphertext = AESGCM(AES_KEY).encrypt(nonce, plain.encode("utf-8"), None)
    return base64.b64encode(nonce + ciphertext).decode("utf-8")


def decrypt_text(token):
    """Reverses encrypt_text. Returns '[unreadable]' if data is invalid or was tampered with."""
    if not token:
        return None
    try:
        raw = base64.b64decode(token)
        nonce, ciphertext = raw[:12], raw[12:]
        return AESGCM(AES_KEY).decrypt(nonce, ciphertext, None).decode("utf-8")
    except Exception:
        return "[unreadable]"


def check_password_policy(pw):
    """Returns an error message, or None if the password is strong."""
    if len(pw) < 8:
        return "Password must be at least 8 characters long."
    if not re.search(r"[A-Z]", pw):
        return "Password must contain an uppercase letter."
    if not re.search(r"[a-z]", pw):
        return "Password must contain a lowercase letter."
    if not re.search(r"[0-9]", pw):
        return "Password must contain a number."
    if not re.search(r"[^A-Za-z0-9]", pw):
        return "Password must contain a special character."
    return None


def login_required(f):
    """Blocks access to a page unless the user is fully logged in."""
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in first.", "warning")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return wrapper


def log_event(event, user_id=None, username=None):
    """Writes one row to the audit log. Never crashes the app if logging fails."""
    try:
        db = get_db()
        cur = db.cursor()
        cur.execute(
            "INSERT INTO audit_logs (user_id, username, event, ip_address, user_agent) "
            "VALUES (%s, %s, %s, %s, %s)",
            (user_id, username, event, request.remote_addr,
             request.headers.get("User-Agent", "")[:255])
        )
        db.commit()
        db.close()
    except Exception as e:
        print("AUDIT LOG ERROR:", e)


def send_email(to_email, subject, body):
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = os.getenv("MAIL_USER")
    msg["To"] = to_email
    msg.set_content(body)
    with smtplib.SMTP_SSL("smtp.gmail.com", 465) as server:
        server.login(os.getenv("MAIL_USER"), os.getenv("MAIL_APP_PASSWORD"))
        server.send_message(msg)


def create_and_send_otp(db, user):
    otp = f"{secrets.randbelow(1000000):06d}"
    otp_hash = bcrypt.hashpw(otp.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
    expires = datetime.now() + timedelta(minutes=OTP_VALID_MINUTES)

    cur = db.cursor()
    cur.execute("DELETE FROM otp_codes WHERE user_id = %s", (user["id"],))
    cur.execute(
        "INSERT INTO otp_codes (user_id, otp_hash, expires_at) VALUES (%s, %s, %s)",
        (user["id"], otp_hash, expires)
    )
    db.commit()
    send_email(
        user["email"],
        "Your Secure Tutor Manager login code",
        f"Your verification code is: {otp}\n\n"
        f"It expires in {OTP_VALID_MINUTES} minutes.\n"
        "If you did not try to sign in, ignore this email and change your password."
    )


def handle_device(db, user_id):
    """
    Checks whether this browser is a known device for the user.
    Returns (device_token, is_new_device_alert).
    - Known device           -> (existing token, False)
    - Unknown, user has old devices -> (new token, True)   -> send alert
    - Unknown, user's first device  -> (new token, False)  -> silently remember it
    """
    cur = db.cursor(dictionary=True)
    cookie_name = f"device_{user_id}"
    token = request.cookies.get(cookie_name)

    if token:
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        cur.execute(
            "SELECT id FROM known_devices WHERE user_id = %s AND device_hash = %s",
            (user_id, token_hash)
        )
        row = cur.fetchone()
        if row:
            cur.execute("UPDATE known_devices SET last_seen = %s WHERE id = %s",
                        (datetime.now(), row["id"]))
            db.commit()
            return token, False

    cur.execute("SELECT COUNT(*) AS n FROM known_devices WHERE user_id = %s", (user_id,))
    had_devices = cur.fetchone()["n"] > 0

    new_token = secrets.token_urlsafe(32)
    new_hash = hashlib.sha256(new_token.encode("utf-8")).hexdigest()
    now = datetime.now()
    cur.execute(
        "INSERT INTO known_devices (user_id, device_hash, user_agent, first_seen, last_seen) "
        "VALUES (%s, %s, %s, %s, %s)",
        (user_id, new_hash, request.headers.get("User-Agent", "")[:255], now, now)
    )
    db.commit()
    return new_token, had_devices


# ---------------- Auth routes ----------------

@app.route("/")
def home():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def register():
    if request.method == "POST":
        username = request.form["username"].strip()
        email = request.form["email"].strip().lower()
        password = request.form["password"]
        confirm = request.form["confirm"]

        if not re.fullmatch(r"[A-Za-z0-9_]{3,30}", username):
            flash("Username must be 3-30 characters: letters, numbers, underscore only.", "danger")
            return render_template("register.html")

        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            flash("Please enter a valid email address.", "danger")
            return render_template("register.html")

        if password != confirm:
            flash("Passwords do not match.", "danger")
            return render_template("register.html")

        error = check_password_policy(password)
        if error:
            flash(error, "danger")
            return render_template("register.html")

        pw_hash = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())

        db = get_db()
        cur = db.cursor()
        try:
            cur.execute(
                "INSERT INTO users (username, email, password_hash) VALUES (%s, %s, %s)",
                (username, email, pw_hash.decode("utf-8"))
            )
            db.commit()
            new_id = cur.lastrowid
            log_event("REGISTER", new_id, username)
            flash("Account created! Please sign in.", "success")
            return redirect(url_for("login"))
        except mysql.connector.IntegrityError:
            flash("Username or email already exists.", "danger")
        finally:
            db.close()

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def login():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]

        db = get_db()
        cur = db.cursor(dictionary=True)
        cur.execute(
            "SELECT id, username, email, password_hash, failed_attempts, locked_until "
            "FROM users WHERE username = %s",
            (username,)
        )
        user = cur.fetchone()

        # 1. Is the account currently locked?
        if user and user["locked_until"] and user["locked_until"] > datetime.now():
            seconds_left = (user["locked_until"] - datetime.now()).total_seconds()
            minutes_left = int(seconds_left // 60) + 1
            db.close()
            log_event("LOGIN_BLOCKED_LOCKED", user["id"], user["username"])
            flash(f"Account locked due to too many failed attempts. "
                  f"Try again in {minutes_left} minute(s).", "danger")
            return render_template("login.html")

        # 2. Correct password -> reset counter, then send OTP (2FA step)
        if user and bcrypt.checkpw(password.encode("utf-8"),
                                   user["password_hash"].encode("utf-8")):
            cur.execute(
                "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = %s",
                (user["id"],)
            )
            db.commit()

            try:
                create_and_send_otp(db, user)
            except Exception as e:
                print("EMAIL ERROR:", e)
                db.close()
                flash("Could not send the verification email. Check your mail settings.", "danger")
                return render_template("login.html")

            db.close()
            session.clear()
            session["pending_user_id"] = user["id"]        # NOT logged in yet
            session["pending_username"] = user["username"]
            log_event("OTP_SENT", user["id"], user["username"])
            flash("A 6-digit code has been sent to your email.", "info")
            return redirect(url_for("verify_otp"))

        # 3. Wrong password -> count the failure
        just_locked = False
        if user:
            attempts = user["failed_attempts"] + 1
            if attempts >= MAX_ATTEMPTS:
                lock_until = datetime.now() + timedelta(minutes=LOCK_MINUTES)
                cur.execute(
                    "UPDATE users SET failed_attempts = 0, locked_until = %s WHERE id = %s",
                    (lock_until, user["id"])
                )
                just_locked = True
            else:
                cur.execute(
                    "UPDATE users SET failed_attempts = %s WHERE id = %s",
                    (attempts, user["id"])
                )
            db.commit()
        db.close()

        log_event("LOGIN_FAILED", user["id"] if user else None, username[:50])
        if just_locked:
            log_event("ACCOUNT_LOCKED", user["id"], user["username"])
            flash(f"Too many failed attempts. Account locked for {LOCK_MINUTES} minutes.", "danger")
        else:
            flash("Invalid username or password.", "danger")

    return render_template("login.html")


@app.route("/verify-otp", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def verify_otp():
    user_id = session.get("pending_user_id")
    if not user_id:                      # reached this page without passing step 1
        return redirect(url_for("login"))
    username = session.get("pending_username")

    if request.method == "POST":
        code = request.form["code"].strip()
        if not re.fullmatch(r"\d{6}", code):
            flash("Please enter the 6-digit code.", "danger")
            return render_template("verify_otp.html")

        db = get_db()
        cur = db.cursor(dictionary=True)
        cur.execute(
            "SELECT id, otp_hash, expires_at, attempts FROM otp_codes WHERE user_id = %s",
            (user_id,)
        )
        row = cur.fetchone()

        # Expired or missing code
        if not row or row["expires_at"] < datetime.now():
            cur.execute("DELETE FROM otp_codes WHERE user_id = %s", (user_id,))
            db.commit()
            db.close()
            session.clear()
            log_event("OTP_FAILED", user_id, username)
            flash("Code expired. Please sign in again.", "danger")
            return redirect(url_for("login"))

        # Correct code -> full login
        if bcrypt.checkpw(code.encode("utf-8"), row["otp_hash"].encode("utf-8")):
            cur.execute("DELETE FROM otp_codes WHERE user_id = %s", (user_id,))
            db.commit()

            cur.execute("SELECT email, role FROM users WHERE id = %s", (user_id,))
            u = cur.fetchone()
            device_token, new_device = handle_device(db, user_id)
            db.close()

            if new_device:
                log_event("NEW_DEVICE_LOGIN", user_id, username)
                try:
                    send_email(
                        u["email"],
                        "New device login to Secure Tutor Manager",
                        "Your account was just accessed from a new device.\n\n"
                        f"Time:    {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
                        f"IP:      {request.remote_addr}\n"
                        f"Browser: {request.headers.get('User-Agent', 'unknown')}\n\n"
                        "If this was you, no action is needed.\n"
                        "If not, reset your password immediately:\n"
                        f"{url_for('forgot_password', _external=True)}"
                    )
                except Exception as e:
                    print("ALERT EMAIL ERROR:", e)

            session.clear()
            session.permanent = True            # enables the idle timeout
            session["user_id"] = user_id
            session["username"] = username
            session["role"] = u["role"]
            log_event("LOGIN_SUCCESS", user_id, username)

            resp = redirect(url_for("dashboard"))
            resp.set_cookie(f"device_{user_id}", device_token,
                            max_age=365 * 24 * 3600, httponly=True, samesite="Lax")
            return resp

        # Wrong code
        attempts = row["attempts"] + 1
        log_event("OTP_FAILED", user_id, username)
        if attempts >= OTP_MAX_TRIES:
            cur.execute("DELETE FROM otp_codes WHERE user_id = %s", (user_id,))
            db.commit()
            db.close()
            session.clear()
            flash("Too many wrong codes. Please sign in again.", "danger")
            return redirect(url_for("login"))

        cur.execute("UPDATE otp_codes SET attempts = %s WHERE id = %s", (attempts, row["id"]))
        db.commit()
        db.close()
        flash(f"Incorrect code. {OTP_MAX_TRIES - attempts} attempt(s) left.", "danger")

    return render_template("verify_otp.html")


@app.route("/logout", methods=["POST"])
def logout():
    log_event("LOGOUT", session.get("user_id"), session.get("username"))
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))


# ---------------- Password recovery ----------------

@app.route("/forgot-password", methods=["GET", "POST"])
@limiter.limit("3 per minute", methods=["POST"])
def forgot_password():
    if request.method == "POST":
        email = request.form["email"].strip().lower()

        db = get_db()
        cur = db.cursor(dictionary=True)
        cur.execute("SELECT id, username, email FROM users WHERE email = %s", (email,))
        user = cur.fetchone()

        if user:
            token = secrets.token_urlsafe(32)
            token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
            expires = datetime.now() + timedelta(minutes=RESET_VALID_MINUTES)

            cur.execute("DELETE FROM password_resets WHERE user_id = %s", (user["id"],))
            cur.execute(
                "INSERT INTO password_resets (user_id, token_hash, expires_at) VALUES (%s, %s, %s)",
                (user["id"], token_hash, expires)
            )
            db.commit()

            link = url_for("reset_password", token=token, _external=True)
            try:
                send_email(
                    user["email"],
                    "Reset your Secure Tutor Manager password",
                    f"Click the link below to choose a new password.\n"
                    f"It is valid for {RESET_VALID_MINUTES} minutes and can be used only once.\n\n"
                    f"{link}\n\nIf you did not request this, ignore this email."
                )
            except Exception as e:
                print("EMAIL ERROR:", e)
        db.close()

        log_event("RESET_REQUESTED", user["id"] if user else None,
                  user["username"] if user else None)
        # Same message whether the email exists or not
        flash("If that email is registered, a reset link has been sent.", "info")
        return redirect(url_for("login"))

    return render_template("forgot_password.html")


@app.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()

    db = get_db()
    cur = db.cursor(dictionary=True)
    cur.execute(
        "SELECT id, user_id, expires_at FROM password_resets WHERE token_hash = %s",
        (token_hash,)
    )
    row = cur.fetchone()

    if not row or row["expires_at"] < datetime.now():
        db.close()
        flash("This reset link is invalid or has expired.", "danger")
        return redirect(url_for("forgot_password"))

    if request.method == "POST":
        password = request.form["password"]
        confirm = request.form["confirm"]

        if password != confirm:
            db.close()
            flash("Passwords do not match.", "danger")
            return render_template("reset_password.html")

        error = check_password_policy(password)
        if error:
            db.close()
            flash(error, "danger")
            return render_template("reset_password.html")

        pw_hash = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
        cur.execute(
            "UPDATE users SET password_hash = %s, failed_attempts = 0, locked_until = NULL "
            "WHERE id = %s",
            (pw_hash, row["user_id"])
        )
        cur.execute("DELETE FROM password_resets WHERE user_id = %s", (row["user_id"],))
        db.commit()
        db.close()

        log_event("PASSWORD_RESET_DONE", row["user_id"])
        flash("Password updated. Please sign in.", "success")
        return redirect(url_for("login"))

    db.close()
    return render_template("reset_password.html")


# ---------------- Dashboard & students ----------------

@app.route("/dashboard")
@login_required
def dashboard():
    q = request.args.get("q", "").strip()[:50]
    tutor_id = session["user_id"]

    if q and SUSPICIOUS.search(q):
        log_event("SUSPICIOUS_INPUT", tutor_id, session["username"])

    db = get_db()
    cur = db.cursor(dictionary=True)

    base_sql = ("SELECT id, name, class_level, subject, phone, monthly_fee, fee_status "
                "FROM students WHERE tutor_id = %s")
    if q:
        like = f"%{q}%"
        cur.execute(
            base_sql + " AND (name LIKE %s OR class_level LIKE %s OR subject LIKE %s) ORDER BY name",
            (tutor_id, like, like, like)
        )
    else:
        cur.execute(base_sql + " ORDER BY name", (tutor_id,))
    students = cur.fetchall()

    for s in students:
        s["phone"] = decrypt_text(s["phone"])

    cur.execute(
        "SELECT COUNT(*) AS total, "
        "COALESCE(SUM(fee_status = 'Unpaid'), 0) AS unpaid_count, "
        "COALESCE(SUM(CASE WHEN fee_status = 'Unpaid' THEN monthly_fee ELSE 0 END), 0) AS unpaid_amount "
        "FROM students WHERE tutor_id = %s",
        (tutor_id,)
    )
    stats = cur.fetchone()
    db.close()

    return render_template("dashboard.html", students=students, stats=stats, q=q)


@app.route("/students/add", methods=["GET", "POST"])
@login_required
def add_student():
    if request.method == "POST":
        name = request.form["name"].strip()
        class_level = request.form["class_level"]
        subject = request.form["subject"].strip()
        phone = request.form["phone"].strip()
        fee_raw = request.form["monthly_fee"].strip()

        def fail(message):
            flash(message, "danger")
            return render_template("add_student.html", class_levels=CLASS_LEVELS, form=request.form)

        if SUSPICIOUS.search(name):
            log_event("SUSPICIOUS_INPUT", session["user_id"], session["username"])

        if not 2 <= len(name) <= 100:
            return fail("Name must be 2-100 characters.")
        if class_level not in CLASS_LEVELS:
            return fail("Please choose a valid class.")
        if not 2 <= len(subject) <= 50:
            return fail("Subject must be 2-50 characters.")
        if phone and not re.fullmatch(r"(\+?88)?01[3-9]\d{8}", phone):
            return fail("Enter a valid Bangladeshi mobile number (01XXXXXXXXX).")
        try:
            fee = Decimal(fee_raw)
        except InvalidOperation:
            return fail("Fee must be a number.")
        if not 0 <= fee <= 100000:
            return fail("Fee must be between 0 and 100000.")

        db = get_db()
        cur = db.cursor()
        cur.execute(
            "INSERT INTO students (tutor_id, name, class_level, subject, phone, monthly_fee) "
            "VALUES (%s, %s, %s, %s, %s, %s)",
            (session["user_id"], name, class_level, subject,
             encrypt_text(phone) if phone else None, fee)
        )
        db.commit()
        db.close()
        log_event("STUDENT_ADDED", session["user_id"], session["username"])
        flash("Student added.", "success")
        return redirect(url_for("dashboard"))

    return render_template("add_student.html", class_levels=CLASS_LEVELS, form={})


@app.route("/students/<int:student_id>/toggle-fee", methods=["POST"])
@login_required
def toggle_fee(student_id):
    db = get_db()
    cur = db.cursor()
    # "AND tutor_id" makes sure you can only change YOUR OWN students
    cur.execute(
        "UPDATE students SET fee_status = IF(fee_status = 'Paid', 'Unpaid', 'Paid') "
        "WHERE id = %s AND tutor_id = %s",
        (student_id, session["user_id"])
    )
    db.commit()
    db.close()
    return redirect(url_for("dashboard"))


@app.route("/students/<int:student_id>/delete", methods=["POST"])
@login_required
def delete_student(student_id):
    db = get_db()
    cur = db.cursor()
    cur.execute(
        "DELETE FROM students WHERE id = %s AND tutor_id = %s",
        (student_id, session["user_id"])
    )
    db.commit()
    db.close()
    log_event("STUDENT_DELETED", session["user_id"], session["username"])
    flash("Student deleted.", "info")
    return redirect(url_for("dashboard"))


# ---------------- Security log (role-based access) ----------------

@app.route("/security-log")
@login_required
def security_log():
    is_admin = session.get("role") == "admin"
    db = get_db()
    cur = db.cursor(dictionary=True)

    stats_sql = (
        "SELECT COALESCE(SUM(event = 'LOGIN_FAILED'), 0) AS failed, "
        "COALESCE(SUM(event = 'ACCOUNT_LOCKED'), 0) AS locked, "
        "COALESCE(SUM(event = 'SUSPICIOUS_INPUT'), 0) AS suspicious "
        "FROM audit_logs WHERE created_at > NOW() - INTERVAL 24 HOUR"
    )

    if is_admin:   # admin sees everyone's events
        cur.execute(
            "SELECT username, event, ip_address, user_agent, created_at "
            "FROM audit_logs ORDER BY id DESC LIMIT 100"
        )
        logs = cur.fetchall()
        cur.execute(stats_sql)
    else:          # a normal tutor sees only their own events
        cur.execute(
            "SELECT username, event, ip_address, user_agent, created_at "
            "FROM audit_logs WHERE user_id = %s ORDER BY id DESC LIMIT 100",
            (session["user_id"],)
        )
        logs = cur.fetchall()
        cur.execute(stats_sql + " AND user_id = %s", (session["user_id"],))
    stats = cur.fetchone()
    db.close()

    return render_template("security_log.html", logs=logs, stats=stats, is_admin=is_admin)


if __name__ == "__main__":
    app.run(debug=True)