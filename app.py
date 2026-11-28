"""
SaarthiSeva - verified graduate workforce for election and survey duty.
Flask + MySQL. See README.md for setup and the security model.
"""
import base64
import getpass
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import smtplib
import struct
import time
from datetime import date, datetime, timedelta, timezone
from email.message import EmailMessage
from functools import wraps
from pathlib import Path
from urllib.parse import quote

import click
import pymysql
from cryptography.fernet import Fernet, InvalidToken
from dotenv import load_dotenv
from flask import (Flask, Response, abort, flash, g, redirect, render_template,
                   request, session, url_for)
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

try:                      # QR codes for the digital ID (pure-python library)
    import segno
except ImportError:       # the site still works; the ID shows a link instead
    segno = None

load_dotenv()
BASE_DIR = Path(__file__).resolve().parent


def need(name):
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"Missing {name}. Copy .env.example to .env and fill it in (see README).")
    return value


app = Flask(__name__)
app.config.update(
    SECRET_KEY=need("SECRET_KEY"),
    SESSION_COOKIE_NAME="saarthi_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE", "1") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    MAX_CONTENT_LENGTH=10 * 1024 * 1024,
)
if os.getenv("BEHIND_PROXY", "0") == "1":
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

HMAC_KEY = need("HMAC_KEY").encode()
FERNET = Fernet(need("FILE_KEY").encode())
DEV_MODE = os.getenv("DEV_MODE", "0") == "1"
PUBLIC_URL = os.getenv("PUBLIC_URL", "http://localhost:5000").rstrip("/")
UPLOAD_DIR = Path(os.getenv("UPLOAD_DIR", BASE_DIR / "private_uploads"))
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
logging.basicConfig(level=logging.INFO)
log = logging.getLogger("saarthiseva")

# ----------------------------------------------------------------------------
# Constants
# ----------------------------------------------------------------------------
TRACKS = {"election": "Election duty", "survey": "Survey and census work"}
DEGREES = ["BA", "BSc", "BCom", "BTech / BE", "BCA", "BBA", "BPharm", "LLB",
           "Other bachelor's degree"]
ID_TYPES = {"aadhaar": "Aadhaar", "voter_id": "Voter ID (EPIC)", "pan": "PAN card",
            "passport": "Passport", "driving_licence": "Driving licence"}
STATES = ["Andaman and Nicobar Islands", "Andhra Pradesh", "Arunachal Pradesh", "Assam", "Bihar",
          "Chandigarh", "Chhattisgarh", "Dadra and Nagar Haveli and Daman and Diu", "Delhi", "Goa",
          "Gujarat", "Haryana", "Himachal Pradesh", "Jammu and Kashmir", "Jharkhand", "Karnataka",
          "Kerala", "Ladakh", "Lakshadweep", "Madhya Pradesh", "Maharashtra", "Manipur", "Meghalaya",
          "Mizoram", "Nagaland", "Odisha", "Puducherry", "Punjab", "Rajasthan", "Sikkim",
          "Tamil Nadu", "Telangana", "Tripura", "Uttar Pradesh", "Uttarakhand", "West Bengal"]
THROWAWAY_MAIL = {"mailinator.com", "10minutemail.com", "guerrillamail.com", "tempmail.com",
                  "yopmail.com", "trashmail.com", "sharklasers.com", "getnada.com"}
OTP_TTL_MIN, OTP_MAX_TRIES, OTP_COOLDOWN_SEC = 10, 5, 60
LOCK_AFTER, LOCK_MINUTES = 5, 15
CERT_VALID_DAYS = 365
MAX_TAB_SWITCHES = 3
DUMMY_HASH = generate_password_hash("not-a-real-password")


# ----------------------------------------------------------------------------
# Small helpers
# ----------------------------------------------------------------------------
def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def hmac_hex(value):
    return hmac.new(HMAC_KEY, value.encode(), hashlib.sha256).hexdigest()


def client_ip():
    return request.remote_addr or "0.0.0.0"


def safe_next(target):
    if target and target.startswith("/") and not target.startswith("//") and "\\" not in target:
        return target
    return None


def age_on(dob, today=None):
    today = today or date.today()
    return today.year - dob.year - ((today.month, today.day) < (dob.month, dob.day))


def mask_name(name):
    parts = name.split()
    return parts[0] + (f" {parts[-1][0]}." if len(parts) > 1 else "")


# ----------------------------------------------------------------------------
# Database
# ----------------------------------------------------------------------------
def get_db():
    if "db" not in g:
        g.db = pymysql.connect(
            host=os.getenv("DB_HOST", "127.0.0.1"), port=int(os.getenv("DB_PORT", "3306")),
            user=need("DB_USER"), password=os.getenv("DB_PASSWORD", ""),
            database=os.getenv("DB_NAME", "saarthiseva"), charset="utf8mb4",
            cursorclass=pymysql.cursors.DictCursor, autocommit=False)
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def q(sql, args=(), one=False):
    """Read query. Always parameterised: user input never touches the SQL string."""
    with get_db().cursor() as cur:
        cur.execute(sql, args)
        return cur.fetchone() if one else cur.fetchall()


def x(sql, args=()):
    """Write query, committed immediately. Returns the new row id."""
    db = get_db()
    try:
        with db.cursor() as cur:
            cur.execute(sql, args)
            new_id = cur.lastrowid
        db.commit()
        return new_id
    except Exception:
        db.rollback()
        raise


def audit(action, target=None, detail=None, actor=None):
    actor_id = actor if actor is not None else (g.user["id"] if getattr(g, "user", None) else None)
    try:
        x("INSERT INTO audit_logs (actor_id, action, target, detail, ip, created_at) "
          "VALUES (%s,%s,%s,%s,%s,%s)",
          (actor_id, action[:60], (str(target) if target is not None else None),
           (detail or "")[:300], client_ip(), utcnow()))
    except Exception:  # auditing must never break a request
        log.exception("audit write failed")


# ----------------------------------------------------------------------------
# Security: CSRF, headers, rate limiting, sessions
# ----------------------------------------------------------------------------
def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(32)
    return session["_csrf"]


@app.before_request
def csrf_protect():
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        sent = request.form.get("_csrf", "") or request.headers.get("X-CSRF-Token", "")
        expected = session.get("_csrf", "")
        if not sent or not expected or not hmac.compare_digest(sent, expected):
            abort(400)


CSP = ("default-src 'self'; script-src 'self'; style-src 'self' https://fonts.googleapis.com; "
       "font-src https://fonts.gstatic.com; img-src 'self' data: blob:; media-src 'self' blob:; "
       "connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; "
       "frame-ancestors 'none'")


@app.after_request
def security_headers(resp):
    resp.headers["Content-Security-Policy"] = CSP
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Permissions-Policy"] = "camera=(self), microphone=(), geolocation=()"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    if app.config["SESSION_COOKIE_SECURE"]:
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if request.endpoint != "static":
        resp.headers["Cache-Control"] = "no-store"
    return resp


_hits = {}  # in-memory limiter. Use Redis (or your proxy's limiter) with several workers.


def allow(key, limit, window):
    now = time.time()
    recent = [t for t in _hits.get(key, []) if now - t < window]
    if len(recent) >= limit:
        _hits[key] = recent
        return False
    recent.append(now)
    _hits[key] = recent
    return True


def limited(name, limit, window):
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            if request.method == "POST" and not allow(f"{name}:{client_ip()}", limit, window):
                abort(429)
            return fn(*a, **kw)
        return wrapper
    return deco


@app.before_request
def load_user():
    g.user = None
    uid = session.get("uid")
    if not uid:
        return
    ua = hmac_hex(request.headers.get("User-Agent", ""))[:16]
    user = q("SELECT id, role, full_name, email, status FROM users WHERE id=%s", (uid,), one=True)
    if not user or session.get("ua") != ua:
        session.clear()
        return
    g.user = user


def login_required(*roles):
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            if not g.user:
                return redirect(url_for("login", next=request.path))
            if roles and g.user["role"] not in roles:
                abort(403)
            return fn(*a, **kw)
        return wrapper
    return deco


@app.context_processor
def inject_globals():
    return {"csrf_token": csrf_token, "TRACKS": TRACKS, "current_user": g.get("user"),
            "year": date.today().year}


# ----------------------------------------------------------------------------
# Validation helpers
# ----------------------------------------------------------------------------
_D = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
      [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
      [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
      [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]]
_P = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
      [8, 9, 1, 6, 0, 4, 3, 5, 2, 7], [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
      [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]]


def verhoeff_ok(number):
    c = 0
    for i, ch in enumerate(reversed(number)):
        c = _D[c][_P[i % 8][int(ch)]]
    return c == 0


def valid_id_number(id_type, number):
    if id_type == "aadhaar":
        return bool(re.fullmatch(r"[2-9]\d{11}", number)) and verhoeff_ok(number)
    if id_type == "pan":
        return bool(re.fullmatch(r"[A-Z]{5}\d{4}[A-Z]", number))
    if id_type == "voter_id":
        return bool(re.fullmatch(r"[A-Z]{3}\d{7}", number))
    if id_type == "passport":
        return bool(re.fullmatch(r"[A-Z]\d{7}", number))
    return bool(re.fullmatch(r"[A-Z0-9]{9,20}", number))  # driving licence formats vary by state


def password_problems(pw, email="", name=""):
    out = []
    if len(pw) < 10:
        out.append("at least 10 characters")
    if not re.search(r"[a-z]", pw) or not re.search(r"[A-Z]", pw):
        out.append("upper and lower case letters")
    if not re.search(r"\d", pw):
        out.append("a number")
    if not re.search(r"[^\w\s]", pw):
        out.append("a symbol")
    lowered = pw.lower()
    local = email.split("@")[0].lower() if email else ""
    if (local and len(local) > 3 and local in lowered) or \
            any(len(p) > 3 and p.lower() in lowered for p in name.split()):
        out.append("no part of your name or email")
    return out


MAGIC = {b"\x89PNG\r\n\x1a\n": "image/png", b"\xff\xd8\xff": "image/jpeg", b"%PDF-": "application/pdf"}


def sniff(data):
    for sig, mime in MAGIC.items():
        if data.startswith(sig):
            return mime
    return None


def read_upload(storage, allowed, max_bytes=2 * 1024 * 1024):
    """Return (bytes, None) or (None, error). Content type comes from the bytes, never the filename."""
    if storage is None or not storage.filename:
        return None, "Please choose a file."
    data = storage.read(max_bytes + 1)
    if not data:
        return None, "The file is empty."
    if len(data) > max_bytes:
        return None, "File is larger than 2 MB."
    if sniff(data) not in allowed:
        return None, "Use a clear JPG, PNG or PDF file." if "application/pdf" in allowed \
            else "Use a JPG or PNG photo."
    return data, None


def decode_selfie(data_url):
    m = re.fullmatch(r"data:image/(?:jpeg|png);base64,([A-Za-z0-9+/=]+)", data_url or "")
    if not m:
        return None
    try:
        raw = base64.b64decode(m.group(1), validate=True)
    except ValueError:
        return None
    return raw if len(raw) <= 2 * 1024 * 1024 and sniff(raw) in ("image/jpeg", "image/png") else None


def store_file(data):
    name = secrets.token_hex(20) + ".enc"          # random name, no user input in the path
    (UPLOAD_DIR / name).write_bytes(FERNET.encrypt(data))  # encrypted at rest
    return name


def load_file(name):
    if not re.fullmatch(r"[0-9a-f]{40}\.enc", name or ""):
        return None
    path = UPLOAD_DIR / name
    try:
        return FERNET.decrypt(path.read_bytes())
    except (OSError, InvalidToken):
        return None


def drop_files(names):
    for n in names:
        try:
            (UPLOAD_DIR / n).unlink(missing_ok=True)
        except OSError:
            pass


def normalise_phone(raw):
    digits = re.sub(r"[\s\-]", "", raw or "")
    digits = re.sub(r"^(\+91|91|0)(?=\d{10}$)", "", digits)
    return digits if re.fullmatch(r"[6-9]\d{9}", digits) else None


def validate_registration(f, files):
    """Returns (clean_values, errors). Every rule is enforced here on the server."""
    e, c = {}, {}
    c["full_name"] = " ".join(f.get("full_name", "").split())
    if len(re.findall(r"[^\W\d_]", c["full_name"])) < 3 or \
            not re.fullmatch(r"(?:[^\W\d_]|[ .'\-]){3,100}", c["full_name"]):
        e["full_name"] = "Enter your full name exactly as printed on your ID."
    c["email"] = f.get("email", "").strip().lower()
    if not re.fullmatch(r"[^@\s]{1,64}@[^@\s]+\.[^@\s]{2,}", c["email"]) or len(c["email"]) > 190:
        e["email"] = "Enter a valid email address."
    elif c["email"].split("@")[1] in THROWAWAY_MAIL:
        e["email"] = "Disposable email addresses are not accepted. Use your own email."
    c["phone"] = normalise_phone(f.get("phone"))
    if not c["phone"]:
        e["phone"] = "Enter a 10-digit Indian mobile number."
    pw = f.get("password", "")
    if pw != f.get("password2", ""):
        e["password2"] = "The two passwords do not match."
    missing = password_problems(pw, c["email"], c["full_name"])
    if missing:
        e["password"] = "Password needs " + ", ".join(missing) + "."
    c["password"] = pw
    try:
        c["dob"] = date.fromisoformat(f.get("dob", ""))
        if not 18 <= age_on(c["dob"]) <= 70:
            e["dob"] = "You must be between 18 and 70 years old."
    except ValueError:
        e["dob"] = "Enter your date of birth."
    c["state"] = f.get("state", "")
    if c["state"] not in STATES:
        e["state"] = "Choose your state."
    c["district"] = " ".join(f.get("district", "").split())
    if not re.fullmatch(r"[A-Za-z .\-]{2,60}", c["district"]):
        e["district"] = "Enter your district."
    c["pincode"] = f.get("pincode", "").strip()
    if not re.fullmatch(r"[1-9]\d{5}", c["pincode"]):
        e["pincode"] = "Enter a 6-digit PIN code."
    c["languages"] = " ".join(f.get("languages", "").split())
    if not 2 <= len(c["languages"]) <= 200:
        e["languages"] = "List the languages you can read and speak."
    c["tracks"] = [t for t in f.getlist("tracks") if t in TRACKS]
    if not c["tracks"]:
        e["tracks"] = "Choose at least one kind of work."
    c["degree_type"] = f.get("degree_type", "")
    if c["degree_type"] not in DEGREES:
        e["degree_type"] = "Choose your degree."
    c["degree_subject"] = " ".join(f.get("degree_subject", "").split())
    if not 2 <= len(c["degree_subject"]) <= 80:
        e["degree_subject"] = "Enter your main subject."
    c["university"] = " ".join(f.get("university", "").split())
    if not 3 <= len(c["university"]) <= 150:
        e["university"] = "Enter your university or college."
    try:
        c["passing_year"] = int(f.get("passing_year", ""))
        if not 1995 <= c["passing_year"] <= date.today().year:
            raise ValueError
    except ValueError:
        e["passing_year"] = "Enter the year you passed."
    c["enrollment_no"] = re.sub(r"[\s\-/]", "", f.get("enrollment_no", "")).upper()
    if not re.fullmatch(r"[A-Z0-9]{4,30}", c["enrollment_no"]):
        e["enrollment_no"] = "Enter the enrolment or roll number printed on your degree."
    c["id_type"] = f.get("id_type", "")
    c["id_number"] = re.sub(r"[\s\-]", "", f.get("id_number", "")).upper()
    if c["id_type"] not in ID_TYPES:
        e["id_type"] = "Choose an ID type."
    elif not valid_id_number(c["id_type"], c["id_number"]):
        e["id_number"] = "This does not look like a valid " + ID_TYPES[c["id_type"]] + " number."
    for flag in ("declare_true", "consent_data"):
        if f.get(flag) != "on":
            e[flag] = "Please tick this box to continue."
    c["blobs"] = {}
    for key, label in (("id_doc", "ID document"), ("degree_doc", "degree certificate")):
        data, err = read_upload(files.get(key), ("image/jpeg", "image/png", "application/pdf"))
        if err:
            e[key] = f"{label.capitalize()}: {err}"
        else:
            c["blobs"][key] = data
    selfie = decode_selfie(f.get("selfie_data", ""))
    if selfie is None:
        selfie, err = read_upload(files.get("selfie_file"), ("image/jpeg", "image/png"))
        if selfie is None:
            e["selfie"] = "Take a selfie with your ID card using the camera, or upload one."
    if selfie:
        c["blobs"]["selfie"] = selfie
    return c, e


# ----------------------------------------------------------------------------
# One-time codes (email + phone) and staff 2-factor codes
# ----------------------------------------------------------------------------
def send_email(to, subject, body):
    if DEV_MODE:
        log.warning("DEV EMAIL to=%s subject=%s\n%s", to, subject, body)
        return
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = need("MAIL_FROM"), to, subject
    msg.set_content(body)
    with smtplib.SMTP(need("SMTP_HOST"), int(os.getenv("SMTP_PORT", "587")), timeout=15) as s:
        s.starttls()
        s.login(need("SMTP_USER"), need("SMTP_PASSWORD"))
        s.send_message(msg)


def send_sms(phone, text):
    if DEV_MODE:
        log.warning("DEV SMS to=%s\n%s", phone, text)
        return
    # Plug in your SMS gateway here (an approved DLT template is needed in India).
    raise RuntimeError("SMS gateway not configured. Implement send_sms() for your provider.")


def issue_otp(user, channel):
    code = f"{secrets.randbelow(10 ** 6):06d}"
    x("UPDATE otp_codes SET used=1 WHERE user_id=%s AND channel=%s AND used=0", (user["id"], channel))
    x("INSERT INTO otp_codes (user_id, channel, code_hash, created_at, expires_at) VALUES (%s,%s,%s,%s,%s)",
      (user["id"], channel, hmac_hex(f"{user['id']}:{channel}:{code}"), utcnow(),
       utcnow() + timedelta(minutes=OTP_TTL_MIN)))
    text = f"Your SaarthiSeva verification code is {code}. It expires in {OTP_TTL_MIN} minutes."
    if channel == "email":
        send_email(user["email"], "Your SaarthiSeva verification code", text)
    else:
        send_sms(user["phone"], text)


def check_otp(user_id, channel, code):
    row = q("SELECT * FROM otp_codes WHERE user_id=%s AND channel=%s AND used=0 "
            "ORDER BY id DESC LIMIT 1", (user_id, channel), one=True)
    if not row or row["expires_at"] < utcnow() or row["attempts"] >= OTP_MAX_TRIES:
        return False
    x("UPDATE otp_codes SET attempts=attempts+1 WHERE id=%s", (row["id"],))
    good = hmac.compare_digest(row["code_hash"], hmac_hex(f"{user_id}:{channel}:{code.strip()}"))
    if good:
        x("UPDATE otp_codes SET used=1 WHERE id=%s", (row["id"],))
    return good


def totp_at(secret, counter, digits=6):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    h = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = h[-1] & 0x0F
    return f"{(struct.unpack('>I', h[off:off + 4])[0] & 0x7FFFFFFF) % 10 ** digits:0{digits}d}"


def totp_verify(user, code):
    """RFC 6238 code check with +/-30s drift. A used code can't be replayed."""
    now_step = int(time.time() // 30)
    for step in (now_step - 1, now_step, now_step + 1):
        if step > user["totp_last_step"] and hmac.compare_digest(totp_at(user["totp_secret"], step), code.strip()):
            x("UPDATE users SET totp_last_step=%s WHERE id=%s", (step, user["id"]))
            return True
    return False


# ----------------------------------------------------------------------------
# Public pages and registration
# ----------------------------------------------------------------------------
@app.get("/")
def index():
    stats = q("SELECT (SELECT COUNT(*) FROM users WHERE role='graduate' AND status='verified') verified, "
              "(SELECT COUNT(DISTINCT user_id) FROM certifications WHERE revoked=0 AND expires_at>=CURDATE()) certified, "
              "(SELECT COUNT(*) FROM duty_assignments WHERE status='completed') duties", one=True)
    return render_template("index.html", stats=stats)


@app.route("/register", methods=["GET", "POST"])
@limited("register", 6, 3600)
def register():
    if g.user:
        return redirect(url_for("dashboard"))
    ctx = dict(STATES=STATES, DEGREES=DEGREES, ID_TYPES=ID_TYPES, form={}, errors={})
    if request.method == "GET":
        return render_template("register.html", **ctx)

    clean, errors = validate_registration(request.form, request.files)
    if errors:
        ctx.update(form=request.form, errors=errors)
        return render_template("register.html", **ctx), 422

    saved = []
    db = get_db()
    try:
        saved = [store_file(clean["blobs"][k]) for k in ("id_doc", "degree_doc", "selfie")]
        with db.cursor() as cur:
            cur.execute("INSERT INTO users (role, full_name, email, phone, password_hash, status) "
                        "VALUES ('graduate',%s,%s,%s,%s,'pending_otp')",
                        (clean["full_name"], clean["email"], clean["phone"],
                         generate_password_hash(clean["password"])))
            uid = cur.lastrowid
            cur.execute(
                "INSERT INTO profiles (user_id, dob, state, district, pincode, languages, tracks, degree_type, "
                "degree_subject, university, passing_year, degree_hash, id_type, id_last4, id_hash, id_file, "
                "degree_file, selfie_file, consent_at, registration_ip) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                (uid, clean["dob"], clean["state"], clean["district"], clean["pincode"], clean["languages"],
                 ",".join(clean["tracks"]), clean["degree_type"], clean["degree_subject"], clean["university"],
                 clean["passing_year"],
                 hmac_hex(f"degree:{clean['university'].lower()}:{clean['enrollment_no']}"),
                 clean["id_type"], clean["id_number"][-4:],
                 hmac_hex(f"id:{clean['id_type']}:{clean['id_number']}"),
                 saved[0], saved[1], saved[2], utcnow(), client_ip()))
        db.commit()
    except pymysql.err.IntegrityError:
        db.rollback()
        drop_files(saved)
        audit("register_duplicate", detail=clean["email"])
        ctx.update(form=request.form, errors={"form": "These details match an existing registration. "
                                                       "Log in, or reset access through the helpdesk."})
        return render_template("register.html", **ctx), 409
    except Exception:
        db.rollback()
        drop_files(saved)
        log.exception("registration failed")
        abort(500)

    user = {"id": uid, "email": clean["email"], "phone": clean["phone"]}
    audit("register", target=uid, actor=uid)
    try:
        issue_otp(user, "email")
        issue_otp(user, "phone")
    except Exception:
        log.exception("could not send codes")
        flash("Registered, but we could not send your codes. Use 'Send again' on the next page.", "warn")
    session.clear()
    session["pending_user"] = uid
    return redirect(url_for("verify_otp"))


@app.route("/verify-otp", methods=["GET", "POST"])
@limited("otp", 25, 600)
def verify_otp():
    uid = session.get("pending_user")
    user = q("SELECT * FROM users WHERE id=%s", (uid,), one=True) if uid else None
    if not user or user["status"] != "pending_otp":
        session.pop("pending_user", None)
        return redirect(url_for("login"))
    if request.method == "POST":
        problems = []
        for channel in ("email", "phone"):
            if user[f"{channel}_verified"]:
                continue
            if check_otp(uid, channel, request.form.get(channel, "")):
                x(f"UPDATE users SET {channel}_verified=1 WHERE id=%s", (uid,))
                user[f"{channel}_verified"] = 1
            else:
                problems.append(channel)
        if not problems:
            x("UPDATE users SET status='under_review' WHERE id=%s", (uid,))
            audit("otp_verified", target=uid, actor=uid)
            session.pop("pending_user", None)
            flash("Contact details verified. A reviewer will now check your documents.", "ok")
            return redirect(url_for("login"))
        flash("The " + " and ".join("email" if p == "email" else "mobile" for p in problems) +
              " code was wrong or has expired.", "error")
        return render_template("verify_otp.html", user=user), 422
    return render_template("verify_otp.html", user=user)


@app.post("/resend-otp")
@limited("resend", 8, 3600)
def resend_otp():
    uid = session.get("pending_user")
    channel = request.form.get("channel")
    user = q("SELECT * FROM users WHERE id=%s", (uid,), one=True) if uid else None
    if not user or user["status"] != "pending_otp" or channel not in ("email", "phone"):
        abort(400)
    last = q("SELECT created_at FROM otp_codes WHERE user_id=%s AND channel=%s ORDER BY id DESC LIMIT 1",
             (uid, channel), one=True)
    if last and (utcnow() - last["created_at"]).total_seconds() < OTP_COOLDOWN_SEC:
        flash(f"Wait {OTP_COOLDOWN_SEC} seconds before asking for another code.", "warn")
    else:
        try:
            issue_otp(user, channel)
            flash("A new code has been sent.", "ok")
        except Exception:
            log.exception("resend failed")
            flash("We could not send the code. Try again shortly.", "error")
    return redirect(url_for("verify_otp"))


@app.route("/login", methods=["GET", "POST"])
@limited("login", 12, 300)
def login():
    if g.user:
        return redirect(url_for("dashboard"))
    if request.method == "GET":
        return render_template("login.html")
    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")
    code = request.form.get("totp", "")
    user = q("SELECT * FROM users WHERE email=%s", (email,), one=True)
    fail = "Email, password or code is not correct."
    if not user:
        check_password_hash(DUMMY_HASH, password)  # same timing whether or not the account exists
        audit("login_failed", detail="unknown email")
        flash(fail, "error")
        return render_template("login.html"), 401
    if user["locked_until"] and user["locked_until"] > utcnow():
        mins = int((user["locked_until"] - utcnow()).total_seconds() // 60) + 1
        flash(f"Too many wrong attempts. Try again in about {mins} minutes.", "error")
        return render_template("login.html"), 429
    ok = check_password_hash(user["password_hash"], password)
    if ok and user["role"] != "graduate":
        ok = bool(user["totp_secret"]) and totp_verify(user, code)
    if not ok:
        fails = user["failed_logins"] + 1
        if fails >= LOCK_AFTER:
            x("UPDATE users SET failed_logins=0, locked_until=%s WHERE id=%s",
              (utcnow() + timedelta(minutes=LOCK_MINUTES), user["id"]))
            audit("account_locked", target=user["id"], actor=user["id"])
        else:
            x("UPDATE users SET failed_logins=%s WHERE id=%s", (fails, user["id"]))
        audit("login_failed", target=user["id"], actor=user["id"])
        flash(fail, "error")
        return render_template("login.html"), 401
    if user["status"] == "pending_otp":
        session.clear()
        session["pending_user"] = user["id"]
        flash("Verify your email and mobile number to continue.", "warn")
        return redirect(url_for("verify_otp"))
    x("UPDATE users SET failed_logins=0, locked_until=NULL, last_login=%s WHERE id=%s", (utcnow(), user["id"]))
    session.clear()                                   # new session id on every login
    session.permanent = True
    session["uid"] = user["id"]
    session["ua"] = hmac_hex(request.headers.get("User-Agent", ""))[:16]
    csrf_token()
    audit("login", target=user["id"], actor=user["id"])
    return redirect(safe_next(request.args.get("next")) or url_for("dashboard"))


@app.post("/logout")
def logout():
    if g.user:
        audit("logout")
    session.clear()
    return redirect(url_for("index"))


# ----------------------------------------------------------------------------
# Graduate area
# ----------------------------------------------------------------------------
STAGES = ["Take the test", "Shortlisted", "Training", "Certified"]


def track_progress(user_id, tracks):
    out = []
    for track in tracks:
        test = q("SELECT * FROM tests WHERE track=%s AND active=1 ORDER BY id LIMIT 1", (track,), one=True)
        attempts = q("SELECT * FROM test_attempts WHERE user_id=%s AND test_id=%s ORDER BY id DESC",
                     (user_id, test["id"])) if test else []
        sel = q("SELECT * FROM selections WHERE user_id=%s AND track=%s", (user_id, track), one=True)
        cert = q("SELECT * FROM certifications WHERE user_id=%s AND track=%s", (user_id, track), one=True)
        enrolled = q("SELECT t.title, t.starts_on, t.location FROM training_enrollments e "
                     "JOIN trainings t ON t.id=e.training_id WHERE e.user_id=%s AND t.track=%s "
                     "AND e.status='enrolled' LIMIT 1", (user_id, track), one=True)
        passed = any(a["status"] == "passed" for a in attempts)
        stage = 3 if cert and not cert["revoked"] else 2 if sel else 1 if passed else 0
        open_attempt = next((a for a in attempts if a["status"] == "in_progress" and a["deadline"] > utcnow()), None)
        used = len([a for a in attempts if a["status"] != "in_progress" or a["deadline"] <= utcnow()])
        out.append(dict(track=track, label=TRACKS[track], test=test, stage=stage, selection=sel, cert=cert,
                        enrolled=enrolled, open_attempt=open_attempt,
                        attempts_left=max(0, (test["max_attempts"] if test else 0) - used),
                        last=attempts[0] if attempts else None))
    return out


@app.get("/dashboard")
@login_required()
def dashboard():
    role = g.user["role"]
    if role == "admin":
        return redirect(url_for("admin_home"))
    if role == "trainer":
        return redirect(url_for("trainer_home"))
    if role == "official":
        return redirect(url_for("official_home"))
    profile = q("SELECT * FROM profiles WHERE user_id=%s", (g.user["id"],), one=True)
    progress = track_progress(g.user["id"], profile["tracks"].split(",")) if g.user["status"] == "verified" else []
    flag = q("SELECT * FROM flags WHERE user_id=%s AND status='removed' ORDER BY id DESC LIMIT 1",
             (g.user["id"],), one=True) if g.user["status"] in ("removed", "suspended") else None
    return render_template("dashboard.html", profile=profile, progress=progress, STAGES=STAGES, flag=flag,
                           ID_TYPES=ID_TYPES)


@app.post("/resubmit")
@login_required("graduate")
def resubmit():
    if g.user["status"] != "rejected":
        abort(403)
    profile = q("SELECT * FROM profiles WHERE user_id=%s", (g.user["id"],), one=True)
    types = ("image/jpeg", "image/png", "application/pdf")
    new, old = {}, []
    for key, col, allowed in (("id_doc", "id_file", types), ("degree_doc", "degree_file", types),
                              ("selfie_file", "selfie_file", ("image/jpeg", "image/png"))):
        if request.files.get(key) and request.files[key].filename:
            data, err = read_upload(request.files[key], allowed)
            if err:
                flash(err, "error")
                return redirect(url_for("dashboard"))
            new[col] = store_file(data)
            old.append(profile[col])
    if not new:
        flash("Choose at least one file to replace.", "warn")
        return redirect(url_for("dashboard"))
    sets = ", ".join(f"{c}=%s" for c in new)
    x(f"UPDATE profiles SET {sets}, review_note=NULL WHERE user_id=%s", (*new.values(), g.user["id"]))
    x("UPDATE users SET status='under_review' WHERE id=%s", (g.user["id"],))
    drop_files(old)
    audit("resubmit_documents", target=g.user["id"])
    flash("Documents sent for a fresh review.", "ok")
    return redirect(url_for("dashboard"))


@app.post("/appeal")
@login_required("graduate")
def appeal():
    flag = q("SELECT * FROM flags WHERE user_id=%s AND status='removed' AND appeal_text IS NULL "
             "ORDER BY id DESC LIMIT 1", (g.user["id"],), one=True)
    text = " ".join(request.form.get("appeal_text", "").split())
    if not flag or not 20 <= len(text) <= 1000:
        flash("Write at least 20 characters explaining your side.", "error")
        return redirect(url_for("dashboard"))
    x("UPDATE flags SET appeal_text=%s, appeal_at=%s WHERE id=%s", (text, utcnow(), flag["id"]))
    audit("appeal", target=flag["id"])
    flash("Your appeal has been sent to an administrator.", "ok")
    return redirect(url_for("dashboard"))


def must_be_verified():
    if g.user["status"] != "verified":
        abort(403)


@app.post("/tests/<int:test_id>/start")
@login_required("graduate")
def start_test(test_id):
    must_be_verified()
    test = q("SELECT * FROM tests WHERE id=%s AND active=1", (test_id,), one=True) or abort(404)
    profile = q("SELECT tracks FROM profiles WHERE user_id=%s", (g.user["id"],), one=True)
    if test["track"] not in profile["tracks"].split(","):
        abort(403)
    prog = track_progress(g.user["id"], [test["track"]])[0]
    if prog["open_attempt"]:
        return redirect(url_for("take_test", attempt_id=prog["open_attempt"]["id"]))
    if prog["stage"] >= 1 or prog["attempts_left"] <= 0:
        flash("You cannot start this test again.", "warn")
        return redirect(url_for("dashboard"))
    pool = [r["id"] for r in q("SELECT id FROM questions WHERE track=%s AND active=1", (test["track"],))]
    if len(pool) < test["num_questions"]:
        flash("This test is not ready yet. Please check back soon.", "warn")
        return redirect(url_for("dashboard"))
    chosen = secrets.SystemRandom().sample(pool, test["num_questions"])  # different paper every attempt
    started = utcnow()
    attempt_id = x("INSERT INTO test_attempts (user_id, test_id, started_at, deadline, question_ids, total) "
                   "VALUES (%s,%s,%s,%s,%s,%s)",
                   (g.user["id"], test_id, started, started + timedelta(minutes=test["duration_min"]),
                    json.dumps(chosen), len(chosen)))
    audit("test_start", target=attempt_id)
    return redirect(url_for("take_test", attempt_id=attempt_id))


def own_attempt(attempt_id):
    a = q("SELECT a.*, t.title, t.pass_percent, t.track FROM test_attempts a JOIN tests t ON t.id=a.test_id "
          "WHERE a.id=%s AND a.user_id=%s", (attempt_id, g.user["id"]), one=True)
    return a or abort(404)


@app.get("/attempt/<int:attempt_id>")
@login_required("graduate")
def take_test(attempt_id):
    must_be_verified()
    a = own_attempt(attempt_id)
    if a["status"] != "in_progress" or a["deadline"] <= utcnow():
        return redirect(url_for("dashboard"))
    ids = json.loads(a["question_ids"])
    rows = {r["id"]: r for r in q("SELECT id, body, opt_a, opt_b, opt_c, opt_d FROM questions WHERE id IN %s",
                                  (tuple(ids),))}       # note: the correct answer is never sent
    questions = [rows[i] for i in ids if i in rows]
    remaining = int((a["deadline"] - utcnow()).total_seconds())
    return render_template("test_take.html", attempt=a, questions=questions, remaining=remaining)


@app.post("/attempt/<int:attempt_id>/submit")
@login_required("graduate")
def submit_test(attempt_id):
    must_be_verified()
    a = own_attempt(attempt_id)
    if a["status"] != "in_progress":
        return redirect(url_for("dashboard"))
    now = utcnow()
    ids = json.loads(a["question_ids"])
    keys = {r["id"]: r["correct"] for r in q("SELECT id, correct FROM questions WHERE id IN %s", (tuple(ids),))}
    answers = {str(i): request.form.get(f"q{i}", "") for i in ids}
    score = sum(1 for i in ids if answers[str(i)] == keys.get(i))
    percent = round(100 * score / len(ids), 2)
    late = now > a["deadline"] + timedelta(seconds=30)      # server-side clock decides, 30s network grace
    status = "expired" if late else ("passed" if percent >= a["pass_percent"] else "failed")
    try:
        switches = max(0, min(int(request.form.get("tab_switches", "0")), 999))
    except ValueError:
        switches = 0
    x("UPDATE test_attempts SET submitted_at=%s, answers=%s, score=%s, percent=%s, status=%s, tab_switches=%s "
      "WHERE id=%s", (now, json.dumps(answers), 0 if late else score, 0 if late else percent, status,
                      switches, attempt_id))
    if switches > MAX_TAB_SWITCHES:
        x("INSERT INTO flags (user_id, reason, created_at) VALUES (%s,%s,%s)",
          (g.user["id"], f"Left the test window {switches} times in attempt #{attempt_id}.", now))
    audit("test_submit", target=attempt_id, detail=status)
    flash({"passed": f"Passed with {percent:g}%. You are now in the shortlisting pool.",
           "failed": f"You scored {percent:g}%. The pass mark is {a['pass_percent']}%.",
           "expired": "Time ran out before the paper was submitted."}[status],
          "ok" if status == "passed" else "warn")
    return redirect(url_for("dashboard"))


def active_certs(user_id):
    return q("SELECT * FROM certifications WHERE user_id=%s AND revoked=0 AND expires_at>=CURDATE()", (user_id,))


def eligible_for(profile, duty):
    if duty["eligible_degrees"] and profile["degree_type"] not in duty["eligible_degrees"].split("|"):
        return "Your degree is not on this duty's eligibility list."
    if not duty["min_age"] <= age_on(profile["dob"], duty["start_date"]) <= duty["max_age"]:
        return f"Age must be {duty['min_age']} to {duty['max_age']}."
    return None


@app.get("/duties")
@login_required("graduate")
def duties():
    must_be_verified()
    certs = active_certs(g.user["id"])
    tracks = [c["track"] for c in certs]
    profile = q("SELECT * FROM profiles WHERE user_id=%s", (g.user["id"],), one=True)
    rows = []
    if tracks:
        rows = q("SELECT d.*, u.full_name AS official_name, "
                 "(SELECT status FROM duty_assignments WHERE duty_id=d.id AND user_id=%s) AS my_status, "
                 "(SELECT COUNT(*) FROM duty_assignments WHERE duty_id=d.id AND status IN ('assigned','completed')) AS filled "
                 "FROM duties d JOIN users u ON u.id=d.official_id "
                 "WHERE d.status='open' AND d.end_date>=CURDATE() AND d.track IN %s ORDER BY d.start_date",
                 (tuple(tracks),))
        for d in rows:
            d["blocked"] = eligible_for(profile, d)
    return render_template("duties.html", duties=rows, certified=bool(tracks))


@app.post("/duties/<int:duty_id>/apply")
@login_required("graduate")
def apply_duty(duty_id):
    must_be_verified()
    duty = q("SELECT * FROM duties WHERE id=%s AND status='open' AND end_date>=CURDATE()", (duty_id,), one=True) or abort(404)
    if duty["track"] not in [c["track"] for c in active_certs(g.user["id"])]:
        abort(403)
    profile = q("SELECT * FROM profiles WHERE user_id=%s", (g.user["id"],), one=True)
    problem = eligible_for(profile, duty)
    if problem:
        flash(problem, "error")
    else:
        try:
            x("INSERT INTO duty_assignments (duty_id, user_id, created_at) VALUES (%s,%s,%s)",
              (duty_id, g.user["id"], utcnow()))
            audit("duty_apply", target=duty_id)
            flash("Application sent to the official.", "ok")
        except pymysql.err.IntegrityError:
            flash("You have already applied.", "warn")
    return redirect(url_for("duties"))


@app.get("/id-card")
@login_required("graduate")
def id_card():
    must_be_verified()
    certs = active_certs(g.user["id"])
    if not certs:
        flash("Your digital ID is issued after your first certification.", "warn")
        return redirect(url_for("dashboard"))
    profile = q("SELECT card_token FROM profiles WHERE user_id=%s", (g.user["id"],), one=True)
    url = f"{PUBLIC_URL}/verify/{profile['card_token']}"
    qr = segno.make(url, error="m").svg_inline(scale=5, dark="#2b1773", light=None, border=1) if segno else None
    return render_template("id_card.html", certs=certs, url=url, qr=qr,
                           card_no=f"SS-{g.user['id']:06d}")


@app.get("/verify/<token>")
def verify_card(token):
    if not allow(f"verify:{client_ip()}", 40, 60):
        abort(429)
    if not re.fullmatch(r"[0-9a-f]{32}", token):
        abort(404)
    row = q("SELECT u.id, u.full_name, u.status FROM profiles p JOIN users u ON u.id=p.user_id "
            "WHERE p.card_token=%s", (token,), one=True)
    if not row:
        abort(404)
    certs = active_certs(row["id"])
    valid = row["status"] == "verified" and bool(certs)
    return render_template("verify_public.html", name=mask_name(row["full_name"]), valid=valid, certs=certs,
                           card_no=f"SS-{row['id']:06d}")


# ----------------------------------------------------------------------------
# Admin area
# ----------------------------------------------------------------------------
@app.get("/admin")
@login_required("admin")
def admin_home():
    counts = q("SELECT SUM(status='under_review') review, SUM(status='verified') verified, "
               "SUM(status IN ('removed','suspended')) removed FROM users WHERE role='graduate'", one=True)
    queue = q("SELECT u.id, u.full_name, u.created_at, p.degree_type, p.state FROM users u "
              "JOIN profiles p ON p.user_id=u.id WHERE u.status='under_review' ORDER BY u.created_at LIMIT 100")
    flags = q("SELECT f.*, u.full_name, r.full_name AS raised_name FROM flags f JOIN users u ON u.id=f.user_id "
              "LEFT JOIN users r ON r.id=f.raised_by WHERE f.status='open' ORDER BY f.id DESC LIMIT 100")
    appeals = q("SELECT f.*, u.full_name FROM flags f JOIN users u ON u.id=f.user_id WHERE f.status='removed' "
                "AND f.appeal_text IS NOT NULL AND f.appeal_decision IS NULL ORDER BY f.appeal_at")
    tests = q("SELECT t.*, (SELECT COUNT(*) FROM selections s WHERE s.test_id=t.id) AS selected, "
              "(SELECT COUNT(DISTINCT a.user_id) FROM test_attempts a WHERE a.test_id=t.id AND a.status='passed') AS passed "
              "FROM tests t WHERE t.active=1")
    return render_template("admin.html", counts=counts, queue=queue, flags=flags, appeals=appeals, tests=tests)


@app.get("/admin/review/<int:uid>")
@login_required("admin")
def admin_review(uid):
    row = q("SELECT u.*, p.* FROM users u JOIN profiles p ON p.user_id=u.id WHERE u.id=%s AND u.role='graduate'",
            (uid,), one=True) or abort(404)
    row["age"] = age_on(row["dob"])
    audit("review_open", target=uid)
    return render_template("admin_review.html", r=row, ID_TYPES=ID_TYPES)


@app.get("/admin/file/<int:uid>/<kind>")
@login_required("admin")
def admin_file(uid, kind):
    col = {"id": "id_file", "degree": "degree_file", "selfie": "selfie_file"}.get(kind) or abort(404)
    prof = q(f"SELECT {col} AS f FROM profiles WHERE user_id=%s", (uid,), one=True) or abort(404)
    data = load_file(prof["f"]) or abort(404)
    audit("view_document", target=uid, detail=kind)
    return Response(data, mimetype=sniff(data) or "application/octet-stream",
                    headers={"Content-Disposition": "inline", "Cache-Control": "no-store"})


@app.post("/admin/review/<int:uid>")
@login_required("admin")
def admin_decide(uid):
    user = q("SELECT * FROM users WHERE id=%s AND role='graduate' AND status='under_review'", (uid,), one=True) or abort(404)
    decision = request.form.get("decision")
    note = " ".join(request.form.get("note", "").split())[:500]
    if decision == "approve":
        if not all(request.form.get(c) == "on" for c in ("c_name", "c_face", "c_degree", "c_id")):
            flash("Tick all four checks before approving.", "error")
            return redirect(url_for("admin_review", uid=uid))
        x("UPDATE users SET status='verified' WHERE id=%s", (uid,))
        x("UPDATE profiles SET review_note=%s, reviewed_by=%s, reviewed_at=%s WHERE user_id=%s",
          (note or None, g.user["id"], utcnow(), uid))
        subject, body = "SaarthiSeva: you are verified", "Your documents are verified. Log in to take your test."
    elif decision == "reject":
        if len(note) < 10:
            flash("Tell the applicant what to fix (at least 10 characters).", "error")
            return redirect(url_for("admin_review", uid=uid))
        x("UPDATE users SET status='rejected' WHERE id=%s", (uid,))
        x("UPDATE profiles SET review_note=%s, reviewed_by=%s, reviewed_at=%s WHERE user_id=%s",
          (note, g.user["id"], utcnow(), uid))
        subject, body = "SaarthiSeva: action needed", f"We could not verify your documents.\n\nReviewer note: {note}\n\nLog in to upload clearer files."
    else:
        abort(400)
    audit(f"review_{decision}", target=uid)
    try:
        send_email(user["email"], subject, body)
    except Exception:
        log.exception("decision email failed")
    flash("Decision saved.", "ok")
    return redirect(url_for("admin_home"))


@app.post("/admin/select")
@login_required("admin")
def admin_select():
    test = q("SELECT * FROM tests WHERE id=%s", (request.form.get("test_id", type=int),), one=True) or abort(404)
    top_n = request.form.get("top_n", type=int) or 0
    if not 1 <= top_n <= 500:
        flash("Choose a number between 1 and 500.", "error")
        return redirect(url_for("admin_home"))
    rows = q("SELECT a.user_id, MAX(a.percent) AS best, MIN(a.submitted_at) AS first_pass FROM test_attempts a "
             "JOIN users u ON u.id=a.user_id WHERE a.test_id=%s AND a.status='passed' AND u.status='verified' "
             "AND a.user_id NOT IN (SELECT user_id FROM selections WHERE track=%s) "
             "GROUP BY a.user_id ORDER BY best DESC, first_pass ASC LIMIT %s", (test["id"], test["track"], top_n))
    start = q("SELECT COUNT(*) c FROM selections WHERE track=%s", (test["track"],), one=True)["c"]
    for i, r in enumerate(rows, start=1):
        x("INSERT INTO selections (user_id, test_id, track, rank_no, score_percent, selected_by, created_at) "
          "VALUES (%s,%s,%s,%s,%s,%s,%s)",
          (r["user_id"], test["id"], test["track"], start + i, r["best"], g.user["id"], utcnow()))
    audit("select_top", target=test["id"], detail=f"{len(rows)} selected")
    flash(f"{len(rows)} candidates shortlisted for training.", "ok")
    return redirect(url_for("admin_home"))


@app.post("/admin/flags/<int:flag_id>")
@login_required("admin")
def admin_flag(flag_id):
    flag = q("SELECT * FROM flags WHERE id=%s", (flag_id,), one=True) or abort(404)
    action = request.form.get("action")
    now = utcnow()
    if action == "remove" and flag["status"] == "open":
        x("UPDATE users SET status='removed' WHERE id=%s AND role='graduate'", (flag["user_id"],))
        x("UPDATE certifications SET revoked=1 WHERE user_id=%s", (flag["user_id"],))
        x("UPDATE flags SET status='removed', resolved_by=%s, resolved_at=%s WHERE id=%s", (g.user["id"], now, flag_id))
    elif action == "clear" and flag["status"] == "open":
        x("UPDATE flags SET status='cleared', resolved_by=%s, resolved_at=%s WHERE id=%s", (g.user["id"], now, flag_id))
    elif action in ("grant", "uphold") and flag["status"] == "removed" and flag["appeal_text"] and not flag["appeal_decision"]:
        if action == "grant":
            x("UPDATE users SET status='verified' WHERE id=%s", (flag["user_id"],))
            x("UPDATE certifications SET revoked=0 WHERE user_id=%s", (flag["user_id"],))
        x("UPDATE flags SET appeal_decision=%s, resolved_by=%s, resolved_at=%s WHERE id=%s",
          ("granted" if action == "grant" else "upheld", g.user["id"], now, flag_id))
    else:
        abort(400)
    audit(f"flag_{action}", target=flag_id)
    flash("Saved.", "ok")
    return redirect(url_for("admin_home"))


@app.get("/admin/audit")
@login_required("admin")
def admin_audit():
    rows = q("SELECT l.*, u.full_name FROM audit_logs l LEFT JOIN users u ON u.id=l.actor_id "
             "ORDER BY l.id DESC LIMIT 300")
    return render_template("admin_audit.html", rows=rows)


# ----------------------------------------------------------------------------
# Trainer area (the trainer takes responsibility for who is certified)
# ----------------------------------------------------------------------------
@app.get("/trainer")
@login_required("trainer")
def trainer_home():
    rows = q("SELECT t.*, (SELECT COUNT(*) FROM training_enrollments e WHERE e.training_id=t.id) AS enrolled "
             "FROM trainings t WHERE t.trainer_id=%s ORDER BY t.starts_on DESC", (g.user["id"],))
    return render_template("trainer.html", trainings=rows)


@app.post("/trainer/trainings")
@login_required("trainer")
def trainer_create():
    f = request.form
    try:
        starts = date.fromisoformat(f.get("starts_on", ""))
        capacity = int(f.get("capacity", ""))
    except ValueError:
        abort(400)
    title, place = " ".join(f.get("title", "").split()), " ".join(f.get("location", "").split())
    if f.get("track") not in TRACKS or not 3 <= len(title) <= 150 or not 3 <= len(place) <= 150 \
            or not 1 <= capacity <= 500 or starts < date.today():
        flash("Check the training details and try again.", "error")
        return redirect(url_for("trainer_home"))
    tid = x("INSERT INTO trainings (title, track, trainer_id, starts_on, location, capacity, created_at) "
            "VALUES (%s,%s,%s,%s,%s,%s,%s)", (title, f["track"], g.user["id"], starts, place, capacity, utcnow()))
    audit("training_create", target=tid)
    return redirect(url_for("trainer_training", tid=tid))


def own_training(tid):
    return q("SELECT * FROM trainings WHERE id=%s AND trainer_id=%s", (tid, g.user["id"]), one=True) or abort(404)


@app.get("/trainer/training/<int:tid>")
@login_required("trainer")
def trainer_training(tid):
    t = own_training(tid)
    candidates = q("SELECT u.id, u.full_name, s.rank_no, s.score_percent, p.district, p.state FROM selections s "
                   "JOIN users u ON u.id=s.user_id JOIN profiles p ON p.user_id=u.id "
                   "WHERE s.track=%s AND u.status='verified' "
                   "AND NOT EXISTS (SELECT 1 FROM certifications c WHERE c.user_id=u.id AND c.track=s.track AND c.revoked=0) "
                   "AND NOT EXISTS (SELECT 1 FROM training_enrollments e JOIN trainings tt ON tt.id=e.training_id "
                   "WHERE e.user_id=u.id AND tt.track=s.track AND e.status='enrolled') "
                   "ORDER BY s.rank_no LIMIT 300", (t["track"],))
    enrolled = q("SELECT u.id, u.full_name, e.status FROM training_enrollments e JOIN users u ON u.id=e.user_id "
                 "WHERE e.training_id=%s ORDER BY u.full_name", (tid,))
    return render_template("trainer_training.html", t=t, candidates=candidates, enrolled=enrolled,
                           free=t["capacity"] - len(enrolled))


def posted_ids(name):
    return sorted({int(v) for v in request.form.getlist(name) if v.isdigit()})


@app.post("/trainer/training/<int:tid>/enroll")
@login_required("trainer")
def trainer_enroll(tid):
    t = own_training(tid)
    ids = posted_ids("user_ids")
    have = q("SELECT COUNT(*) c FROM training_enrollments WHERE training_id=%s", (tid,), one=True)["c"]
    added = 0
    for uid in ids[:max(0, t["capacity"] - have)]:
        ok = q("SELECT 1 FROM selections s JOIN users u ON u.id=s.user_id WHERE s.user_id=%s AND s.track=%s "
               "AND u.status='verified'", (uid, t["track"]), one=True)
        if ok:
            try:
                x("INSERT INTO training_enrollments (training_id, user_id, updated_at) VALUES (%s,%s,%s)",
                  (tid, uid, utcnow()))
                added += 1
            except pymysql.err.IntegrityError:
                pass
    audit("training_enroll", target=tid, detail=f"{added} added")
    flash(f"{added} candidates enrolled.", "ok")
    return redirect(url_for("trainer_training", tid=tid))


@app.post("/trainer/training/<int:tid>/result")
@login_required("trainer")
def trainer_result(tid):
    t = own_training(tid)
    ids, action = posted_ids("user_ids"), request.form.get("action")
    if action == "certify" and request.form.get("responsibility") != "on":
        flash("Confirm that you take responsibility for these candidates.", "error")
        return redirect(url_for("trainer_training", tid=tid))
    if action not in ("certify", "fail") or not ids:
        flash("Select at least one candidate.", "warn")
        return redirect(url_for("trainer_training", tid=tid))
    done = 0
    for uid in ids:
        enr = q("SELECT 1 FROM training_enrollments WHERE training_id=%s AND user_id=%s AND status='enrolled'",
                (tid, uid), one=True)
        if not enr:
            continue
        if action == "certify":
            x("INSERT INTO certifications (user_id, track, training_id, certified_by, issued_at, expires_at) "
              "VALUES (%s,%s,%s,%s,CURDATE(),CURDATE()+INTERVAL %s DAY) ON DUPLICATE KEY UPDATE "
              "training_id=VALUES(training_id), certified_by=VALUES(certified_by), issued_at=CURDATE(), "
              "expires_at=CURDATE()+INTERVAL %s DAY, revoked=0",
              (uid, t["track"], tid, g.user["id"], CERT_VALID_DAYS, CERT_VALID_DAYS))
            x("UPDATE profiles SET card_token=%s WHERE user_id=%s AND card_token IS NULL",
              (secrets.token_hex(16), uid))
        x("UPDATE training_enrollments SET status=%s, updated_at=%s WHERE training_id=%s AND user_id=%s",
          ("completed" if action == "certify" else "failed", utcnow(), tid, uid))
        audit(f"training_{action}", target=uid, detail=f"training {tid}")
        done += 1
    flash(f"{done} candidates updated.", "ok")
    return redirect(url_for("trainer_training", tid=tid))


# ----------------------------------------------------------------------------
# Official area
# ----------------------------------------------------------------------------
@app.get("/official")
@login_required("official")
def official_home():
    rows = q("SELECT d.*, (SELECT COUNT(*) FROM duty_assignments a WHERE a.duty_id=d.id AND a.status='applied') AS applied, "
             "(SELECT COUNT(*) FROM duty_assignments a WHERE a.duty_id=d.id AND a.status IN ('assigned','completed')) AS filled "
             "FROM duties d WHERE d.official_id=%s ORDER BY d.start_date DESC", (g.user["id"],))
    return render_template("official.html", duties=rows, STATES=STATES, DEGREES=DEGREES)


@app.post("/official/duties")
@login_required("official")
def official_create():
    f = request.form
    try:
        start, end = date.fromisoformat(f.get("start_date", "")), date.fromisoformat(f.get("end_date", ""))
        slots, pay = int(f.get("slots", "")), int(f.get("pay_per_day", ""))
        lo, hi = int(f.get("min_age", "18")), int(f.get("max_age", "60"))
    except ValueError:
        abort(400)
    title, desc = " ".join(f.get("title", "").split()), f.get("description", "").strip()
    district = " ".join(f.get("district", "").split())
    degrees = [d for d in f.getlist("eligible_degrees") if d in DEGREES]
    if f.get("track") not in TRACKS or f.get("state") not in STATES or not 3 <= len(title) <= 150 \
            or not 10 <= len(desc) <= 3000 or not 2 <= len(district) <= 60 or start < date.today() \
            or end < start or not 1 <= slots <= 5000 or not 0 <= pay <= 20000 or not 18 <= lo <= hi <= 70:
        flash("Check the duty details and try again.", "error")
        return redirect(url_for("official_home"))
    did = x("INSERT INTO duties (official_id, title, description, track, state, district, start_date, end_date, "
            "slots, pay_per_day, eligible_degrees, min_age, max_age, created_at) "
            "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
            (g.user["id"], title, desc, f["track"], f["state"], district, start, end, slots, pay,
             "|".join(degrees) or None, lo, hi, utcnow()))
    audit("duty_create", target=did)
    flash("Duty posted. Certified graduates can now apply.", "ok")
    return redirect(url_for("official_duty", did=did))


def own_duty(did):
    return q("SELECT * FROM duties WHERE id=%s AND official_id=%s", (did, g.user["id"]), one=True) or abort(404)


@app.get("/official/duty/<int:did>")
@login_required("official")
def official_duty(did):
    d = own_duty(did)
    people = q("SELECT a.*, u.full_name, p.degree_type, p.degree_subject, p.district, "
               "(SELECT ROUND(AVG(rating),1) FROM duty_assignments r WHERE r.user_id=u.id AND r.rating IS NOT NULL) AS avg_rating, "
               "(SELECT COUNT(*) FROM duty_assignments r WHERE r.user_id=u.id AND r.status='completed') AS past "
               "FROM duty_assignments a JOIN users u ON u.id=a.user_id JOIN profiles p ON p.user_id=u.id "
               "WHERE a.duty_id=%s AND u.status='verified' ORDER BY a.created_at", (did,))
    filled = len([p for p in people if p["status"] in ("assigned", "completed")])
    return render_template("official_duty.html", d=d, people=people, left=d["slots"] - filled)


@app.post("/official/duty/<int:did>/assign")
@login_required("official")
def official_assign(did):
    d = own_duty(did)
    filled = q("SELECT COUNT(*) c FROM duty_assignments WHERE duty_id=%s AND status IN ('assigned','completed')",
               (did,), one=True)["c"]
    done = 0
    for uid in posted_ids("user_ids")[:max(0, d["slots"] - filled)]:
        clash = q("SELECT 1 FROM duty_assignments a JOIN duties o ON o.id=a.duty_id WHERE a.user_id=%s "
                  "AND a.status='assigned' AND o.start_date<=%s AND o.end_date>=%s", (uid, d["end_date"], d["start_date"]), one=True)
        ready = q("SELECT 1 FROM duty_assignments a JOIN users u ON u.id=a.user_id JOIN certifications c "
                  "ON c.user_id=u.id AND c.track=%s AND c.revoked=0 AND c.expires_at>=%s "
                  "WHERE a.duty_id=%s AND a.user_id=%s AND a.status='applied' AND u.status='verified'",
                  (d["track"], d["end_date"], did, uid), one=True)
        if ready and not clash:
            x("UPDATE duty_assignments SET status='assigned' WHERE duty_id=%s AND user_id=%s", (did, uid))
            audit("duty_assign", target=did, detail=f"user {uid}")
            done += 1
    flash(f"{done} assigned." + (" Some were skipped (date clash or certificate expiring)." if done < len(posted_ids('user_ids')) else ""), "ok")
    return redirect(url_for("official_duty", did=did))


@app.post("/official/duty/<int:did>/complete/<int:uid>")
@login_required("official")
def official_complete(did, uid):
    own_duty(did)
    rating = request.form.get("rating", type=int)
    if rating not in (1, 2, 3, 4, 5):
        abort(400)
    x("UPDATE duty_assignments SET status='completed', rating=%s, feedback=%s WHERE duty_id=%s AND user_id=%s "
      "AND status='assigned'", (rating, " ".join(request.form.get("feedback", "").split())[:300] or None, did, uid))
    audit("duty_complete", target=did, detail=f"user {uid} rated {rating}")
    flash("Duty marked complete.", "ok")
    return redirect(url_for("official_duty", did=did))


@app.post("/official/duty/<int:did>/report/<int:uid>")
@login_required("official")
def official_report(did, uid):
    own_duty(did)
    reason = " ".join(request.form.get("reason", "").split())
    if not 10 <= len(reason) <= 500 or not q("SELECT 1 FROM duty_assignments WHERE duty_id=%s AND user_id=%s",
                                             (did, uid), one=True):
        flash("Describe the concern in at least 10 characters.", "error")
    else:
        x("INSERT INTO flags (user_id, raised_by, duty_id, reason, created_at) VALUES (%s,%s,%s,%s,%s)",
          (uid, g.user["id"], did, reason, utcnow()))
        audit("flag_raise", target=uid, detail=f"duty {did}")
        flash("Reported to the administrators for review.", "ok")
    return redirect(url_for("official_duty", did=did))


# ----------------------------------------------------------------------------
# Errors
# ----------------------------------------------------------------------------
ERRORS = {400: ("Request not accepted", "The form expired or was incomplete. Go back, refresh the page and try again."),
          403: ("Not allowed", "Your account cannot open this page."),
          404: ("Page not found", "The page you are looking for does not exist."),
          413: ("File too large", "Each file must be 2 MB or smaller."),
          429: ("Too many requests", "Please wait a few minutes before trying again."),
          500: ("Something went wrong", "We logged the problem. Please try again in a moment.")}


def make_handler(code):
    def handler(_e):
        title, text = ERRORS[code]
        return render_template("error.html", code=code, title=title, text=text), code
    return handler


for _code in ERRORS:
    app.register_error_handler(_code, make_handler(_code))


# ----------------------------------------------------------------------------
# Command line: database setup, sample tests, staff accounts
# ----------------------------------------------------------------------------
@app.cli.command("init-db")
def init_db_cmd():
    """Create the database and all tables from schema.sql."""
    conn = pymysql.connect(host=os.getenv("DB_HOST", "127.0.0.1"), port=int(os.getenv("DB_PORT", "3306")),
                           user=need("DB_USER"), password=os.getenv("DB_PASSWORD", ""), charset="utf8mb4")
    sql = "\n".join(l for l in (BASE_DIR / "schema.sql").read_text().splitlines() if not l.strip().startswith("--"))
    with conn.cursor() as cur:
        for stmt in filter(None, (s.strip() for s in sql.split(";"))):
            cur.execute(stmt)
    conn.commit()
    conn.close()
    click.echo("Database ready.")


SEED = {
    "election": ("Election duty readiness test", [
        ("Who is in charge of a polling station on polling day?", "Returning Officer", "Presiding Officer", "District Magistrate", "Booth agent", "b"),
        ("What is the minimum age to vote in India?", "16 years", "18 years", "21 years", "25 years", "b"),
        ("On which finger is indelible ink applied to a voter?", "Left index finger", "Right thumb", "Left thumb", "Right little finger", "a"),
        ("VVPAT stands for:", "Voter Verified Paper Audit Trail", "Voting Validation Printed Authority Token", "Voter Verifiable Paper Audit Trail", "Verified Voter Polling Audit Terminal", "c"),
        ("Election staff on duty must remain:", "Supportive of one party", "Politically neutral", "Silent about all rules", "Away from the polling station", "b"),
        ("Campaigning is not allowed within what distance of a polling station?", "10 metres", "50 metres", "100 metres", "500 metres", "c"),
        ("A voter asks you who another person voted for. You should:", "Tell them", "Refuse; the vote is secret", "Ask the agent", "Check the machine", "b"),
        ("You notice a rule being broken at your booth. First, you should:", "Ignore it", "Post it online", "Report to the Presiding Officer", "Argue with the person", "c"),
        ("Are mobile phones allowed inside the voting compartment?", "Yes, for photos", "Yes, for calls", "Only for officials' friends", "No", "d"),
        ("The Model Code of Conduct applies:", "Only on polling day", "From the announcement of the schedule until results", "Only during counting", "Only for candidates' families", "b"),
        ("If a voter's identity is doubtful, staff should:", "Reject them without checking", "Follow the approved ID verification procedure", "Ask for a payment", "Send them home", "b"),
        ("Election duty orders and instructions should be:", "Followed as issued by the authority", "Changed to suit your convenience", "Shared on social media", "Ignored if inconvenient", "a"),
    ]),
    "survey": ("Survey and census readiness test", [
        ("Before the first question you should:", "Start immediately", "Explain the purpose and get consent", "Ask for payment", "Take a photo of the home", "b"),
        ("A respondent refuses to answer. You should:", "Persuade them harder", "Fill in a guess", "Respect it and record a refusal", "Skip the household silently", "c"),
        ("Personal information collected in a survey must be:", "Shared widely", "Kept confidential", "Posted online", "Sold", "b"),
        ("Which is a leading question?", "How do you travel to work?", "Don't you agree the bus service is terrible?", "How many people live here?", "What is your age?", "b"),
        ("You must record answers:", "Exactly as the respondent gives them", "As you think they meant", "After editing for neatness", "Based on a neighbour's view", "a"),
        ("Inventing a response to finish faster is:", "Smart", "Acceptable near deadlines", "Serious misconduct", "Normal practice", "c"),
        ("The selected household is not at home. You should:", "Replace it with a nearby one", "Return at another time", "Invent the data", "Ask a neighbour to answer", "b"),
        ("Sensitive questions should be asked:", "Loudly in public", "Neutrally and privately", "By a stranger", "Only in writing on a wall", "b"),
        ("Before submitting forms you should:", "Double-check the entries", "Leave blanks", "Overwrite old data", "Photograph neighbours", "a"),
        ("The respondent is a minor. You should:", "Interview without anyone", "Follow guidelines and get guardian consent", "Skip consent", "Offer a reward", "b"),
        ("Deadlines matter, but you must never:", "Check your work", "Compromise the accuracy of the data", "Plan your route", "Carry your ID card", "b"),
        ("Your digital ID card should be:", "Shown to the respondent on request", "Hidden at all times", "Lent to a friend", "Used only at home", "a"),
    ]),
}


@app.cli.command("seed")
def seed_cmd():
    """Add the two sample tests and their question banks."""
    with app.app_context():
        for track, (title, qs) in SEED.items():
            if q("SELECT 1 FROM tests WHERE track=%s", (track,), one=True):
                continue
            x("INSERT INTO tests (title, track, duration_min, num_questions, pass_percent, max_attempts) "
              "VALUES (%s,%s,15,10,60,2)", (title, track))
            for body, a, b, c, d, ok in qs:
                x("INSERT INTO questions (track, body, opt_a, opt_b, opt_c, opt_d, correct) VALUES (%s,%s,%s,%s,%s,%s,%s)",
                  (track, body, a, b, c, d, ok))
        click.echo("Sample tests added. Replace them with your department's real question bank.")


@app.cli.command("create-staff")
@click.argument("email")
@click.argument("name")
@click.argument("role", type=click.Choice(["admin", "trainer", "official"]))
def create_staff_cmd(email, name, role):
    """Create a staff account. Staff cannot register on the public site."""
    pw = getpass.getpass("Password: ")
    problems = password_problems(pw, email, name)
    if problems or pw != getpass.getpass("Repeat password: "):
        raise click.ClickException("Password needs " + ", ".join(problems) if problems else "Passwords differ.")
    secret = base64.b32encode(secrets.token_bytes(20)).decode()
    with app.app_context():
        x("INSERT INTO users (role, full_name, email, password_hash, totp_secret, email_verified, status) "
          "VALUES (%s,%s,%s,%s,%s,1,'verified')", (role, name, email.lower(), generate_password_hash(pw), secret))
    uri = f"otpauth://totp/SaarthiSeva:{quote(email)}?secret={secret}&issuer=SaarthiSeva"
    click.echo(f"\nCreated {role}. Add this to an authenticator app (Google Authenticator, Authy...):\n"
               f"  secret: {secret}\n  uri:    {uri}\n")


if __name__ == "__main__":
    app.run(debug=False)
