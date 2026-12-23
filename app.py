import getpass
import hmac
import logging
import os
import re
import secrets
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from functools import wraps
from urllib.parse import urlparse

from flask import (
    Flask,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

# ---------------------------------------------------------------------------
# Konstanta & Konfigurasi Keamanan Dasar
# ---------------------------------------------------------------------------
ALLOWED_ROLES = {"admin", "user"}
ALLOWED_STATUSES = ["Pending", "Confirmed", "Completed", "Cancelled"]
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_WINDOW_SECONDS = 120
LOCKOUT_DURATION_SECONDS = 60

_login_attempts_lock = threading.Lock()
_failed_login_attempts: dict[str, list[float]] = {}
_lockouts: dict[str, float] = {}

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("wddstory")


def utc_now_str() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def is_valid_password(password: str) -> tuple[bool, str]:
    """Memeriksa kebijakan password sederhana (minimal 8 karakter, huruf & angka)."""
    if not password or len(password) < 8:
        return False, "Password minimal harus terdiri dari 8 karakter."
    if not re.search(r"[A-Za-z]", password):
        return False, "Password harus mengandung minimal satu huruf."
    if not re.search(r"\d", password):
        return False, "Password harus mengandung minimal satu angka."
    return True, ""


def mask_phone(phone: str) -> str:
    """Menyamarkan sebagian nomor kontak untuk role non-admin (least privilege)."""
    digits = re.sub(r"\s+", "", phone or "")
    if len(digits) <= 6:
        return "****"
    return f"{digits[:4]}-****-{digits[-4:]}"


def is_safe_next_url(target: str | None) -> bool:
    """Mencegah open redirect setelah login."""
    if not target:
        return False
    parsed = urlparse(target)
    return parsed.scheme == "" and parsed.netloc == "" and target.startswith("/")


def generate_booking_code() -> str:
    today = datetime.now(timezone.utc).strftime("%Y%m%d")
    suffix = secrets.token_hex(2).upper()
    return f"WDD-{today}-{suffix}"


def _attempt_key(username: str) -> str:
    ip = request.remote_addr or "unknown"
    return f"{ip}:{username.lower().strip()}"


def _is_locked_out(key: str) -> int:
    now = time.time()
    with _login_attempts_lock:
        until = _lockouts.get(key, 0.0)
        if until > now:
            return int(until - now) + 1
        if key in _lockouts:
            del _lockouts[key]
    return 0


def _record_failed_attempt(key: str) -> None:
    now = time.time()
    with _login_attempts_lock:
        attempts = [
            ts for ts in _failed_login_attempts.get(key, [])
            if now - ts <= LOCKOUT_WINDOW_SECONDS
        ]
        attempts.append(now)
        if len(attempts) >= MAX_FAILED_ATTEMPTS:
            _lockouts[key] = now + LOCKOUT_DURATION_SECONDS
            _failed_login_attempts.pop(key, None)
        else:
            _failed_login_attempts[key] = attempts


def _clear_failed_attempts(key: str) -> None:
    with _login_attempts_lock:
        _failed_login_attempts.pop(key, None)
        _lockouts.pop(key, None)


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__)

    # Secret management: seluruh secret dibaca dari environment variable.
    env_secret_key = os.environ.get("SECRET_KEY", "").strip()
    secret_from_env = bool(env_secret_key)
    if not env_secret_key:
        logger.warning(
            "SECRET_KEY tidak diset melalui environment variable. "
            "Menggunakan kunci sementara acak untuk sesi saat ini."
        )
        env_secret_key = secrets.token_hex(32)

    data_dir = os.environ.get("DATA_DIR", "data").strip() or "data"
    db_path = os.path.join(data_dir, "wddstory.db")
    cookie_secure = os.environ.get("COOKIE_SECURE", "false").lower() == "true"

    app.config.from_mapping(
        SECRET_KEY=env_secret_key,
        SECRET_FROM_ENV=secret_from_env,
        DATA_DIR=data_dir,
        DATABASE=db_path,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=cookie_secure,
        PERMANENT_SESSION_LIFETIME=timedelta(hours=2),
        MAX_CONTENT_LENGTH=1 * 1024 * 1024,  # 1 MB request limit
    )

    if test_config:
        app.config.update(test_config)
        if "DATABASE" in test_config:
            parent = os.path.dirname(test_config["DATABASE"])
            if parent:
                os.makedirs(parent, exist_ok=True)
    else:
        os.makedirs(app.config["DATA_DIR"], exist_ok=True)

    # -----------------------------------------------------------------------
    # Database Helper (SQLite dengan Parameterized Queries)
    # -----------------------------------------------------------------------
    def get_db() -> sqlite3.Connection:
        if "db" not in g:
            conn = sqlite3.connect(app.config["DATABASE"], timeout=10)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.execute("PRAGMA busy_timeout = 5000;")
            g.db = conn
        return g.db

    @app.teardown_appcontext
    def close_db(_exc=None) -> None:
        conn = g.pop("db", None)
        if conn is not None:
            conn.close()

    def write_security_log(
        action: str,
        status: str,
        details: str = "",
        username: str | None = None,
        role: str | None = None,
    ) -> None:
        actor = username if username is not None else session.get("username", "anonymous")
        actor_role = role if role is not None else session.get("role", "guest")
        ip_addr = request.remote_addr or "unknown"
        endpoint = request.path
        try:
            db = get_db()
            db.execute(
                """
                INSERT INTO security_logs
                    (timestamp, username, role, action, endpoint, ip_address, status, details)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (utc_now_str(), actor, actor_role, action, endpoint, ip_addr, status, details),
            )
            db.commit()
        except sqlite3.Error as err:
            logger.error("Gagal mencatat security log: %s", err)

        logger.info(
            "AUDIT user=%s role=%s action=%s status=%s path=%s ip=%s details=%s",
            actor, actor_role, action, status, endpoint, ip_addr, details,
        )

    def init_db() -> None:
        db_dir = os.path.dirname(app.config["DATABASE"])
        if db_dir:
            os.makedirs(db_dir, exist_ok=True)

        conn = sqlite3.connect(app.config["DATABASE"], timeout=10)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA busy_timeout = 5000;")

            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    full_name TEXT NOT NULL,
                    role TEXT NOT NULL CHECK(role IN ('admin', 'user')),
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS packages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL UNIQUE,
                    description TEXT NOT NULL,
                    price INTEGER NOT NULL CHECK(price >= 0),
                    duration_hours INTEGER NOT NULL CHECK(duration_hours > 0),
                    deliverables TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS bookings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    booking_code TEXT NOT NULL UNIQUE,
                    couple_name TEXT NOT NULL,
                    event_date TEXT NOT NULL,
                    venue TEXT NOT NULL,
                    package_id INTEGER NOT NULL,
                    contact_phone TEXT NOT NULL,
                    notes TEXT DEFAULT '',
                    status TEXT NOT NULL CHECK(status IN ('Pending', 'Confirmed', 'Completed', 'Cancelled')),
                    created_by INTEGER,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY (package_id) REFERENCES packages (id) ON DELETE RESTRICT,
                    FOREIGN KEY (created_by) REFERENCES users (id) ON DELETE SET NULL
                );

                CREATE TABLE IF NOT EXISTS security_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    username TEXT NOT NULL,
                    role TEXT NOT NULL,
                    action TEXT NOT NULL,
                    endpoint TEXT NOT NULL,
                    ip_address TEXT NOT NULL,
                    status TEXT NOT NULL,
                    details TEXT DEFAULT ''
                );
                """
            )

            # Seed paket Wedding Content Creator jika belum ada
            pkg_count = conn.execute("SELECT COUNT(*) FROM packages").fetchone()[0]
            now = utc_now_str()
            if pkg_count == 0:
                sample_packages = [
                    (
                        "Intimate Akad",
                        "Dokumentasi vertikal fokus pada prosesi akad atau sangjit secara hangat dan candid.",
                        2500000,
                        4,
                        "100+ raw vertical clips, 1 edited Reel (45–60 detik), pengiriman 24 jam",
                        now,
                    ),
                    (
                        "Silver Story",
                        "Cocok untuk resepsi sederhana dengan liputan behind-the-scenes dan Instagram Story.",
                        4200000,
                        6,
                        "180+ raw vertical clips, 1 Highlight Reel, 10 Instagram Story siap unggah",
                        now,
                    ),
                    (
                        "Gold Reel",
                        "Paket favorit untuk akad hingga resepsi dengan teaser same-day di hari acara.",
                        6500000,
                        10,
                        "300+ raw clips, 2 edited Reels, 1 same-day teaser, folder cloud rapi",
                        now,
                    ),
                    (
                        "Platinum Full Day",
                        "Liputan penuh seharian bersama 2 content creator dari persiapan hingga after-party.",
                        9800000,
                        14,
                        "2 creators, unlimited raw clips, 4 edited Reels, IG Story takeover",
                        now,
                    ),
                ]
                conn.executemany(
                    """
                    INSERT INTO packages (name, description, price, duration_hours, deliverables, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    sample_packages,
                )

            # Bootstrap akun ADMIN & USER murni dari Environment Variable (tanpa hard-coded password)
            _bootstrap_user(
                conn,
                username_env="ADMIN_USERNAME",
                default_username="admin",
                password_env="ADMIN_PASSWORD",
                full_name="Administrator WDD.Story",
                role="admin",
            )
            _bootstrap_user(
                conn,
                username_env="USER_USERNAME",
                default_username="viewer",
                password_env="USER_PASSWORD",
                full_name="Tim Viewer (Read-Only)",
                role="user",
            )

            # Seed contoh booking jika tabel masih kosong
            booking_count = conn.execute("SELECT COUNT(*) FROM bookings").fetchone()[0]
            if booking_count == 0:
                pkg_rows = {
                    row["name"]: row["id"]
                    for row in conn.execute("SELECT id, name FROM packages").fetchall()
                }
                admin_row = conn.execute(
                    "SELECT id FROM users WHERE role = 'admin' ORDER BY id LIMIT 1"
                ).fetchone()
                creator_id = admin_row["id"] if admin_row else None

                sample_bookings = [
                    (
                        "WDD-20261201-A1B2",
                        "Raka & Nadya",
                        "2027-01-17",
                        "Glass House, Bandung",
                        pkg_rows["Gold Reel"],
                        "081234567890",
                        "Request transisi outfit akad ke resepsi dan POV tamu.",
                        "Confirmed",
                        creator_id,
                        now,
                        now,
                    ),
                    (
                        "WDD-20261205-C3D4",
                        "Dimas & Citra",
                        "2027-02-14",
                        "Taman Bhagawan, Bali",
                        pkg_rows["Platinum Full Day"],
                        "081987654321",
                        "Acara outdoor sunset, butuh 2 creator untuk angle berbeda.",
                        "Pending",
                        creator_id,
                        now,
                        now,
                    ),
                    (
                        "WDD-20261120-E5F6",
                        "Bagas & Alya",
                        "2026-12-12",
                        "Plataran Menteng, Jakarta",
                        pkg_rows["Intimate Akad"],
                        "085611223344",
                        "Akad intimate 80 tamu, nuansa warm vintage.",
                        "Completed",
                        creator_id,
                        now,
                        now,
                    ),
                    (
                        "WDD-20261128-G7H8",
                        "Fajar & Keisya",
                        "2027-03-06",
                        "The Trans Luxury, Bandung",
                        pkg_rows["Silver Story"],
                        "082199887766",
                        "Reschedule menunggu konfirmasi ketersediaan ballroom.",
                        "Cancelled",
                        creator_id,
                        now,
                        now,
                    ),
                ]
                conn.executemany(
                    """
                    INSERT INTO bookings (
                        booking_code, couple_name, event_date, venue, package_id,
                        contact_phone, notes, status, created_by, created_at, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    sample_bookings,
                )

            conn.commit()
        finally:
            conn.close()

    def _bootstrap_user(
        conn: sqlite3.Connection,
        username_env: str,
        default_username: str,
        password_env: str,
        full_name: str,
        role: str,
    ) -> None:
        username = (os.environ.get(username_env) or default_username).strip().lower()
        password = os.environ.get(password_env, "")

        existing = conn.execute(
            "SELECT id FROM users WHERE username = ?", (username,)
        ).fetchone()
        if existing:
            return

        if not password:
            logger.warning(
                "Akun %s '%s' belum dibuat karena environment variable %s tidak diset.",
                role.upper(), username, password_env,
            )
            return

        valid, msg = is_valid_password(password)
        if not valid:
            logger.warning("Peringatan kebijakan password untuk %s: %s", password_env, msg)

        password_hash = generate_password_hash(password)
        conn.execute(
            """
            INSERT INTO users (username, password_hash, full_name, role, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (username, password_hash, full_name, role, utc_now_str()),
        )
        logger.info("Akun bootstrap %s '%s' berhasil dibuat.", role.upper(), username)

    # -----------------------------------------------------------------------
    # CSRF Protection & Security Headers
    # -----------------------------------------------------------------------
    def get_csrf_token() -> str:
        token = session.get("_csrf_token")
        if not token:
            token = secrets.token_urlsafe(32)
            session["_csrf_token"] = token
        return token

    @app.before_request
    def protect_against_csrf() -> None:
        if request.method == "POST":
            session_token = session.get("_csrf_token", "")
            form_token = request.form.get("csrf_token", "")
            if not session_token or not form_token or not hmac.compare_digest(session_token, form_token):
                write_security_log("CSRF_CHECK", "DENIED", "Token CSRF tidak valid atau hilang.")
                abort(403)

    @app.after_request
    def add_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self'; img-src 'self' data:; "
            "form-action 'self'; frame-ancestors 'none'; base-uri 'self';"
        )
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.context_processor
    def inject_globals():
        return {
            "csrf_token": get_csrf_token,
            "current_user": {
                "id": session.get("user_id"),
                "username": session.get("username"),
                "full_name": session.get("full_name"),
                "role": session.get("role"),
            }
            if session.get("user_id")
            else None,
            "format_rupiah": lambda val: f"Rp {int(val):,}".replace(",", "."),
            "mask_phone": mask_phone,
        }

    # -----------------------------------------------------------------------
    # Authentication & Authorization Decorators (RBAC)
    # -----------------------------------------------------------------------
    def login_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not session.get("user_id"):
                return redirect(url_for("login", next=request.path))
            return view(*args, **kwargs)

        return wrapped

    def role_required(*allowed_roles: str):
        def decorator(view):
            @wraps(view)
            def wrapped(*args, **kwargs):
                if not session.get("user_id"):
                    return redirect(url_for("login", next=request.path))
                role = session.get("role")
                if role not in allowed_roles:
                    write_security_log(
                        "RBAC_CHECK",
                        "DENIED",
                        f"Role '{role}' mencoba mengakses resource khusus {list(allowed_roles)}.",
                    )
                    return (
                        render_template(
                            "error.html",
                            code=403,
                            title="ACCESS DENIED",
                            message=(
                                "Akun Anda tidak memiliki izin untuk mengakses halaman atau "
                                "melakukan tindakan ini. Area ini hanya tersedia untuk role ADMIN."
                            ),
                        ),
                        403,
                    )
                return view(*args, **kwargs)

            return wrapped

        return decorator

    # -----------------------------------------------------------------------
    # Error Handlers
    # -----------------------------------------------------------------------
    @app.errorhandler(403)
    def handle_403(_error):
        return (
            render_template(
                "error.html",
                code=403,
                title="ACCESS DENIED",
                message="Permintaan ditolak karena hak akses atau token keamanan tidak valid.",
            ),
            403,
        )

    @app.errorhandler(404)
    def handle_404(_error):
        return (
            render_template(
                "error.html",
                code=404,
                title="Halaman Tidak Ditemukan",
                message="Halaman yang Anda cari tidak tersedia atau telah dipindahkan.",
            ),
            404,
        )

    @app.errorhandler(500)
    def handle_500(_error):
        return (
            render_template(
                "error.html",
                code=500,
                title="Kesalahan Server",
                message="Terjadi kesalahan internal. Silakan coba beberapa saat lagi.",
            ),
            500,
        )

    # -----------------------------------------------------------------------
    # Routes: Health & Auth
    # -----------------------------------------------------------------------
    @app.route("/health")
    def health():
        return jsonify({"status": "ok", "service": "wddstory-booking"}), 200

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if session.get("user_id"):
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            username = request.form.get("username", "").strip().lower()
            password = request.form.get("password", "")
            key = _attempt_key(username)

            wait_seconds = _is_locked_out(key)
            if wait_seconds > 0:
                write_security_log(
                    "LOGIN",
                    "DENIED",
                    f"Akun terkunci sementara ({wait_seconds}s) karena percobaan gagal berulang.",
                    username=username or "empty",
                    role="guest",
                )
                flash(
                    f"Terlalu banyak percobaan gagal. Silakan tunggu {wait_seconds} detik sebelum mencoba lagi.",
                    "danger",
                )
                return render_template("login.html"), 429

            if not username or not password:
                flash("Username dan password wajib diisi.", "danger")
                return render_template("login.html"), 400

            db = get_db()
            user = db.execute(
                "SELECT id, username, password_hash, full_name, role FROM users WHERE username = ?",
                (username,),
            ).fetchone()

            if user and check_password_hash(user["password_hash"], password):
                _clear_failed_attempts(key)
                session.clear()  # Mencegah session fixation
                session.permanent = True
                session["user_id"] = user["id"]
                session["username"] = user["username"]
                session["full_name"] = user["full_name"]
                session["role"] = user["role"]
                session["_csrf_token"] = secrets.token_urlsafe(32)

                write_security_log(
                    "LOGIN",
                    "SUCCESS",
                    "Login berhasil.",
                    username=user["username"],
                    role=user["role"],
                )
                flash(f"Selamat datang kembali, {user['full_name']}!", "success")

                next_url = request.args.get("next") or request.form.get("next")
                if is_safe_next_url(next_url):
                    return redirect(next_url)
                return redirect(url_for("dashboard"))

            _record_failed_attempt(key)
            write_security_log(
                "LOGIN",
                "FAILED",
                "Kombinasi username atau password tidak valid.",
                username=username,
                role="guest",
            )
            flash("Username atau password salah.", "danger")
            return render_template("login.html"), 401

        return render_template("login.html")

    @app.route("/logout", methods=["POST"])
    @login_required
    def logout():
        write_security_log("LOGOUT", "SUCCESS", "Pengguna keluar dari sesi.")
        session.clear()
        flash("Anda telah berhasil keluar.", "success")
        return redirect(url_for("login"))

    # -----------------------------------------------------------------------
    # Routes: Dashboard (Login Required)
    # -----------------------------------------------------------------------
    @app.route("/")
    @login_required
    def dashboard():
        db = get_db()
        stats = {
            "total_bookings": db.execute("SELECT COUNT(*) FROM bookings").fetchone()[0],
            "confirmed": db.execute(
                "SELECT COUNT(*) FROM bookings WHERE status = 'Confirmed'"
            ).fetchone()[0],
            "pending": db.execute(
                "SELECT COUNT(*) FROM bookings WHERE status = 'Pending'"
            ).fetchone()[0],
            "completed": db.execute(
                "SELECT COUNT(*) FROM bookings WHERE status = 'Completed'"
            ).fetchone()[0],
            "cancelled": db.execute(
                "SELECT COUNT(*) FROM bookings WHERE status = 'Cancelled'"
            ).fetchone()[0],
            "packages": db.execute("SELECT COUNT(*) FROM packages").fetchone()[0],
        }
        upcoming_bookings = db.execute(
            """
            SELECT b.*, p.name AS package_name, p.price AS package_price
            FROM bookings b
            JOIN packages p ON p.id = b.package_id
            ORDER BY b.event_date ASC
            LIMIT 5
            """
        ).fetchall()
        return render_template(
            "dashboard.html", stats=stats, upcoming_bookings=upcoming_bookings
        )

    # -----------------------------------------------------------------------
    # Routes: Bookings (Read: ADMIN & USER | Write: ADMIN Only)
    # -----------------------------------------------------------------------
    @app.route("/bookings")
    @login_required
    def bookings_list():
        db = get_db()
        search = request.args.get("q", "").strip()
        status_filter = request.args.get("status", "").strip()

        query = """
            SELECT b.*, p.name AS package_name, p.price AS package_price
            FROM bookings b
            JOIN packages p ON p.id = b.package_id
            WHERE 1=1
        """
        params: list = []

        if search:
            like = f"%{search}%"
            query += " AND (b.couple_name LIKE ? OR b.venue LIKE ? OR b.booking_code LIKE ?)"
            params.extend([like, like, like])

        if status_filter in ALLOWED_STATUSES:
            query += " AND b.status = ?"
            params.append(status_filter)

        query += " ORDER BY b.event_date ASC, b.id DESC"
        bookings = db.execute(query, params).fetchall()

        return render_template(
            "bookings.html",
            bookings=bookings,
            search=search,
            status_filter=status_filter,
            statuses=ALLOWED_STATUSES,
        )

    def _validate_booking_form(
        db: sqlite3.Connection,
        fixed_package_id: int | None = None,
        force_status: str | None = None,
    ):
        couple_name = request.form.get("couple_name", "").strip()
        event_date = request.form.get("event_date", "").strip()
        venue = request.form.get("venue", "").strip()
        package_id_raw = (
            str(fixed_package_id)
            if fixed_package_id is not None
            else request.form.get("package_id", "").strip()
        )
        contact_phone = request.form.get("contact_phone", "").strip()
        notes = request.form.get("notes", "").strip()
        status = force_status if force_status is not None else request.form.get("status", "Pending").strip()

        errors = []
        if not couple_name or len(couple_name) > 120:
            errors.append("Nama pasangan wajib diisi (maks. 120 karakter).")
        try:
            datetime.strptime(event_date, "%Y-%m-%d")
        except ValueError:
            errors.append("Tanggal acara harus menggunakan format YYYY-MM-DD.")
        if not venue or len(venue) > 150:
            errors.append("Venue acara wajib diisi (maks. 150 karakter).")
        if not contact_phone or not re.fullmatch(r"[0-9+\-\s]{8,20}", contact_phone):
            errors.append("Nomor kontak tidak valid (8–20 digit/tanda + atau -).")
        if status not in ALLOWED_STATUSES:
            errors.append("Status booking tidak valid.")

        package_id = None
        if not package_id_raw.isdigit():
            errors.append("Paket konten wajib dipilih.")
        else:
            pkg = db.execute(
                "SELECT id FROM packages WHERE id = ?", (int(package_id_raw),)
            ).fetchone()
            if not pkg:
                errors.append("Paket konten yang dipilih tidak ditemukan.")
            else:
                package_id = pkg["id"]

        if len(notes) > 500:
            errors.append("Catatan maksimal 500 karakter.")

        data = {
            "couple_name": couple_name,
            "event_date": event_date,
            "venue": venue,
            "package_id": package_id,
            "contact_phone": contact_phone,
            "notes": notes,
            "status": status,
        }
        return data, errors

    @app.route("/bookings/new", methods=["GET", "POST"])
    @role_required("admin")
    def booking_create():
        db = get_db()
        packages = db.execute("SELECT id, name, price FROM packages ORDER BY price ASC").fetchall()

        if request.method == "POST":
            data, errors = _validate_booking_form(db)
            if errors:
                for err in errors:
                    flash(err, "danger")
                return render_template(
                    "booking_form.html",
                    mode="create",
                    booking=data,
                    packages=packages,
                    statuses=ALLOWED_STATUSES,
                ), 400

            now = utc_now_str()
            code = generate_booking_code()
            db.execute(
                """
                INSERT INTO bookings (
                    booking_code, couple_name, event_date, venue, package_id,
                    contact_phone, notes, status, created_by, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    code,
                    data["couple_name"],
                    data["event_date"],
                    data["venue"],
                    data["package_id"],
                    data["contact_phone"],
                    data["notes"],
                    data["status"],
                    session.get("user_id"),
                    now,
                    now,
                ),
            )
            db.commit()
            write_security_log("CREATE_BOOKING", "SUCCESS", f"Booking {code} dibuat untuk {data['couple_name']}.")
            flash(f"Booking {code} berhasil ditambahkan.", "success")
            return redirect(url_for("bookings_list"))

        return render_template(
            "booking_form.html",
            mode="create",
            booking={"status": "Pending"},
            packages=packages,
            statuses=ALLOWED_STATUSES,
        )

    @app.route("/bookings/<int:booking_id>/edit", methods=["GET", "POST"])
    @role_required("admin")
    def booking_edit(booking_id: int):
        db = get_db()
        existing = db.execute("SELECT * FROM bookings WHERE id = ?", (booking_id,)).fetchone()
        if not existing:
            abort(404)

        packages = db.execute("SELECT id, name, price FROM packages ORDER BY price ASC").fetchall()

        if request.method == "POST":
            data, errors = _validate_booking_form(db)
            if errors:
                for err in errors:
                    flash(err, "danger")
                data["id"] = booking_id
                data["booking_code"] = existing["booking_code"]
                return render_template(
                    "booking_form.html",
                    mode="edit",
                    booking=data,
                    packages=packages,
                    statuses=ALLOWED_STATUSES,
                ), 400

            db.execute(
                """
                UPDATE bookings
                SET couple_name = ?, event_date = ?, venue = ?, package_id = ?,
                    contact_phone = ?, notes = ?, status = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    data["couple_name"],
                    data["event_date"],
                    data["venue"],
                    data["package_id"],
                    data["contact_phone"],
                    data["notes"],
                    data["status"],
                    utc_now_str(),
                    booking_id,
                ),
            )
            db.commit()
            write_security_log(
                "UPDATE_BOOKING",
                "SUCCESS",
                f"Booking {existing['booking_code']} diperbarui (status={data['status']}).",
            )
            flash(f"Booking {existing['booking_code']} berhasil diperbarui.", "success")
            return redirect(url_for("bookings_list"))

        return render_template(
            "booking_form.html",
            mode="edit",
            booking=existing,
            packages=packages,
            statuses=ALLOWED_STATUSES,
        )

    @app.route("/bookings/<int:booking_id>/delete", methods=["POST"])
    @role_required("admin")
    def booking_delete(booking_id: int):
        db = get_db()
        existing = db.execute(
            "SELECT booking_code, couple_name FROM bookings WHERE id = ?", (booking_id,)
        ).fetchone()
        if not existing:
            abort(404)

        db.execute("DELETE FROM bookings WHERE id = ?", (booking_id,))
        db.commit()
        write_security_log(
            "DELETE_BOOKING",
            "SUCCESS",
            f"Booking {existing['booking_code']} ({existing['couple_name']}) dihapus.",
        )
        flash(f"Booking {existing['booking_code']} berhasil dihapus.", "success")
        return redirect(url_for("bookings_list"))

    # -----------------------------------------------------------------------
    # Routes: Packages (Read: ADMIN & USER | Write: ADMIN Only)
    # -----------------------------------------------------------------------
    @app.route("/packages")
    @login_required
    def packages_list():
        db = get_db()
        packages = db.execute(
            """
            SELECT p.*,
                   (SELECT COUNT(*) FROM bookings b WHERE b.package_id = p.id) AS booking_count
            FROM packages p
            ORDER BY p.price ASC
            """
        ).fetchall()
        return render_template("packages.html", packages=packages)

    def _validate_package_form():
        name = request.form.get("name", "").strip()
        description = request.form.get("description", "").strip()
        price_raw = request.form.get("price", "").strip()
        duration_raw = request.form.get("duration_hours", "").strip()
        deliverables = request.form.get("deliverables", "").strip()

        errors = []
        if not name or len(name) > 80:
            errors.append("Nama paket wajib diisi (maks. 80 karakter).")
        if not description or len(description) > 300:
            errors.append("Deskripsi paket wajib diisi (maks. 300 karakter).")
        if not deliverables or len(deliverables) > 300:
            errors.append("Deliverables wajib diisi (maks. 300 karakter).")

        price = 0
        if not price_raw.isdigit() or int(price_raw) < 0:
            errors.append("Harga paket harus berupa angka positif.")
        else:
            price = int(price_raw)

        duration_hours = 0
        if not duration_raw.isdigit() or int(duration_raw) <= 0:
            errors.append("Durasi liputan harus berupa angka jam lebih dari 0.")
        else:
            duration_hours = int(duration_raw)

        return {
            "name": name,
            "description": description,
            "price": price,
            "duration_hours": duration_hours,
            "deliverables": deliverables,
        }, errors

    @app.route("/packages/new", methods=["GET", "POST"])
    @role_required("admin")
    def package_create():
        if request.method == "POST":
            data, errors = _validate_package_form()
            if errors:
                for err in errors:
                    flash(err, "danger")
                return render_template("package_form.html", mode="create", pkg=data), 400

            db = get_db()
            try:
                db.execute(
                    """
                    INSERT INTO packages (name, description, price, duration_hours, deliverables, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        data["name"],
                        data["description"],
                        data["price"],
                        data["duration_hours"],
                        data["deliverables"],
                        utc_now_str(),
                    ),
                )
                db.commit()
            except sqlite3.IntegrityError:
                flash("Nama paket sudah digunakan.", "danger")
                return render_template("package_form.html", mode="create", pkg=data), 400

            write_security_log("CREATE_PACKAGE", "SUCCESS", f"Paket '{data['name']}' ditambahkan.")
            flash(f"Paket '{data['name']}' berhasil ditambahkan.", "success")
            return redirect(url_for("packages_list"))

        return render_template("package_form.html", mode="create", pkg={})

    @app.route("/packages/<int:package_id>/edit", methods=["GET", "POST"])
    @role_required("admin")
    def package_edit(package_id: int):
        db = get_db()
        existing = db.execute("SELECT * FROM packages WHERE id = ?", (package_id,)).fetchone()
        if not existing:
            abort(404)

        if request.method == "POST":
            data, errors = _validate_package_form()
            if errors:
                for err in errors:
                    flash(err, "danger")
                data["id"] = package_id
                return render_template("package_form.html", mode="edit", pkg=data), 400

            try:
                db.execute(
                    """
                    UPDATE packages
                    SET name = ?, description = ?, price = ?, duration_hours = ?, deliverables = ?
                    WHERE id = ?
                    """,
                    (
                        data["name"],
                        data["description"],
                        data["price"],
                        data["duration_hours"],
                        data["deliverables"],
                        package_id,
                    ),
                )
                db.commit()
            except sqlite3.IntegrityError:
                flash("Nama paket sudah digunakan paket lain.", "danger")
                data["id"] = package_id
                return render_template("package_form.html", mode="edit", pkg=data), 400

            write_security_log("UPDATE_PACKAGE", "SUCCESS", f"Paket '{data['name']}' diperbarui.")
            flash(f"Paket '{data['name']}' berhasil diperbarui.", "success")
            return redirect(url_for("packages_list"))

        return render_template("package_form.html", mode="edit", pkg=existing)

    @app.route("/packages/<int:package_id>/delete", methods=["POST"])
    @role_required("admin")
    def package_delete(package_id: int):
        db = get_db()
        existing = db.execute("SELECT name FROM packages WHERE id = ?", (package_id,)).fetchone()
        if not existing:
            abort(404)

        usage = db.execute(
            "SELECT COUNT(*) FROM bookings WHERE package_id = ?", (package_id,)
        ).fetchone()[0]
        if usage > 0:
            flash(
                f"Paket '{existing['name']}' tidak dapat dihapus karena masih digunakan oleh {usage} booking.",
                "danger",
            )
            return redirect(url_for("packages_list"))

        db.execute("DELETE FROM packages WHERE id = ?", (package_id,))
        db.commit()
        write_security_log("DELETE_PACKAGE", "SUCCESS", f"Paket '{existing['name']}' dihapus.")
        flash(f"Paket '{existing['name']}' berhasil dihapus.", "success")
        return redirect(url_for("packages_list"))

    @app.route("/packages/<int:package_id>/book", methods=["GET", "POST"])
    @login_required
    def package_book(package_id: int):
        """Memungkinkan USER maupun ADMIN membooking paket konten tertentu.

        Untuk role USER, status dipaksa 'Pending' di sisi server (least privilege)
        sehingga tidak dapat langsung mengubah status menjadi Confirmed/Completed.
        """
        db = get_db()
        pkg = db.execute("SELECT * FROM packages WHERE id = ?", (package_id,)).fetchone()
        if not pkg:
            abort(404)

        is_admin = session.get("role") == "admin"

        if request.method == "POST":
            data, errors = _validate_booking_form(
                db,
                fixed_package_id=package_id,
                force_status=None if is_admin else "Pending",
            )
            if errors:
                for err in errors:
                    flash(err, "danger")
                return render_template(
                    "package_book.html",
                    pkg=pkg,
                    booking=data,
                    statuses=ALLOWED_STATUSES,
                    is_admin=is_admin,
                ), 400

            now = utc_now_str()
            code = generate_booking_code()
            db.execute(
                """
                INSERT INTO bookings (
                    booking_code, couple_name, event_date, venue, package_id,
                    contact_phone, notes, status, created_by, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    code,
                    data["couple_name"],
                    data["event_date"],
                    data["venue"],
                    package_id,
                    data["contact_phone"],
                    data["notes"],
                    data["status"],
                    session.get("user_id"),
                    now,
                    now,
                ),
            )
            db.commit()
            write_security_log(
                "BOOK_PACKAGE",
                "SUCCESS",
                f"Booking {code} paket '{pkg['name']}' dibuat (status={data['status']}).",
            )
            if is_admin:
                flash(f"Booking {code} untuk paket '{pkg['name']}' berhasil ditambahkan.", "success")
            else:
                flash(
                    f"Booking {code} untuk paket '{pkg['name']}' berhasil dikirim dengan status Pending. "
                    "Menunggu konfirmasi Admin.",
                    "success",
                )
            return redirect(url_for("bookings_list"))

        return render_template(
            "package_book.html",
            pkg=pkg,
            booking={"status": "Pending"},
            statuses=ALLOWED_STATUSES,
            is_admin=is_admin,
        )

    # -----------------------------------------------------------------------
    # Routes: Admin Panel (Strictly ADMIN Only -> USER gets HTTP 403)
    # -----------------------------------------------------------------------
    @app.route("/admin")
    @role_required("admin")
    def admin_panel():
        db = get_db()
        log_filter = request.args.get("log_status", "").strip().upper()

        users = db.execute(
            "SELECT id, username, full_name, role, created_at FROM users ORDER BY id ASC"
        ).fetchall()

        if log_filter in {"SUCCESS", "FAILED", "DENIED"}:
            logs = db.execute(
                "SELECT * FROM security_logs WHERE status = ? ORDER BY id DESC LIMIT 50",
                (log_filter,),
            ).fetchall()
        else:
            logs = db.execute(
                "SELECT * FROM security_logs ORDER BY id DESC LIMIT 50"
            ).fetchall()

        denied_count = db.execute(
            "SELECT COUNT(*) FROM security_logs WHERE status IN ('FAILED', 'DENIED')"
        ).fetchone()[0]
        total_logs = db.execute("SELECT COUNT(*) FROM security_logs").fetchone()[0]

        runtime_user = getpass.getuser()
        is_non_root = (os.geteuid() != 0) if hasattr(os, "geteuid") else (runtime_user.lower() != "root")

        security_info = {
            "runtime_user": runtime_user,
            "is_non_root": is_non_root,
            "secret_from_env": app.config["SECRET_FROM_ENV"],
            "cookie_httponly": app.config["SESSION_COOKIE_HTTPONLY"],
            "cookie_samesite": app.config["SESSION_COOKIE_SAMESITE"],
            "cookie_secure": app.config["SESSION_COOKIE_SECURE"],
            "csrf_enabled": True,
            "password_hashing": "Werkzeug scrypt/pbkdf2",
        }

        return render_template(
            "admin.html",
            users=users,
            logs=logs,
            log_filter=log_filter,
            denied_count=denied_count,
            total_logs=total_logs,
            security_info=security_info,
        )

    @app.route("/admin/users/new", methods=["POST"])
    @role_required("admin")
    def admin_create_user():
        username = request.form.get("username", "").strip().lower()
        full_name = request.form.get("full_name", "").strip()
        role = request.form.get("role", "user").strip().lower()
        password = request.form.get("password", "")

        if not re.fullmatch(r"[a-z0-9_.-]{3,32}", username):
            flash("Username harus 3–32 karakter (huruf kecil, angka, titik, garis bawah).", "danger")
            return redirect(url_for("admin_panel"))
        if not full_name or len(full_name) > 100:
            flash("Nama lengkap wajib diisi (maks. 100 karakter).", "danger")
            return redirect(url_for("admin_panel"))
        if role not in ALLOWED_ROLES:
            flash("Role tidak valid.", "danger")
            return redirect(url_for("admin_panel"))

        valid_pw, pw_msg = is_valid_password(password)
        if not valid_pw:
            flash(pw_msg, "danger")
            return redirect(url_for("admin_panel"))

        db = get_db()
        try:
            db.execute(
                """
                INSERT INTO users (username, password_hash, full_name, role, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (username, generate_password_hash(password), full_name, role, utc_now_str()),
            )
            db.commit()
        except sqlite3.IntegrityError:
            flash(f"Username '{username}' sudah terdaftar.", "danger")
            return redirect(url_for("admin_panel"))

        write_security_log("CREATE_USER", "SUCCESS", f"User baru '{username}' dibuat dengan role '{role}'.")
        flash(f"Pengguna '{username}' ({role.upper()}) berhasil ditambahkan.", "success")
        return redirect(url_for("admin_panel"))

    @app.route("/admin/users/<int:user_id>/delete", methods=["POST"])
    @role_required("admin")
    def admin_delete_user(user_id: int):
        if user_id == session.get("user_id"):
            flash("Anda tidak dapat menghapus akun yang sedang digunakan.", "danger")
            return redirect(url_for("admin_panel"))

        db = get_db()
        target = db.execute("SELECT username, role FROM users WHERE id = ?", (user_id,)).fetchone()
        if not target:
            abort(404)

        if target["role"] == "admin":
            admin_count = db.execute("SELECT COUNT(*) FROM users WHERE role = 'admin'").fetchone()[0]
            if admin_count <= 1:
                flash("Minimal harus ada satu akun ADMIN aktif.", "danger")
                return redirect(url_for("admin_panel"))

        db.execute("DELETE FROM users WHERE id = ?", (user_id,))
        db.commit()
        write_security_log("DELETE_USER", "SUCCESS", f"User '{target['username']}' dihapus.")
        flash(f"Pengguna '{target['username']}' berhasil dihapus.", "success")
        return redirect(url_for("admin_panel"))

    # Inisialisasi skema & seed data saat aplikasi dibuat
    if not app.config.get("SKIP_INIT_DB"):
        init_db()

    app.init_db = init_db  # type: ignore[attr-defined]
    return app


app = create_app()

if __name__ == "__main__":
    # Untuk pengembangan lokal saja; di dalam Docker gunakan Gunicorn (lihat Dockerfile).
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="0.0.0.0", port=port, debug=False)
