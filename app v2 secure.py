import os, secrets, time
from flask import (
    Flask,
    request,
    session,
    redirect,
    render_template_string,
    g,
    has_app_context,
)
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)  # FIX: strong random secret key
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,  # FIX: JS cannot read cookie
    SESSION_COOKIE_SAMESITE="Lax",  # FIX: CSRF mitigation
)
DB = "clinic.db"

failed_logins = {}
MAX_ATTEMPTS, LOCK_SECONDS = 5, 60  # FIX: brute-force lockout


def db():
    if not has_app_context():
        c = sqlite3.connect(DB)
        c.row_factory = sqlite3.Row
        return c
    if "db" not in g:
        g.db = sqlite3.connect(DB, timeout=15, isolation_level=None)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(error):
    c = g.pop("db", None)
    if c:
        c.close()


def init():
    if os.path.exists(DB):
        return
    c = db()
    c.executescript("""
    CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, role TEXT);
    CREATE TABLE appts(id INTEGER PRIMARY KEY, patient_id INT, doctor TEXT, day TEXT, notes TEXT);
    """)
    users = [
        ("admin", "admin123", "admin"),
        ("drsara", "123456", "doctor"),
        ("ali", "password", "patient"),
        ("mona", "mona2000", "patient"),
    ]
    for u, p, r in users:  # FIX: hashed passwords
        c.execute(
            "INSERT INTO users(username,password,role) VALUES(?,?,?)",
            (u, generate_password_hash(p), r),
        )
    c.execute(
        "INSERT INTO appts VALUES(1,3,'drsara','2027-01-05','Test note: headache')"
    )
    c.execute(
        "INSERT INTO appts VALUES(2,4,'drsara','2027-01-07','Test note: allergy')"
    )
    c.commit()
    c.close()


PAGE = """<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>Nile Clinic (secured)</title>
<style>body{font-family:Georgia,serif;max-width:46rem;margin:auto;padding:1rem;background:#f3f8f7;color:#12302f}
nav{border-bottom:4px solid #0f766e;padding-bottom:.6rem}a{color:#0f766e;margin-inline-end:1rem}
input,textarea,button{display:block;margin:.4rem 0;padding:.5rem;font:inherit;width:100%;box-sizing:border-box}
button{background:#0f766e;color:#fff;border:0}article{border-bottom:1px solid #bbd5d2;padding:.6rem 0}</style>
<nav><b>Nile Clinic (secured)</b> &nbsp;
{% if session.uid %}<a href="/">Appointments</a>{% if session.role=='patient' %}<a href="/book">Book</a>{% endif %}
{% if session.role=='admin' %}<a href="/admin">Admin</a>{% endif %}<a href="/logout">Log out</a>
{% else %}<a href="/login">Log in</a><a href="/register">Register</a>{% endif %}</nav>
<p>{{msg}}</p>"""


def page(body, msg="", **kw):
    return render_template_string(PAGE + body, msg=msg, **kw)


FORM = """<h2>{{title}}</h2><form method="post"><input name="username" placeholder="Username" required>
<input name="password" type="password" placeholder="Password" required><button>{{title}}</button></form>"""


@app.after_request  # FIX: security headers
def add_headers(resp):
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Content-Security-Policy"] = "default-src 'self'"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers.pop("Server", None)
    return resp


@app.route("/register", methods=["GET", "POST"])
def register():
    msg = ""
    if request.method == "POST":
        u, p = request.form["username"].strip(), request.form["password"]
        if len(u) < 3 or len(p) < 8:  # FIX: basic validation
            msg = "Username (3+ chars) and password (8+ chars) required."
        else:
            try:
                db().execute(
                    "INSERT INTO users(username,password,role) VALUES(?,?,'patient')",
                    (u, generate_password_hash(p)),
                )
                db().commit()
                return redirect("/login")
            except sqlite3.IntegrityError:
                msg = "That username is taken. Choose another."
    return page(FORM, msg, title="Register")


@app.route("/login", methods=["GET", "POST"])
def login():
    msg = ""
    if request.method == "POST":
        u, p = request.form["username"].strip(), request.form["password"]
        now = time.time()
        attempts = [t for t in failed_logins.get(u, []) if now - t < LOCK_SECONDS]
        if len(attempts) >= MAX_ATTEMPTS:  # FIX: brute-force lockout
            return page(
                FORM, "Too many failed attempts. Try again in a minute.", title="Log in"
            )
        r = (
            db().execute("SELECT * FROM users WHERE username=?", (u,)).fetchone()
        )  # FIX: parameterized
        if r and check_password_hash(r["password"], p):  # FIX: verify hash
            failed_logins.pop(u, None)
            session.clear()
            session.update(uid=r["id"], role=r["role"], name=r["username"])
            return redirect("/")
        attempts.append(now)
        failed_logins[u] = attempts
        msg = "Wrong username or password."  # FIX: no DB error leaked
    return page(FORM, msg, title="Log in")


@app.route("/")
def home():
    if not session.get("uid"):
        return redirect("/login")
    q = request.args.get("q", "")
    rows = []
    if session["role"] == "doctor":
        rows = (
            db()
            .execute(
                "SELECT * FROM appts WHERE doctor=? AND doctor LIKE ?",
                (session["name"], f"%{q}%"),
            )
            .fetchall()
        )
    elif session["role"] == "admin":
        rows = (
            db()
            .execute("SELECT * FROM appts WHERE doctor LIKE ?", (f"%{q}%",))
            .fetchall()
        )
    else:  # patient
        rows = (
            db()
            .execute(
                "SELECT * FROM appts WHERE patient_id=? AND doctor LIKE ?",
                (session["uid"], f"%{q}%"),
            )
            .fetchall()
        )
    return page(
        """<h2>Appointments</h2><form><input name="q" placeholder="Search by doctor"><button>Search</button></form>
    {% for a in rows %}<article><a href="/appointment?id={{a.id}}">{{a.day}} with {{a.doctor}}</a></article>
    {% else %}<p>No appointments found.</p>{% endfor %}""",
        rows=rows,
    )


@app.route("/appointment")
def appointment():
    if not session.get("uid"):
        return redirect("/login")
    a = (
        db()
        .execute("SELECT * FROM appts WHERE id=?", (request.args.get("id"),))
        .fetchone()
    )
    if not a:
        return page("", "Appointment not found.")
    # FIX: ownership check - IDOR closed (patient must own it, doctor must be assigned to it)
    owns = (
        session["role"] == "admin"
        or (session["role"] == "patient" and a["patient_id"] == session["uid"])
        or (session["role"] == "doctor" and a["doctor"] == session["name"])
    )
    if not owns:
        return page("", "Access denied."), 403
    # FIX: removed |safe -> notes auto-escaped by Jinja2, no stored XSS
    return page("<h2>{{a.day}} with {{a.doctor}}</h2><p>{{a.notes}}</p>", a=a)


@app.route("/book", methods=["GET", "POST"])
def book():
    if not session.get("uid"):
        return redirect("/login")
    if session["role"] != "patient":  # FIX: only patients book
        return page("", "Only patients can book appointments."), 403
    if request.method == "POST":
        f = request.form
        if not f.get("doctor") or not f.get("day"):
            return page(
                """<h2>Book an appointment</h2><form method="post"><input name="doctor" value="drsara" required>
            <input type="date" name="day" required><textarea name="notes" placeholder="Notes"></textarea><button>Book</button></form>""",
                "Doctor and day are required.",
            )
        db().execute(
            "INSERT INTO appts(patient_id,doctor,day,notes) VALUES(?,?,?,?)",
            (session["uid"], f["doctor"], f["day"], f.get("notes", "")),
        )
        db().commit()
        return redirect("/")
    return page(
        """<h2>Book an appointment</h2><form method="post"><input name="doctor" value="drsara" required>
    <input type="date" name="day" required><textarea name="notes" placeholder="Notes"></textarea><button>Book</button></form>"""
    )


@app.route("/admin")
def admin():
    if not session.get("uid"):
        return redirect("/login")
    if session.get("role") != "admin":  # FIX: role actually checked now
        return page("", "Access denied."), 403
    users = (
        db().execute("SELECT id, username, role FROM users").fetchall()
    )  # FIX: never expose password hashes
    return page(
        "<h2>Users</h2>{% for u in users %}<article>{{u.id}}. {{u.username}} ({{u.role}})</article>{% endfor %}",
        users=users,
    )


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")


if __name__ == "__main__":
    init()
    app.run(host="127.0.0.1", port=5000, debug=False)
