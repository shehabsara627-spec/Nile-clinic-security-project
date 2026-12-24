import os, sqlite3
from flask import (
    Flask,
    request,
    session,
    redirect,
    render_template_string,
    g,
    has_app_context,
)

app = Flask(__name__)
app.secret_key = "123456"  # VULN: weak secret key
app.config["SESSION_COOKIE_HTTPONLY"] = False  # VULN: cookie readable by JavaScript
DB = "clinic.db"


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
    INSERT INTO users VALUES(1,'admin','admin123','admin'),(2,'drsara','123456','doctor'),
      (3,'ali','password','patient'),(4,'mona','mona2000','patient');
    INSERT INTO appts VALUES(1,3,'drsara','2027-01-05','Test note: headache'),
      (2,4,'drsara','2027-01-07','Test note: allergy');
    """)
    c.commit()
    c.close()


PAGE = """<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>Nile Clinic</title>
<style>body{font-family:Georgia,serif;max-width:46rem;margin:auto;padding:1rem;background:#f3f8f7;color:#12302f}
nav{border-bottom:4px solid #0f766e;padding-bottom:.6rem}a{color:#0f766e;margin-inline-end:1rem}
input,textarea,button{display:block;margin:.4rem 0;padding:.5rem;font:inherit;width:100%;box-sizing:border-box}
button{background:#0f766e;color:#fff;border:0}article{border-bottom:1px solid #bbd5d2;padding:.6rem 0}</style>
<nav><b>Nile Clinic</b> &nbsp;
{% if session.uid %}<a href="/">Appointments</a>{% if session.role=='patient' %}<a href="/book">Book</a>{% endif %}
<a href="/admin">Admin</a><a href="/logout">Log out</a>{% else %}<a href="/login">Log in</a><a href="/register">Register</a>{% endif %}</nav>
<p>{{msg}}</p>"""


def page(body, msg="", **kw):
    return render_template_string(PAGE + body, msg=msg, **kw)


FORM = """<h2>{{title}}</h2><form method="post"><input name="username" placeholder="Username" required>
<input name="password" type="password" placeholder="Password" required><button>{{title}}</button></form>"""


@app.route("/register", methods=["GET", "POST"])
def register():
    msg = ""
    if request.method == "POST":
        try:
            c = db()
            c.execute(
                "INSERT INTO users(username,password,role) VALUES(?,?,'patient')",
                (request.form["username"], request.form["password"]),
            )
            c.commit()
            return redirect("/login")
        except sqlite3.IntegrityError:
            msg = "That username is taken. Choose another."
    return page(FORM, msg, title="Register")


@app.route("/login", methods=["GET", "POST"])
def login():
    msg = ""
    if request.method == "POST":
        u, p = request.form["username"], request.form["password"]
        try:
            r = (
                db()
                .execute(f"SELECT * FROM users WHERE username='{u}' AND password='{p}'")
                .fetchone()
            )
            if r:
                session.update(uid=r["id"], role=r["role"], name=r["username"])
                return redirect("/")
            msg = "Wrong username or password."
        except sqlite3.Error as e:
            msg = f"Database error: {e}"
    return page(FORM, msg, title="Log in")


@app.route("/")
def home():
    if not session.get("uid"):
        return redirect("/login")
    q = request.args.get("q", "")
    col, val = (
        ("doctor", session["name"])
        if session["role"] == "doctor"
        else ("patient_id", session["uid"])
    )
    msg, rows = "", []
    try:
        where = "1=1" if session["role"] == "admin" else f"{col}='{val}'"
        rows = (
            db()
            .execute(f"SELECT * FROM appts WHERE {where} AND doctor LIKE '%{q}%'")
            .fetchall()
        )
    except sqlite3.Error as e:
        msg = f"Database error: {e}"
    return page(
        """<h2>Appointments</h2><form><input name="q" placeholder="Search by doctor"><button>Search</button></form>
    {% for a in rows %}<article><a href="/appointment?id={{a.id}}">{{a.day}} with {{a.doctor}}</a></article>
    {% else %}<p>No appointments found.</p>{% endfor %}""",
        msg,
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
    return page("<h2>{{a.day}} with {{a.doctor}}</h2><p>{{a.notes|safe}}</p>", a=a)


@app.route("/book", methods=["GET", "POST"])
def book():
    if not session.get("uid"):
        return redirect("/login")
    if request.method == "POST":
        c = db()
        f = request.form
        c.execute(
            "INSERT INTO appts(patient_id,doctor,day,notes) VALUES(?,?,?,?)",
            (session["uid"], f["doctor"], f["day"], f["notes"]),
        )
        c.commit()
        return redirect("/")
    return page(
        """<h2>Book an appointment</h2><form method="post"><input name="doctor" value="drsara" required>
    <input type="date" name="day" required><textarea name="notes" placeholder="Notes"></textarea><button>Book</button></form>"""
    )


@app.route("/admin")
def admin():
    if not session.get("uid"):
        return redirect("/login")
    users = db().execute("SELECT * FROM users").fetchall()
    return page(
        "<h2>Users</h2>{% for u in users %}<article>{{u.id}}. {{u.username}} ({{u.role}}): {{u.password}}</article>{% endfor %}",
        users=users,
    )


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")


if __name__ == "__main__":
    init()
    app.run(host="127.0.0.1", port=5000)
