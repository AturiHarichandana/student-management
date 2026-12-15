from flask import Flask, render_template, request, jsonify, session, redirect, url_for
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
from pathlib import Path
import sqlite3, os

BASE = Path(__file__).resolve().parent
DB = BASE / "students.db"
app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "development-only-change-this-secret")

def db():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    return c

def init_db():
    # CREATE IF NOT EXISTS keeps existing student records and tables.
    with db() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS students(
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
            roll TEXT UNIQUE NOT NULL, department TEXT NOT NULL)""")
        c.execute("""CREATE TABLE IF NOT EXISTS admins(
            id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL)""")
        c.execute("""CREATE TABLE IF NOT EXISTS student_accounts(
            student_id INTEGER PRIMARY KEY, password_hash TEXT NOT NULL,
            FOREIGN KEY(student_id) REFERENCES students(id) ON DELETE CASCADE)""")
        c.execute("""CREATE TABLE IF NOT EXISTS admin_requests(
            id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending')""")
        if not c.execute("SELECT 1 FROM admins WHERE username='admin'").fetchone():
            c.execute("INSERT INTO admins(username,password_hash) VALUES(?,?)",
                      ("admin", generate_password_hash("Admin@123")))
init_db()

def admin_required(api=False):
    def deco(fn):
        @wraps(fn)
        def wrapped(*a, **kw):
            if not session.get("admin_logged_in"):
                return (jsonify(message="Please log in as admin."), 401) if api else redirect(url_for("login"))
            return fn(*a, **kw)
        return wrapped
    return deco

def student_required(fn):
    @wraps(fn)
    def wrapped(*a, **kw):
        if not session.get("student_logged_in"):
            return redirect(url_for("student_login"))
        return fn(*a, **kw)
    return wrapped

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method == "POST":
        u=request.form.get("username","").strip(); p=request.form.get("password","")
        with db() as c: a=c.execute("SELECT * FROM admins WHERE username=?",(u,)).fetchone()
        if a and check_password_hash(a["password_hash"],p):
            session.clear(); session["admin_logged_in"]=True; session["admin_username"]=u
            return redirect(url_for("home"))
        return render_template("login.html", message="Invalid username or password.")
    return render_template("login.html", message="")

@app.route("/admin/register", methods=["GET","POST"])
def admin_register():
    msg=""
    if request.method=="POST":
        u=request.form.get("username","").strip(); p=request.form.get("password",""); cp=request.form.get("confirm_password","")
        if not 3 <= len(u) <= 30: msg="Username must be 3–30 characters."
        elif len(p)<8: msg="Password must contain at least 8 characters."
        elif p!=cp: msg="Passwords do not match."
        else:
            with db() as c:
                exists=c.execute("SELECT 1 FROM admins WHERE username=? UNION SELECT 1 FROM admin_requests WHERE username=?",(u,u)).fetchone()
                if exists: msg="Username already registered or awaiting approval."
                else:
                    c.execute("INSERT INTO admin_requests(username,password_hash,status) VALUES(?,?,'pending')",(u,generate_password_hash(p)))
                    msg="Request submitted. Wait for an existing admin to approve it."
    return render_template("admin_register.html",message=msg)

@app.route("/admin_requests")
@admin_required()
def admin_requests():
    with db() as c: rows=c.execute("SELECT id,username FROM admin_requests WHERE status='pending' ORDER BY id DESC").fetchall()
    return render_template("admin_requests.html",requests=rows)

@app.route("/approve_admin/<int:rid>",methods=["POST"])
@admin_required()
def approve_admin(rid):
    with db() as c:
        r=c.execute("SELECT * FROM admin_requests WHERE id=? AND status='pending'",(rid,)).fetchone()
        if r:
            c.execute("INSERT OR IGNORE INTO admins(username,password_hash) VALUES(?,?)",(r["username"],r["password_hash"]))
            c.execute("DELETE FROM admin_requests WHERE id=?",(rid,))
    return redirect(url_for("admin_requests"))

@app.route("/reject_admin/<int:rid>",methods=["POST"])
@admin_required()
def reject_admin(rid):
    with db() as c: c.execute("DELETE FROM admin_requests WHERE id=? AND status='pending'",(rid,))
    return redirect(url_for("admin_requests"))

@app.route("/logout",methods=["GET","POST"])
def logout():
    session.clear(); return redirect(url_for("login"))

@app.route("/change_password",methods=["GET","POST"])
@admin_required()
def change_password():
    msg=""; u=session["admin_username"]
    if request.method=="POST":
        old=request.form.get("current_password",""); new=request.form.get("new_password",""); confirm=request.form.get("confirm_password","")
        with db() as c:
            a=c.execute("SELECT * FROM admins WHERE username=?",(u,)).fetchone()
            if not a or not check_password_hash(a["password_hash"],old): msg="Current password is incorrect."
            elif len(new)<8: msg="New password must contain at least 8 characters."
            elif new!=confirm: msg="New passwords do not match."
            elif old==new: msg="Choose a different password."
            else:
                c.execute("UPDATE admins SET password_hash=? WHERE username=?",(generate_password_hash(new),u)); msg="Password updated successfully."
    return render_template("change_password.html",message=msg)

@app.route("/student/register",methods=["GET","POST"])
def student_register():
    msg=""
    if request.method=="POST":
        roll=request.form.get("roll","").strip(); p=request.form.get("password",""); cp=request.form.get("confirm_password","")
        if not roll: msg="Enter your existing roll number."
        elif len(p)<8: msg="Password must contain at least 8 characters."
        elif p!=cp: msg="Passwords do not match."
        else:
            with db() as c:
                s=c.execute("SELECT id FROM students WHERE roll=?",(roll,)).fetchone()
                if not s: msg="This roll number has not been added by the admin."
                elif c.execute("SELECT 1 FROM student_accounts WHERE student_id=?",(s["id"],)).fetchone(): msg="An account already exists for this roll number."
                else:
                    c.execute("INSERT INTO student_accounts(student_id,password_hash) VALUES(?,?)",(s["id"],generate_password_hash(p)))
                    msg="Registration successful. You can now log in."
    return render_template("student_register.html",message=msg)

@app.route("/student/login",methods=["GET","POST"])
def student_login():
    if request.method=="POST":
        roll=request.form.get("roll","").strip(); p=request.form.get("password","")
        with db() as c:
            s=c.execute("""SELECT s.id,a.password_hash FROM students s JOIN student_accounts a
                ON a.student_id=s.id WHERE s.roll=?""",(roll,)).fetchone()
        if s and check_password_hash(s["password_hash"],p):
            session.clear(); session["student_logged_in"]=True; session["student_id"]=s["id"]
            return redirect(url_for("student_dashboard"))
        return render_template("student_login.html",message="Invalid roll number or password.")
    return render_template("student_login.html",message="")

@app.route("/student/dashboard")
@student_required
def student_dashboard():
    with db() as c: s=c.execute("SELECT name,roll,department FROM students WHERE id=?",(session["student_id"],)).fetchone()
    if not s: session.clear(); return redirect(url_for("student_login"))
    return render_template("student_dashboard.html",student=s)

@app.route("/student/logout",methods=["GET","POST"])
def student_logout():
    session.clear(); return redirect(url_for("student_login"))

@app.route("/")
@admin_required()
def home(): return render_template("index.html",admin_name=session.get("admin_username","Admin"))

@app.route("/get_students")
@admin_required(api=True)
def get_students():
    with db() as c: rows=c.execute("SELECT * FROM students ORDER BY id DESC").fetchall()
    return jsonify([dict(x) for x in rows])

@app.route("/add_student",methods=["POST"])
@admin_required(api=True)
def add_student():
    d=request.get_json(silent=True) or {}; vals=[d.get(k) for k in ("name","roll","department")]
    if not all(isinstance(v,str) and v.strip() for v in vals): return jsonify(message="Complete all student fields."),400
    try:
        with db() as c: c.execute("INSERT INTO students(name,roll,department) VALUES(?,?,?)",tuple(v.strip() for v in vals))
    except sqlite3.IntegrityError: return jsonify(message="That roll number already exists."),409
    return jsonify(message="Student added successfully."),201

@app.route("/update_student/<int:sid>",methods=["PUT"])
@admin_required(api=True)
def update_student(sid):
    d=request.get_json(silent=True) or {}; vals=[d.get(k) for k in ("name","roll","department")]
    if not all(isinstance(v,str) and v.strip() for v in vals): return jsonify(message="Complete all student fields."),400
    try:
        with db() as c:
            cur=c.execute("UPDATE students SET name=?,roll=?,department=? WHERE id=?",(*[v.strip() for v in vals],sid))
            if not cur.rowcount: return jsonify(message="Student not found."),404
    except sqlite3.IntegrityError: return jsonify(message="That roll number already exists."),409
    return jsonify(message="Student updated successfully.")

@app.route("/delete_student/<int:sid>",methods=["DELETE"])
@admin_required(api=True)
def delete_student(sid):
    with db() as c:
        cur=c.execute("DELETE FROM students WHERE id=?",(sid,))
        if not cur.rowcount: return jsonify(message="Student not found."),404
    return jsonify(message="Student deleted successfully.")

if __name__=="__main__": app.run(debug=True)
