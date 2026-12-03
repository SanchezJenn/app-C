import os
import re
import secrets
import sqlite3
import uuid
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   send_from_directory, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
DATABASE = os.path.join(BASE_DIR, "database.db")
ALLOWED_EXT = {"png", "jpg", "jpeg", "gif", "pdf"}
IMAGE_EXT = {"png", "jpg", "jpeg", "gif"}

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "cambia-esta-clave-en-produccion")
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # 5 MB
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
os.makedirs(UPLOAD_DIR, exist_ok=True)

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


# ---------- Base de datos ----------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(DATABASE)
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS students (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            first_name TEXT NOT NULL,
            last_name TEXT NOT NULL,
            cedula TEXT NOT NULL UNIQUE,
            email TEXT NOT NULL,
            career TEXT NOT NULL,
            semester INTEGER NOT NULL,
            file_name TEXT,
            file_original TEXT
        );
        """
    )
    db.commit()
    db.close()


# ---------- Utilidades ----------
@app.before_request
def csrf_protect():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_hex(16)
    if request.method == "POST":
        token = request.form.get("_csrf", "")
        if not secrets.compare_digest(token, session["_csrf"]):
            abort(400, "Token CSRF inválido")


@app.before_request
def load_user():
    uid = session.get("user_id")
    g.user = None
    if uid:
        g.user = get_db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()


@app.context_processor
def inject_globals():
    return {"csrf_token": session.get("_csrf", ""), "current_user": g.get("user")}


def login_required(view):
    @wraps(view)
    def wrapped(*a, **kw):
        if g.user is None:
            flash("Inicia sesión para continuar.", "warning")
            return redirect(url_for("login"))
        return view(*a, **kw)
    return wrapped


def ext_of(filename):
    return filename.rsplit(".", 1)[-1].lower() if "." in filename else ""


def get_student_or_404(student_id):
    s = get_db().execute("SELECT * FROM students WHERE id = ?", (student_id,)).fetchone()
    if s is None:
        abort(404)
    return s


def save_upload(file):
    """Guarda el archivo y devuelve (nombre_guardado, nombre_original) o None."""
    if not file or not file.filename:
        return None
    original = secure_filename(file.filename)
    ext = ext_of(original)
    if ext not in ALLOWED_EXT:
        raise ValueError("Tipo de archivo no permitido (solo PNG, JPG, GIF o PDF).")
    stored = f"{uuid.uuid4().hex}.{ext}"
    file.save(os.path.join(UPLOAD_DIR, stored))
    return stored, original or stored


def remove_file(stored):
    if stored:
        try:
            os.remove(os.path.join(UPLOAD_DIR, stored))
        except OSError:
            pass


def read_student_form():
    f = request.form
    data = {k: f.get(k, "").strip() for k in
            ("first_name", "last_name", "cedula", "email", "career", "semester")}
    errors = []
    if not all(data.values()):
        errors.append("Todos los campos son obligatorios.")
    if data["email"] and not EMAIL_RE.match(data["email"]):
        errors.append("Correo inválido.")
    if not data["semester"].isdigit() or not 1 <= int(data["semester"]) <= 20:
        errors.append("El semestre debe ser un número entre 1 y 20.")
    return data, errors


# ---------- Autenticación ----------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        pw = request.form.get("password", "")
        pw2 = request.form.get("password2", "")
        error = None
        if not name or not email or not pw:
            error = "Todos los campos son obligatorios."
        elif not EMAIL_RE.match(email):
            error = "Correo inválido."
        elif len(pw) < 8:
            error = "La contraseña debe tener al menos 8 caracteres."
        elif pw != pw2:
            error = "Las contraseñas no coinciden."
        if error is None:
            try:
                get_db().execute(
                    "INSERT INTO users (full_name, email, password_hash) VALUES (?, ?, ?)",
                    (name, email, generate_password_hash(pw)))
                get_db().commit()
                flash("Cuenta creada. Ya puedes iniciar sesión.", "success")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                error = "Ya existe una cuenta con ese correo."
        flash(error, "danger")
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        pw = request.form.get("password", "")
        user = get_db().execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        if user and check_password_hash(user["password_hash"], pw):
            session.clear()
            session["user_id"] = user["id"]
            session["_csrf"] = secrets.token_hex(16)
            return redirect(url_for("dashboard"))
        flash("Correo o contraseña incorrectos.", "danger")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("Sesión cerrada.", "info")
    return redirect(url_for("login"))


# ---------- Estudiantes ----------
@app.route("/")
def index():
    return redirect(url_for("dashboard" if g.user else "login"))


@app.route("/dashboard")
@login_required
def dashboard():
    q = request.args.get("q", "").strip()
    sql, params = "SELECT * FROM students", ()
    if q:
        like = f"%{q}%"
        sql += (" WHERE first_name LIKE ? OR last_name LIKE ? OR cedula LIKE ?"
                " OR email LIKE ? OR (first_name || ' ' || last_name) LIKE ?")
        params = (like,) * 5
    students = get_db().execute(sql + " ORDER BY last_name, first_name", params).fetchall()
    return render_template("dashboard.html", students=students, q=q)


@app.route("/students/new", methods=["GET", "POST"])
@login_required
def student_create():
    data = {}
    if request.method == "POST":
        data, errors = read_student_form()
        stored = None
        if not errors:
            try:
                stored = save_upload(request.files.get("file"))
            except ValueError as e:
                errors.append(str(e))
        if not errors:
            try:
                get_db().execute(
                    "INSERT INTO students (first_name, last_name, cedula, email, career,"
                    " semester, file_name, file_original) VALUES (?,?,?,?,?,?,?,?)",
                    (data["first_name"], data["last_name"], data["cedula"], data["email"],
                     data["career"], int(data["semester"]),
                     stored[0] if stored else None, stored[1] if stored else None))
                get_db().commit()
                flash("Estudiante creado.", "success")
                return redirect(url_for("dashboard"))
            except sqlite3.IntegrityError:
                errors.append("Ya existe un estudiante con esa cédula.")
        if stored:
            remove_file(stored[0])
        for e in errors:
            flash(e, "danger")
    return render_template("student_form.html", student=data, editing=False)


@app.route("/students/<int:student_id>")
@login_required
def student_detail(student_id):
    s = get_student_or_404(student_id)
    is_image = bool(s["file_name"]) and ext_of(s["file_name"]) in IMAGE_EXT
    return render_template("student_detail.html", s=s, is_image=is_image)


@app.route("/students/<int:student_id>/edit", methods=["GET", "POST"])
@login_required
def student_edit(student_id):
    s = get_student_or_404(student_id)
    if request.method == "POST":
        data, errors = read_student_form()
        stored = None
        if not errors:
            try:
                stored = save_upload(request.files.get("file"))
            except ValueError as e:
                errors.append(str(e))
        if not errors:
            db = get_db()
            try:
                db.execute(
                    "UPDATE students SET first_name=?, last_name=?, cedula=?, email=?,"
                    " career=?, semester=? WHERE id=?",
                    (data["first_name"], data["last_name"], data["cedula"], data["email"],
                     data["career"], int(data["semester"]), student_id))
                if stored:
                    db.execute("UPDATE students SET file_name=?, file_original=? WHERE id=?",
                               (stored[0], stored[1], student_id))
                db.commit()
                if stored:
                    remove_file(s["file_name"])
                flash("Estudiante actualizado.", "success")
                return redirect(url_for("student_detail", student_id=student_id))
            except sqlite3.IntegrityError:
                db.rollback()
                errors.append("Ya existe un estudiante con esa cédula.")
        if stored:
            remove_file(stored[0])
        for e in errors:
            flash(e, "danger")
        s = {**data, "id": student_id, "file_original": s["file_original"]}
    return render_template("student_form.html", student=s, editing=True)


@app.route("/students/<int:student_id>/delete", methods=["POST"])
@login_required
def student_delete(student_id):
    s = get_student_or_404(student_id)
    get_db().execute("DELETE FROM students WHERE id = ?", (student_id,))
    get_db().commit()
    remove_file(s["file_name"])
    flash("Estudiante eliminado.", "info")
    return redirect(url_for("dashboard"))


@app.route("/students/<int:student_id>/file")
@login_required
def student_file(student_id):
    s = get_student_or_404(student_id)
    if not s["file_name"]:
        abort(404)
    download = request.args.get("download") == "1"
    return send_from_directory(UPLOAD_DIR, s["file_name"], as_attachment=download,
                               download_name=s["file_original"])


@app.errorhandler(413)
def too_large(_e):
    flash("El archivo supera el máximo de 5 MB.", "danger")
    return redirect(request.referrer or url_for("dashboard"))


init_db()

if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1",
            port=5003)
