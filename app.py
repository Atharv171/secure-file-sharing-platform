import os
import sqlite3
import base64
from flask import Flask, g, request, render_template, redirect, url_for, session, send_file, flash
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

app = Flask(__name__)
app.config["SECRET_KEY"] = "dev-only-change-me"

DB_PATH = os.path.join(os.path.dirname(__file__), "app.db")
STORAGE_DIR = os.path.join(os.path.dirname(__file__), "encrypted_files")

# This is the "master key" that encrypts each file's individual key.
# In production this would come from a secure environment variable, never hardcoded.
# This is the "master key" that encrypts each file's individual key.
# In production this would come from a secure environment variable, never hardcoded.
# We persist it to a local file so it survives server restarts (otherwise old files
# would become undecryptable every time we restart the app during development).
MASTER_KEY_PATH = os.path.join(os.path.dirname(__file__), "master.key")
if os.path.exists(MASTER_KEY_PATH):
    with open(MASTER_KEY_PATH, "rb") as f:
        MASTER_KEY = f.read()
else:
    MASTER_KEY = os.urandom(32)
    with open(MASTER_KEY_PATH, "wb") as f:
        f.write(MASTER_KEY)


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner_id INTEGER NOT NULL,
            original_filename TEXT NOT NULL,
            stored_filename TEXT NOT NULL,
            encrypted_file_key TEXT NOT NULL,
            nonce TEXT NOT NULL,
            FOREIGN KEY (owner_id) REFERENCES users (id)
        )
    """)
    conn.commit()
    conn.close()


def login_required(view):
    from functools import wraps
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


@app.route("/")
def home():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]

        db = get_db()
        existing = db.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
        if existing:
            return render_template("register.html", error="Username already taken.")

        password_hash = generate_password_hash(password)
        db.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)", (username, password_hash))
        db.commit()
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]

        db = get_db()
        user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

        if user is None or not check_password_hash(user["password_hash"], password):
            return render_template("login.html", error="Invalid username or password.")

        session["user_id"] = user["id"]
        session["username"] = user["username"]
        return redirect(url_for("dashboard"))

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    files = db.execute(
        "SELECT id, original_filename FROM files WHERE owner_id = ?", (session["user_id"],)
    ).fetchall()
    return render_template("dashboard.html", username=session["username"], files=files)


@app.route("/upload", methods=["POST"])
@login_required
def upload():
    uploaded_file = request.files.get("file")
    if not uploaded_file or uploaded_file.filename == "":
        return redirect(url_for("dashboard"))

    original_filename = secure_filename(uploaded_file.filename)
    file_bytes = uploaded_file.read()

    # Step 1: generate a fresh, random AES-256 key for THIS file only
    file_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    aesgcm = AESGCM(file_key)
    encrypted_bytes = aesgcm.encrypt(nonce, file_bytes, associated_data=None)

    # Step 2: encrypt the file's own key using the master key ("envelope encryption")
    master_nonce = os.urandom(12)
    master_aesgcm = AESGCM(MASTER_KEY)
    encrypted_file_key = master_aesgcm.encrypt(master_nonce, file_key, associated_data=None)

    # Step 3: save the encrypted file to disk under a random name
    stored_filename = base64.urlsafe_b64encode(os.urandom(16)).decode() + ".enc"
    with open(os.path.join(STORAGE_DIR, stored_filename), "wb") as f:
        f.write(encrypted_bytes)

    # Step 4: store metadata + encrypted key in the database (never the raw key)
    db = get_db()
    db.execute(
        "INSERT INTO files (owner_id, original_filename, stored_filename, encrypted_file_key, nonce) VALUES (?, ?, ?, ?, ?)",
        (
            session["user_id"],
            original_filename,
            stored_filename,
            base64.b64encode(master_nonce + encrypted_file_key).decode(),
            base64.b64encode(nonce).decode(),
        ),
    )
    db.commit()
    return redirect(url_for("dashboard"))


@app.route("/download/<int:file_id>")
@login_required
def download(file_id):
    db = get_db()
    file_row = db.execute(
        "SELECT * FROM files WHERE id = ? AND owner_id = ?", (file_id, session["user_id"])
    ).fetchone()
    if file_row is None:
        return "File not found or access denied.", 404

    # Reverse the envelope: decrypt the file's key using the master key
    combined = base64.b64decode(file_row["encrypted_file_key"])
    master_nonce, encrypted_file_key = combined[:12], combined[12:]
    master_aesgcm = AESGCM(MASTER_KEY)
    file_key = master_aesgcm.decrypt(master_nonce, encrypted_file_key, associated_data=None)

    # Now decrypt the actual file using its own key
    nonce = base64.b64decode(file_row["nonce"])
    with open(os.path.join(STORAGE_DIR, file_row["stored_filename"]), "rb") as f:
        encrypted_bytes = f.read()
    aesgcm = AESGCM(file_key)
    decrypted_bytes = aesgcm.decrypt(nonce, encrypted_bytes, associated_data=None)

    temp_path = os.path.join(STORAGE_DIR, "_temp_" + file_row["original_filename"])
    with open(temp_path, "wb") as f:
        f.write(decrypted_bytes)

    return send_file(temp_path, as_attachment=True, download_name=file_row["original_filename"])


if __name__ == "__main__":
    os.makedirs(STORAGE_DIR, exist_ok=True)
    init_db()
    app.run(debug=True, port=5000)
