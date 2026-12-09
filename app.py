import os
import sqlite3
import hashlib
import hmac
import secrets
import requests
import uuid
from werkzeug.utils import secure_filename
from dotenv import load_dotenv
from datetime import datetime, date, timedelta
from functools import wraps
from flask import Flask, g, render_template, request, redirect, url_for, session, flash, abort

APP_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(APP_DIR, ".env"))
DB_PATH = os.path.join(APP_DIR, "khataflow.db")
UPLOAD_DIR = os.path.join(APP_DIR, "static", "uploads", "products")
os.makedirs(UPLOAD_DIR, exist_ok=True)
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024
app.secret_key = os.environ.get("KHATAFLOW_SECRET_KEY") or secrets.token_hex(32)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH, timeout=30)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
        # Speed settings: larger page cache, memory-mapped reads, in-memory temp tables.
        g.db.execute("PRAGMA synchronous = NORMAL")
        g.db.execute("PRAGMA cache_size = -65536")      # 64 MB cache per connection
        g.db.execute("PRAGMA mmap_size = 268435456")    # 256 MB memory-mapped reads
        g.db.execute("PRAGMA temp_store = MEMORY")
    return g.db

@app.teardown_appcontext
def close_db(_error=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()

def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310000)
    return salt.hex() + "$" + digest.hex()

def check_password(password, stored):
    try:
        salt_hex, digest_hex = stored.split("$", 1)
        candidate = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), 310000)
        return hmac.compare_digest(candidate.hex(), digest_hex)
    except (ValueError, TypeError):
        return False

def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS shops (
      id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, location TEXT DEFAULT '',
      active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE,
      full_name TEXT NOT NULL, password_hash TEXT NOT NULL,
      role TEXT NOT NULL CHECK(role IN ('owner','manager','worker')),
      shop_id INTEGER REFERENCES shops(id), active INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS products (
      id INTEGER PRIMARY KEY AUTOINCREMENT, shop_id INTEGER NOT NULL REFERENCES shops(id),
      name TEXT NOT NULL, sku TEXT DEFAULT '', quantity INTEGER NOT NULL DEFAULT 0,
      price_paisa INTEGER NOT NULL DEFAULT 0, cost_paisa INTEGER NOT NULL DEFAULT 0,
      active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL,
      category TEXT NOT NULL DEFAULT 'General', description TEXT NOT NULL DEFAULT '',
      image_filename TEXT NOT NULL DEFAULT '', public_visible INTEGER NOT NULL DEFAULT 1
    );
    CREATE TABLE IF NOT EXISTS customers (
      id INTEGER PRIMARY KEY AUTOINCREMENT, shop_id INTEGER NOT NULL REFERENCES shops(id),
      name TEXT NOT NULL, phone TEXT DEFAULT '', notes TEXT DEFAULT '', active INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL, sms_consent INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS khata_entries (
      id INTEGER PRIMARY KEY AUTOINCREMENT, shop_id INTEGER NOT NULL REFERENCES shops(id),
      customer_id INTEGER NOT NULL REFERENCES customers(id), kind TEXT NOT NULL CHECK(kind IN ('credit','payment')),
      amount_paisa INTEGER NOT NULL CHECK(amount_paisa > 0), note TEXT DEFAULT '',
      created_by INTEGER NOT NULL REFERENCES users(id), created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS sales (
      id INTEGER PRIMARY KEY AUTOINCREMENT, shop_id INTEGER NOT NULL REFERENCES shops(id),
      product_id INTEGER NOT NULL REFERENCES products(id), customer_id INTEGER REFERENCES customers(id),
      quantity INTEGER NOT NULL CHECK(quantity > 0), unit_price_paisa INTEGER NOT NULL,
      total_paisa INTEGER NOT NULL, payment_type TEXT NOT NULL CHECK(payment_type IN ('cash','credit')),
      created_by INTEGER NOT NULL REFERENCES users(id), created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS expenses (
      id INTEGER PRIMARY KEY AUTOINCREMENT, shop_id INTEGER NOT NULL REFERENCES shops(id),
      title TEXT NOT NULL, amount_paisa INTEGER NOT NULL CHECK(amount_paisa > 0),
      note TEXT DEFAULT '', created_by INTEGER NOT NULL REFERENCES users(id), created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS activity_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT, shop_id INTEGER REFERENCES shops(id),
      user_id INTEGER REFERENCES users(id), action TEXT NOT NULL, details TEXT DEFAULT '',
      created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS message_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      shop_id INTEGER REFERENCES shops(id), customer_id INTEGER REFERENCES customers(id),
      user_id INTEGER REFERENCES users(id), channel TEXT NOT NULL DEFAULT 'sms',
      recipient TEXT NOT NULL, message_type TEXT NOT NULL, message_text TEXT NOT NULL,
      provider_message_id TEXT DEFAULT '', status TEXT NOT NULL,
      provider_response TEXT DEFAULT '', created_at TEXT NOT NULL,
      owner_only INTEGER NOT NULL DEFAULT 0
    );
    """)
    # Performance: write-ahead logging lets many users read while others save.
    conn.execute("PRAGMA journal_mode = WAL")
    # Indexes. Without these every page scans the whole table (hundreds of thousands of rows).
    # The "covering" khata/sales/expenses indexes let totals be summed from the index alone.
    conn.executescript("""
    CREATE INDEX IF NOT EXISTS idx_khata_customer ON khata_entries(customer_id, kind, amount_paisa);
    CREATE INDEX IF NOT EXISTS idx_khata_shop ON khata_entries(shop_id, kind, amount_paisa);
    CREATE INDEX IF NOT EXISTS idx_customers_shop ON customers(shop_id, active, name);
    CREATE INDEX IF NOT EXISTS idx_customers_phone ON customers(phone);
    CREATE INDEX IF NOT EXISTS idx_sales_shop_date ON sales(shop_id, created_at, payment_type, total_paisa);
    CREATE INDEX IF NOT EXISTS idx_sales_date ON sales(created_at);
    CREATE INDEX IF NOT EXISTS idx_sales_customer ON sales(customer_id);
    CREATE INDEX IF NOT EXISTS idx_sales_product ON sales(product_id);
    CREATE INDEX IF NOT EXISTS idx_expenses_shop_date ON expenses(shop_id, created_at, amount_paisa);
    CREATE INDEX IF NOT EXISTS idx_expenses_date ON expenses(created_at);
    CREATE INDEX IF NOT EXISTS idx_products_shop ON products(shop_id, active, name);
    CREATE INDEX IF NOT EXISTS idx_activity_shop ON activity_logs(shop_id, id);
    CREATE INDEX IF NOT EXISTS idx_messages_shop ON message_logs(shop_id, id);
    """)
    if not conn.execute("SELECT 1 FROM sqlite_master WHERE name='sqlite_stat1'").fetchone():
        conn.execute("ANALYZE")  # one-time: teaches SQLite the table sizes so it picks the fast plan
    # Migrate existing databases safely.
    customer_columns = {row[1] for row in conn.execute("PRAGMA table_info(customers)").fetchall()}
    if "sms_consent" not in customer_columns:
        conn.execute("ALTER TABLE customers ADD COLUMN sms_consent INTEGER NOT NULL DEFAULT 0")
    product_columns = {row[1] for row in conn.execute("PRAGMA table_info(products)").fetchall()}
    for column, definition in [("category", "TEXT NOT NULL DEFAULT 'General'"), ("description", "TEXT NOT NULL DEFAULT ''"), ("image_filename", "TEXT NOT NULL DEFAULT ''"), ("public_visible", "INTEGER NOT NULL DEFAULT 1")]:
        if column not in product_columns:
            conn.execute(f"ALTER TABLE products ADD COLUMN {column} {definition}")
    message_columns = {row[1] for row in conn.execute("PRAGMA table_info(message_logs)").fetchall()}
    if "owner_only" not in message_columns:
        conn.execute("ALTER TABLE message_logs ADD COLUMN owner_only INTEGER NOT NULL DEFAULT 0")
    conn.commit()
    conn.close()

def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def log_action(action, details="", shop_id=None, user_id=None):
    if user_id is None:
        user_id = session.get("user_id")
    if shop_id is None:
        shop_id = session.get("shop_id")
    db().execute("INSERT INTO activity_logs(shop_id,user_id,action,details,created_at) VALUES(?,?,?,?,?)",
                 (shop_id, user_id, action, details[:500], now()))
    db().commit()

def current_user():
    if not session.get("user_id"):
        return None
    if "_user" not in g or g._user_id != session["user_id"]:
        g._user = db().execute("SELECT * FROM users WHERE id=? AND active=1", (session["user_id"],)).fetchone()
        g._user_id = session["user_id"]
    return g._user

def day_range(day):
    """Return (start, end) strings so created_at can use its index instead of date(created_at)."""
    d = date.fromisoformat(day)
    return d.isoformat(), (d + timedelta(days=1)).isoformat()

PAGE_SIZE = 50

def paginate(total, page, per_page=PAGE_SIZE):
    pages = max((total + per_page - 1) // per_page, 1)
    page = min(max(page, 1), pages)
    return page, pages, (page - 1) * per_page

@app.context_processor
def inject_globals():
    return {"current_user": current_user(), "today": date.today().isoformat(), "current_datetime": datetime.now().strftime("%Y-%m-%dT%H:%M")}

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not current_user():
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper

def roles_required(*roles):
    def deco(fn):
        @wraps(fn)
        @login_required
        def wrapper(*args, **kwargs):
            user = current_user()
            if user["role"] not in roles:
                abort(403)
            return fn(*args, **kwargs)
        return wrapper
    return deco

def shop_scope():
    user = current_user()
    if user["role"] == "owner":
        requested = request.args.get("shop_id", type=int) or request.form.get("shop_id", type=int)
        if requested:
            return db().execute("SELECT * FROM shops WHERE id=? AND active=1", (requested,)).fetchone()
        return None
    return db().execute("SELECT * FROM shops WHERE id=? AND active=1", (user["shop_id"],)).fetchone()

def visible_shop_ids():
    user = current_user()
    if user["role"] == "owner":
        return [r["id"] for r in db().execute("SELECT id FROM shops WHERE active=1").fetchall()]
    return [user["shop_id"]] if user["shop_id"] else []

def require_shop(shop_id):
    user = current_user()
    if user["role"] != "owner" and user["shop_id"] != shop_id:
        abort(403)
    exists = db().execute("SELECT id FROM shops WHERE id=? AND active=1", (shop_id,)).fetchone()
    if not exists:
        abort(404)

def money(paisa):
    return f"Rs. {int(paisa or 0)/100:,.2f}"

@app.template_filter("money")
def money_filter(paisa):
    return money(paisa)

def to_paisa(value):
    try:
        return int(round(float(value) * 100))
    except (ValueError, TypeError):
        return 0

@app.route("/")
def index():
    if not current_user():
        return redirect(url_for("login"))
    return redirect(url_for("dashboard"))

@app.route("/setup", methods=["GET", "POST"])
def setup():
    init_db()
    count = db().execute("SELECT COUNT(*) AS n FROM users").fetchone()["n"]
    if count:
        flash("Setup is already complete. Sign in with your owner account.", "info")
        return redirect(url_for("login"))
    if request.method == "POST":
        name = request.form.get("full_name", "").strip()
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")
        if not name or not username or len(password) < 10:
            flash("Enter your name and username. Password must be at least 10 characters.", "error")
        elif password != confirm:
            flash("Passwords do not match.", "error")
        else:
            cur = db().execute("INSERT INTO users(username,full_name,password_hash,role,shop_id,created_at) VALUES(?,?,?,?,?,?)",
                               (username, name, hash_password(password), "owner", None, now()))
            db().commit()
            session.clear()
            session["user_id"] = cur.lastrowid
            log_action("Initial owner account created", username, user_id=cur.lastrowid, shop_id=None)
            return redirect(url_for("dashboard"))
    return render_template("setup.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        user = db().execute("SELECT * FROM users WHERE username=? AND active=1", (username,)).fetchone()
        if user and check_password(password, user["password_hash"]):
            session.clear()
            session["user_id"] = user["id"]
            session.permanent = False
            log_action("Login", username, shop_id=user["shop_id"], user_id=user["id"])
            return redirect(url_for("dashboard"))
        flash("Incorrect username or password, or account is disabled.", "error")
    return render_template("login.html")

@app.route("/logout", methods=["POST"])
@login_required
def logout():
    log_action("Logout")
    session.clear()
    return redirect(url_for("login"))

@app.route("/dashboard")
@login_required
def dashboard():
    user = current_user()
    ids = visible_shop_ids()
    placeholders = ",".join("?" for _ in ids) or "NULL"
    shop_filter = f"shop_id IN ({placeholders})"
    params = ids
    d0, d1 = day_range(date.today().isoformat())
    today_sales = db().execute(f"SELECT COALESCE(SUM(total_paisa),0) n FROM sales WHERE {shop_filter} AND created_at>=? AND created_at<?", [*params, d0, d1]).fetchone()["n"]
    today_expenses = db().execute(f"SELECT COALESCE(SUM(amount_paisa),0) n FROM expenses WHERE {shop_filter} AND created_at>=? AND created_at<?", [*params, d0, d1]).fetchone()["n"]
    low_stock = db().execute(f"SELECT COUNT(*) n FROM products WHERE {shop_filter} AND active=1 AND quantity<=5", params).fetchone()["n"]
    outstanding = db().execute(f"""
      SELECT COALESCE(SUM(CASE WHEN kind='credit' THEN amount_paisa ELSE -amount_paisa END),0) n
      FROM khata_entries WHERE {shop_filter}
    """, params).fetchone()["n"]
    shops = db().execute("SELECT s.*, (SELECT COUNT(*) FROM products p WHERE p.shop_id=s.id AND p.active=1) product_count FROM shops s WHERE s.active=1 ORDER BY s.name").fetchall() if user["role"] == "owner" else []
    recent = db().execute(f"SELECT a.*,u.full_name,s.name shop_name FROM activity_logs a LEFT JOIN users u ON u.id=a.user_id LEFT JOIN shops s ON s.id=a.shop_id WHERE (a.shop_id IN ({placeholders}) OR a.shop_id IS NULL) ORDER BY a.id DESC LIMIT 8", params).fetchall()
    return render_template("dashboard.html", today_sales=today_sales, today_expenses=today_expenses,
                           low_stock=low_stock, outstanding=outstanding, shops=shops, recent=recent)

@app.route("/shops", methods=["GET", "POST"])
@roles_required("owner")
def shops():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        location = request.form.get("location", "").strip()
        if not name:
            flash("Shop name is required.", "error")
        else:
            cur = db().execute("INSERT INTO shops(name,location,created_at) VALUES(?,?,?)", (name, location, now()))
            db().commit()
            log_action("Shop created", f"{name} | {location}", shop_id=cur.lastrowid)
            flash("Shop added.", "success")
            return redirect(url_for("shops"))
    rows = db().execute("SELECT * FROM shops ORDER BY name").fetchall()
    return render_template("shops.html", shops=rows)

@app.route("/shops/<int:shop_id>/edit", methods=["GET", "POST"])
@roles_required("owner")
def edit_shop(shop_id):
    shop = db().execute("SELECT * FROM shops WHERE id=?", (shop_id,)).fetchone()
    if not shop: abort(404)
    if request.method == "POST":
        name=request.form.get("name", "").strip(); location=request.form.get("location", "").strip()
        if not name: flash("Shop name is required.", "error")
        else:
            db().execute("UPDATE shops SET name=?,location=? WHERE id=?", (name,location,shop_id)); db().commit()
            log_action("Shop edited", name, shop_id=shop_id); flash("Shop details updated.", "success")
            return redirect(url_for("shops"))
    return render_template("edit_shop.html", shop=shop)

@app.route("/shops/<int:shop_id>/deactivate", methods=["POST"])
@roles_required("owner")
def deactivate_shop(shop_id):
    shop = db().execute("SELECT * FROM shops WHERE id=? AND active=1", (shop_id,)).fetchone()
    if not shop:
        abort(404)
    db().execute("UPDATE shops SET active=0 WHERE id=?", (shop_id,))
    db().commit()
    log_action("Shop removed", shop["name"], shop_id=shop_id)
    flash("Shop removed from active shops.", "success")
    return redirect(url_for("shops"))

@app.route("/users", methods=["GET", "POST"])
@roles_required("owner", "manager")
def users():
    user = current_user()
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        full_name = request.form.get("full_name", "").strip()
        password = request.form.get("password", "")
        role = request.form.get("role", "worker")
        shop_id = request.form.get("shop_id", type=int)
        if user["role"] == "manager":
            role, shop_id = "worker", user["shop_id"]
        if role not in ("manager", "worker") or not username or not full_name or len(password) < 10 or not shop_id:
            flash("Complete all fields. Password must be at least 10 characters.", "error")
        elif user["role"] != "owner" and shop_id != user["shop_id"]:
            abort(403)
        else:
            try:
                db().execute("INSERT INTO users(username,full_name,password_hash,role,shop_id,created_at) VALUES(?,?,?,?,?,?)",
                             (username, full_name, hash_password(password), role, shop_id, now()))
                db().commit()
                log_action("Account created", f"{username} ({role})", shop_id=shop_id)
                flash("Account created.", "success")
                return redirect(url_for("users"))
            except sqlite3.IntegrityError:
                flash("That username is already in use.", "error")
    if user["role"] == "owner":
        shops_list = db().execute("SELECT * FROM shops WHERE active=1 ORDER BY name").fetchall()
        rows = db().execute("SELECT u.*,s.name shop_name FROM users u LEFT JOIN shops s ON s.id=u.shop_id ORDER BY u.role,u.full_name").fetchall()
    else:
        shops_list = db().execute("SELECT * FROM shops WHERE id=?", (user["shop_id"],)).fetchall()
        rows = db().execute("SELECT u.*,s.name shop_name FROM users u LEFT JOIN shops s ON s.id=u.shop_id WHERE u.shop_id=? ORDER BY u.role,u.full_name", (user["shop_id"],)).fetchall()
    return render_template("users.html", users=rows, shops=shops_list)

@app.route("/users/<int:user_id>/edit", methods=["GET", "POST"])
@roles_required("owner", "manager")
def edit_user(user_id):
    actor = current_user()
    target = db().execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    if not target or target["role"] == "owner" or (actor["role"] == "manager" and (target["shop_id"] != actor["shop_id"] or target["role"] != "worker")):
        abort(404)
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        full_name = request.form.get("full_name", "").strip()
        password = request.form.get("password", "")
        role = request.form.get("role", target["role"])
        shop_id = request.form.get("shop_id", type=int)
        if actor["role"] == "manager":
            role, shop_id = "worker", actor["shop_id"]
        if not username or not full_name or role not in ("manager", "worker") or not shop_id or (password and len(password) < 10):
            flash("Enter a valid username, name, role and shop. A new password must contain at least 10 characters.", "error")
        elif actor["role"] != "owner" and shop_id != actor["shop_id"]:
            abort(403)
        else:
            try:
                if password:
                    db().execute("UPDATE users SET username=?,full_name=?,password_hash=?,role=?,shop_id=? WHERE id=?", (username, full_name, hash_password(password), role, shop_id, user_id))
                else:
                    db().execute("UPDATE users SET username=?,full_name=?,role=?,shop_id=? WHERE id=?", (username, full_name, role, shop_id, user_id))
                db().commit()
                log_action("Account edited", f"{username} ({role})", shop_id=shop_id)
                flash("Account details updated.", "success")
                return redirect(url_for("users"))
            except sqlite3.IntegrityError:
                flash("That username is already in use.", "error")
    shops_list = db().execute("SELECT * FROM shops WHERE active=1 ORDER BY name").fetchall() if actor["role"] == "owner" else db().execute("SELECT * FROM shops WHERE id=?", (actor["shop_id"],)).fetchall()
    return render_template("edit_user.html", account=target, shops=shops_list)

@app.route("/users/<int:user_id>/toggle", methods=["POST"])
@roles_required("owner", "manager")
def toggle_user(user_id):
    actor = current_user()
    target = db().execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    if not target or target["role"] == "owner" or (actor["role"] == "manager" and (target["shop_id"] != actor["shop_id"] or target["role"] != "worker")):
        abort(403)
    if target["id"] == actor["id"]:
        flash("You cannot disable your own account.", "error")
    else:
        db().execute("UPDATE users SET active=? WHERE id=?", (0 if target["active"] else 1, user_id))
        db().commit()
        log_action("Account status changed", f"{target['username']} active={not target['active']}", shop_id=target["shop_id"])
    return redirect(url_for("users"))

@app.route("/products", methods=["GET", "POST"])
@login_required
def products():
    user = current_user()
    if user["role"] == "worker" and request.method == "POST":
        abort(403)
    if request.method == "POST":
        shop_id = request.form.get("shop_id", type=int) if user["role"] == "owner" else user["shop_id"]
        require_shop(shop_id)
        name = request.form.get("name", "").strip()
        sku = request.form.get("sku", "").strip()
        category = request.form.get("category", "General").strip() or "General"
        description = request.form.get("description", "").strip()[:2000]
        qty = request.form.get("quantity", type=int, default=0)
        price = to_paisa(request.form.get("price"))
        cost = to_paisa(request.form.get("cost"))
        image_file = request.files.get("image")
        image_filename = ""
        image_error = None
        if image_file and image_file.filename:
            original = secure_filename(image_file.filename)
            ext = os.path.splitext(original)[1].lower()
            if ext not in {".jpg", ".jpeg", ".png", ".webp"}:
                image_error = "Product image must be JPG, PNG, or WEBP."
            else:
                image_filename = uuid.uuid4().hex + ext
        if image_error:
            flash(image_error, "error")
        elif not name or qty < 0 or price < 0 or cost < 0:
            flash("Enter a product name and valid non-negative amounts.", "error")
        else:
            if image_filename:
                image_file.save(os.path.join(UPLOAD_DIR, image_filename))
            db().execute("INSERT INTO products(shop_id,name,sku,quantity,price_paisa,cost_paisa,created_at,category,description,image_filename,public_visible) VALUES(?,?,?,?,?,?,?,?,?,?,1)",
                         (shop_id, name, sku, qty, price, cost, now(), category, description, image_filename))
            db().commit()
            log_action("Product added", f"{name}, qty={qty}, price={price}", shop_id=shop_id)
            flash("Product added to inventory and public catalogue.", "success")
            return redirect(url_for("products"))
    ids = visible_shop_ids()
    placeholders = ",".join("?" for _ in ids) or "NULL"
    rows = db().execute(f"SELECT p.*,s.name shop_name FROM products p JOIN shops s ON s.id=p.shop_id WHERE p.shop_id IN ({placeholders}) AND p.active=1 ORDER BY s.name,p.name", ids).fetchall()
    shops_list = db().execute("SELECT * FROM shops WHERE active=1 ORDER BY name").fetchall() if user["role"] == "owner" else []
    return render_template("products.html", products=rows, shops=shops_list)

@app.route("/store")
def public_store():
    search = request.args.get("q", "").strip()[:100]
    selected_shop = request.args.get("shop", type=int)
    category = request.args.get("cat", "").strip()[:60]
    base = "FROM products p JOIN shops s ON s.id=p.shop_id WHERE p.active=1 AND p.public_visible=1 AND s.active=1"
    shops = db().execute("""SELECT s.id, s.name, s.location, COUNT(p.id) product_count FROM shops s
        JOIN products p ON p.shop_id=s.id WHERE s.active=1 AND p.active=1 AND p.public_visible=1
        GROUP BY s.id ORDER BY s.name""").fetchall()
    categories = db().execute(f"SELECT p.category name, COUNT(*) n {base} GROUP BY p.category ORDER BY n DESC, p.category LIMIT 16").fetchall()
    where, params = "", []
    if search:
        where += " AND (p.name LIKE ? OR p.category LIKE ? OR p.description LIKE ? OR p.sku LIKE ? OR s.name LIKE ?)"
        params += [f"%{search}%"] * 5
    if selected_shop:
        where += " AND s.id=?"
        params.append(selected_shop)
    if category:
        where += " AND p.category=?"
        params.append(category)
    total = db().execute(f"SELECT COUNT(*) n {base}{where}", params).fetchone()["n"]
    page, pages, offset = paginate(total, request.args.get("page", 1, type=int), 24)
    products_rows = db().execute(f"SELECT p.*,s.name shop_name,s.location shop_location {base}{where} ORDER BY s.name,p.name LIMIT 24 OFFSET ?", [*params, offset]).fetchall()
    locations = sorted({s_["location"] for s_ in shops if s_["location"]})
    contact = "".join(ch for ch in os.environ.get("PUBLIC_CONTACT_WHATSAPP", "") if ch.isdigit())
    return render_template("store.html", products=products_rows, shops=shops, categories=categories, locations=locations,
                           search=search, selected_shop=selected_shop, category=category, whatsapp_number=contact,
                           page=page, pages=pages, total=total)

@app.route("/products/<int:product_id>/edit", methods=["GET", "POST"])
@roles_required("owner", "manager")
def edit_product(product_id):
    product=db().execute("SELECT * FROM products WHERE id=?",(product_id,)).fetchone()
    if not product: abort(404)
    require_shop(product["shop_id"])
    if request.method == "POST":
        name=request.form.get("name", "").strip(); sku=request.form.get("sku", "").strip(); category=request.form.get("category", "General").strip() or "General"
        description=request.form.get("description", "").strip(); quantity=request.form.get("quantity", type=int, default=-1); price=to_paisa(request.form.get("price")); cost=to_paisa(request.form.get("cost"))
        if not name or quantity < 0 or price < 0 or cost < 0: flash("Check product details and numeric values.", "error")
        else:
            db().execute("UPDATE products SET name=?,sku=?,category=?,description=?,quantity=?,price_paisa=?,cost_paisa=? WHERE id=?",(name,sku,category,description,quantity,price,cost,product_id));db().commit()
            log_action("Product edited",name,shop_id=product["shop_id"]);flash("Product updated.","success");return redirect(url_for("products"))
    return render_template("edit_product.html", product=product)

@app.route("/products/<int:product_id>/stock", methods=["POST"])
@roles_required("owner", "manager")
def adjust_stock(product_id):
    p = db().execute("SELECT * FROM products WHERE id=? AND active=1", (product_id,)).fetchone()
    if not p:
        abort(404)
    require_shop(p["shop_id"])
    delta = request.form.get("delta", type=int, default=0)
    new_qty = p["quantity"] + delta
    if delta == 0 or new_qty < 0:
        flash("Stock change must be non-zero and cannot make stock negative.", "error")
    else:
        db().execute("UPDATE products SET quantity=? WHERE id=?", (new_qty, product_id))
        db().commit()
        log_action("Stock adjusted", f"{p['name']}: {p['quantity']} to {new_qty}", shop_id=p["shop_id"])
        flash("Stock updated.", "success")
    return redirect(url_for("products"))

@app.route("/products/<int:product_id>/deactivate", methods=["POST"])
@roles_required("owner", "manager")
def deactivate_product(product_id):
    p = db().execute("SELECT * FROM products WHERE id=? AND active=1", (product_id,)).fetchone()
    if not p:
        abort(404)
    require_shop(p["shop_id"])
    db().execute("UPDATE products SET active=0 WHERE id=?", (product_id,))
    db().commit()
    log_action("Product deactivated", p["name"], shop_id=p["shop_id"])
    flash("Product removed from the active list.", "success")
    return redirect(url_for("products"))

@app.route("/customers", methods=["GET", "POST"])
@login_required
def customers():
    user = current_user()
    if request.method == "POST":
        shop_id = request.form.get("shop_id", type=int) if user["role"] == "owner" else user["shop_id"]
        require_shop(shop_id)
        name = request.form.get("name", "").strip()
        phone = request.form.get("phone", "").strip()
        notes = request.form.get("notes", "").strip()
        sms_consent = 1 if request.form.get("sms_consent") == "on" else 0
        if not name:
            flash("Customer name is required.", "error")
        else:
            db().execute("INSERT INTO customers(shop_id,name,phone,notes,created_at,sms_consent) VALUES(?,?,?,?,?,?)", (shop_id,name,phone,notes,now(),sms_consent))
            db().commit()
            log_action("Customer added", name, shop_id=shop_id)
            flash("Customer added.", "success")
            return redirect(url_for("customers"))
    ids = visible_shop_ids()
    placeholders = ",".join("?" for _ in ids) or "NULL"
    q = request.args.get("q", "").strip()
    where = f"c.shop_id IN ({placeholders}) AND c.active=1"
    params = list(ids)
    if q:
        where += " AND (c.name LIKE ? OR c.phone LIKE ?)"
        params += [f"%{q}%", f"%{q}%"]
    total = db().execute(f"SELECT COUNT(*) n FROM customers c WHERE {where}", params).fetchone()["n"]
    page, pages, offset = paginate(total, request.args.get("page", 1, type=int))
    page_rows = db().execute(f"""SELECT c.*,s.name shop_name FROM customers c JOIN shops s ON s.id=c.shop_id
      WHERE {where} ORDER BY s.name,c.name,c.id LIMIT ? OFFSET ?""", [*params, PAGE_SIZE, offset]).fetchall()
    # One grouped query for just this page's balances (instead of one scan per customer).
    balances = {}
    if page_rows:
        marks = ",".join("?" for _ in page_rows)
        for b in db().execute(f"""SELECT customer_id, SUM(CASE WHEN kind='credit' THEN amount_paisa ELSE -amount_paisa END) bal
            FROM khata_entries WHERE customer_id IN ({marks}) GROUP BY customer_id""", [r["id"] for r in page_rows]):
            balances[b["customer_id"]] = b["bal"]
    rows = [{**dict(r), "balance": balances.get(r["id"], 0)} for r in page_rows]
    shops_list = db().execute("SELECT * FROM shops WHERE active=1 ORDER BY name").fetchall() if user["role"] == "owner" else []
    return render_template("customers.html", customers=rows, shops=shops_list, q=q, page=page, pages=pages, total=total)

@app.route("/customers/<int:customer_id>/edit", methods=["GET", "POST"])
@roles_required("owner", "manager")
def edit_customer(customer_id):
    customer=db().execute("SELECT * FROM customers WHERE id=?",(customer_id,)).fetchone()
    if not customer: abort(404)
    require_shop(customer["shop_id"])
    if request.method == "POST":
        name=request.form.get("name", "").strip(); phone=request.form.get("phone", "").strip(); notes=request.form.get("notes", "").strip()
        if not name: flash("Customer name is required.","error")
        else:
            db().execute("UPDATE customers SET name=?,phone=?,notes=? WHERE id=?",(name,phone,notes,customer_id));db().commit()
            log_action("Customer edited",name,shop_id=customer["shop_id"]);flash("Customer updated.","success");return redirect(url_for("customers"))
    return render_template("edit_customer_local.html", customer=customer)

@app.route("/customers/<int:customer_id>/deactivate", methods=["POST"])
@roles_required("owner", "manager")
def deactivate_customer(customer_id):
    customer = db().execute("SELECT * FROM customers WHERE id=? AND active=1", (customer_id,)).fetchone()
    if not customer:
        abort(404)
    require_shop(customer["shop_id"])
    db().execute("UPDATE customers SET active=0 WHERE id=?", (customer_id,))
    db().commit()
    log_action("Customer removed", customer["name"], shop_id=customer["shop_id"])
    flash("Customer removed from the active list.", "success")
    return redirect(url_for("customers"))

@app.route("/customers/<int:customer_id>/khata", methods=["GET", "POST"])
@login_required
def customer_khata(customer_id):
    customer = db().execute("SELECT * FROM customers WHERE id=?" + ("" if current_user()["role"] == "owner" else " AND active=1"), (customer_id,)).fetchone()
    if not customer:
        abort(404)
    require_shop(customer["shop_id"])
    if request.method == "POST":
        kind = request.form.get("kind")
        amount = to_paisa(request.form.get("amount"))
        note = request.form.get("note", "").strip()
        if kind not in ("credit", "payment") or amount <= 0:
            flash("Choose credit or payment and enter an amount above zero.", "error")
        else:
            db().execute("INSERT INTO khata_entries(shop_id,customer_id,kind,amount_paisa,note,created_by,created_at) VALUES(?,?,?,?,?,?,?)",
                         (customer["shop_id"], customer_id, kind, amount, note, session["user_id"], now()))
            db().commit()
            log_action("Khata entry added", f"{customer['name']}: {kind} {amount}", shop_id=customer["shop_id"])
            flash("Khata entry saved.", "success")
            return redirect(url_for("customer_khata", customer_id=customer_id))
    # Balance comes from SQL; only one page of history is loaded (a customer can have thousands of entries).
    agg = db().execute("""SELECT COUNT(*) n, COALESCE(SUM(CASE WHEN kind='credit' THEN amount_paisa ELSE -amount_paisa END),0) bal
        FROM khata_entries WHERE customer_id=?""", (customer_id,)).fetchone()
    balance = agg["bal"]
    page, pages, offset = paginate(agg["n"], request.args.get("page", 1, type=int), 100)
    entries = db().execute("""SELECT k.*,u.full_name,
        CASE WHEN k.note LIKE 'Credit sale #%'
        THEN CAST(substr(k.note,14) AS INTEGER) ELSE NULL END AS linked_sale_id
        FROM khata_entries k JOIN users u ON u.id=k.created_by
        WHERE k.customer_id=? ORDER BY k.id DESC LIMIT 100 OFFSET ?""", (customer_id, offset)).fetchall()
    return render_template("khata.html", customer=customer, entries=entries, balance=balance, page=page, pages=pages, total=agg["n"])

def sms_gateway_configured():
    return bool(os.environ.get("SMS_API_URL", "").strip() and os.environ.get("SMS_API_TOKEN", "").strip())


def normalize_sms_phone(phone):
    raw = (phone or "").strip()
    if raw.startswith("+"):
        return "+" + "".join(ch for ch in raw[1:] if ch.isdigit())
    digits = "".join(ch for ch in raw if ch.isdigit())
    if digits.startswith("0092"):
        digits = digits[2:]
    if digits.startswith("03") and len(digits) == 11:
        return "+92" + digits[1:]
    if len(digits) == 10 and digits[0] in "123456789":
        return "+92" + digits
    if digits.startswith("92") and len(digits) == 12:
        return "+" + digits
    return digits


def send_sms_via_gateway(phone, message):
    """Send through a configured REST gateway using the documented generic JSON contract.

    The gateway must accept POST JSON {to, sender, message} and Bearer auth.
    Provider-specific gateways may need a small adapter in this function.
    """
    api_url = os.environ.get("SMS_API_URL", "").strip()
    token = os.environ.get("SMS_API_TOKEN", "").strip()
    sender = os.environ.get("SMS_SENDER_ID", "AliUmair").strip()
    if not api_url or not token:
        raise RuntimeError("SMS API is not configured. Set SMS_API_URL and SMS_API_TOKEN first.")
    response = requests.post(
        api_url,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json", "Accept": "application/json"},
        json={"to": normalize_sms_phone(phone), "sender": sender, "message": message},
        timeout=20,
    )
    response_text = response.text[:1500]
    if not response.ok:
        raise RuntimeError(f"SMS provider returned HTTP {response.status_code}: {response_text}")
    try:
        payload = response.json()
        if not isinstance(payload, dict):
            payload = {}
    except ValueError:
        payload = {}
    provider_id = str(payload.get("message_id") or payload.get("id") or payload.get("sid") or "")[:200]
    status = str(payload.get("status") or "accepted").lower()
    return provider_id, status, response_text


def record_sms(shop_id, customer_id, message_type, message, owner_only=False):
    customer = db().execute("SELECT * FROM customers WHERE id=?", (customer_id,)).fetchone()
    if not customer:
        abort(404)
    require_shop(customer["shop_id"])
    if not customer["phone"].strip():
        flash("Add a phone number to this customer before sending SMS.", "error")
        return False
    if not customer["sms_consent"]:
        flash("SMS consent is not recorded for this contact. Update the customer's SMS consent first.", "error")
        return False
    try:
        provider_id, provider_status, response_text = send_sms_via_gateway(customer["phone"], message)
        status = "accepted" if provider_status in ("accepted", "queued", "sent", "success", "successful", "delivered") else provider_status[:40]
        db().execute("INSERT INTO message_logs(shop_id,customer_id,user_id,channel,recipient,message_type,message_text,provider_message_id,status,provider_response,created_at,owner_only) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                     (shop_id, customer_id, session.get("user_id"), "sms", customer["phone"], message_type, message, provider_id, status, response_text, now(), int(owner_only)))
        db().commit()
        log_action("SMS submitted", f"{message_type} to customer #{customer_id}, status={status}", shop_id=shop_id)
        flash("SMS request accepted by the provider. Delivery depends on provider status and the mobile network.", "success")
        return True
    except (requests.RequestException, RuntimeError) as exc:
        db().execute("INSERT INTO message_logs(shop_id,customer_id,user_id,channel,recipient,message_type,message_text,status,provider_response,created_at,owner_only) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                     (shop_id, customer_id, session.get("user_id"), "sms", customer["phone"], message_type, message, "failed", str(exc)[:1500], now(), int(owner_only)))
        db().commit()
        log_action("SMS failed", f"Customer #{customer_id}: {str(exc)[:250]}", shop_id=shop_id)
        flash(f"SMS could not be sent: {str(exc)[:250]}", "error")
        return False


@app.route("/customers/<int:customer_id>/sms-preference", methods=["POST"])
@roles_required("owner", "manager")
def update_sms_preference(customer_id):
    customer = db().execute("SELECT * FROM customers WHERE id=?", (customer_id,)).fetchone()
    if not customer:
        abort(404)
    require_shop(customer["shop_id"])
    consent = 1 if request.form.get("sms_consent") == "on" else 0
    db().execute("UPDATE customers SET sms_consent=? WHERE id=?", (consent, customer_id))
    db().commit()
    log_action("Customer SMS consent updated", f"Customer #{customer_id}, consent={consent}", shop_id=customer["shop_id"])
    flash("SMS preference updated.", "success")
    next_url = request.form.get("next", "")
    if not next_url.startswith("/") or next_url.startswith("//"):
        next_url = url_for("customers")
    return redirect(next_url)


@app.route("/customers/<int:customer_id>/send-sms", methods=["POST"])
@roles_required("owner", "manager")
def send_customer_sms(customer_id):
    customer = db().execute("SELECT c.*,s.name AS shop_name FROM customers c JOIN shops s ON s.id=c.shop_id WHERE c.id=? AND c.active=1", (customer_id,)).fetchone()
    if not customer:
        abort(404)
    require_shop(customer["shop_id"])
    balance_row = db().execute("SELECT COALESCE(SUM(CASE WHEN kind='credit' THEN amount_paisa ELSE -amount_paisa END),0) balance FROM khata_entries WHERE customer_id=?", (customer_id,)).fetchone()
    balance = balance_row["balance"]
    kind = request.form.get("message_type", "custom")
    if kind == "reminder":
        message = f"Assalam-o-Alaikum {customer['name']}. Your outstanding balance at {customer['shop_name']} is {money(balance)}. Please contact us to arrange payment."
    elif kind == "statement":
        recent = db().execute("SELECT created_at,kind,amount_paisa,note FROM khata_entries WHERE customer_id=? ORDER BY id DESC LIMIT 8", (customer_id,)).fetchall()
        lines = [f"{row['created_at']}: {row['kind'].title()} {money(row['amount_paisa'])}" + (f" ({row['note']})" if row['note'] else "") for row in recent]
        message = f"{customer['shop_name']} khata statement for {customer['name']}. Current balance: {money(balance)}. " + " | ".join(lines)
    else:
        kind = "custom"
        message = request.form.get("message", "").strip()
        if not message:
            flash("Enter a message before sending.", "error")
            next_url = request.form.get("next", "")
            if not next_url.startswith("/") or next_url.startswith("//"):
                next_url = url_for("customer_khata", customer_id=customer_id)
            return redirect(next_url)
    record_sms(customer["shop_id"], customer_id, kind, message)
    next_url = request.form.get("next", "")
    if not next_url.startswith("/") or next_url.startswith("//"):
        next_url = url_for("customer_khata", customer_id=customer_id)
    return redirect(next_url)


def normalize_phone(phone):
    """Normalize common Pakistan phone formats for cross-shop customer matching."""
    digits = "".join(ch for ch in (phone or "") if ch.isdigit())
    if digits.startswith("0092"):
        digits = digits[4:]
    elif digits.startswith("92") and len(digits) >= 12:
        digits = digits[2:]
    if len(digits) == 10 and digits[0] in "123456789":
        digits = "0" + digits
    return digits

@app.route("/owner-khata")
@roles_required("owner")
def owner_khata():
    all_customers = db().execute("""SELECT c.id, c.name, c.phone, s.name AS shop_name,
        COALESCE(b.balance,0) AS balance
        FROM customers c JOIN shops s ON s.id=c.shop_id
        LEFT JOIN (SELECT customer_id, SUM(CASE WHEN kind='credit' THEN amount_paisa ELSE -amount_paisa END) balance
                   FROM khata_entries GROUP BY customer_id) b ON b.customer_id=c.id
        ORDER BY c.name, s.name""").fetchall()
    groups = {}
    for c in all_customers:
        phone_key = normalize_phone(c["phone"])
        key = ("phone", phone_key) if phone_key else ("single", c["id"])
        if key in groups:
            groups[key]["balance"] += c["balance"]
        else:
            groups[key] = {"anchor_id": c["id"], "name": c["name"], "phone": c["phone"], "balance": c["balance"]}
    rows = sorted(groups.values(), key=lambda x: x["name"].casefold())
    q = request.args.get("q", "").strip().casefold()
    if q:
        rows = [r for r in rows if q in r["name"].casefold() or q in (r["phone"] or "").casefold()]
    total = len(rows)
    page, pages, offset = paginate(total, request.args.get("page", 1, type=int), 100)
    rows = rows[offset:offset + 100]
    return render_template("owner_khata.html", customers=rows, q=request.args.get("q", "").strip(), page=page, pages=pages, total=total)


@app.route("/customers/<int:customer_id>/group-edit", methods=["GET", "POST"])
@roles_required("owner")
def edit_customer_group(customer_id):
    anchor = db().execute("SELECT * FROM customers WHERE id=?", (customer_id,)).fetchone()
    if not anchor:
        abort(404)
    phone_key = normalize_phone(anchor["phone"])
    all_rows = db().execute("SELECT * FROM customers").fetchall()
    matched = [c for c in all_rows if (normalize_phone(c["phone"]) == phone_key if phone_key else c["id"] == customer_id)]
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        phone = request.form.get("phone", "").strip()
        if not name:
            flash("Customer name is required.", "error")
        else:
            ids = [c["id"] for c in matched]
            marks = ",".join("?" for _ in ids)
            db().execute(f"UPDATE customers SET name=?, phone=? WHERE id IN ({marks})", [name, phone, *ids])
            db().commit()
            log_action("Customer group edited", f"{name}, records={len(ids)}", shop_id=anchor["shop_id"])
            flash("Customer details updated across matching shop accounts.", "success")
            return redirect(url_for("owner_khata"))
    return render_template("edit_customer.html", customer=anchor, matched_count=len(matched))


@app.route("/customers/<int:customer_id>/permanent-delete", methods=["POST"])
@roles_required("owner")
def permanently_delete_customer_group(customer_id):
    anchor = db().execute("SELECT * FROM customers WHERE id=?", (customer_id,)).fetchone()
    if not anchor:
        abort(404)
    phone_key = normalize_phone(anchor["phone"])
    all_rows = db().execute("SELECT * FROM customers").fetchall()
    matched = [c for c in all_rows if (normalize_phone(c["phone"]) == phone_key if phone_key else c["id"] == customer_id)]
    ids = [c["id"] for c in matched]
    marks = ",".join("?" for _ in ids)
    db().execute(f"UPDATE sales SET customer_id=NULL WHERE customer_id IN ({marks})", ids)
    db().execute(f"UPDATE message_logs SET customer_id=NULL WHERE customer_id IN ({marks})", ids)
    db().execute(f"DELETE FROM khata_entries WHERE customer_id IN ({marks})", ids)
    db().execute(f"DELETE FROM customers WHERE id IN ({marks})", ids)
    db().commit()
    log_action("Customer permanently deleted", f"{anchor['name']}, records={len(ids)}", shop_id=anchor["shop_id"])
    flash("Customer and all matching khata records were permanently deleted. Sale and message records were retained without the customer link.", "success")
    return redirect(url_for("owner_khata"))


@app.route("/combined-khata/<int:customer_id>")
@roles_required("owner")
def combined_customer_khata(customer_id):
    """Owner-only consolidated ledger for the same phone number across shops."""
    anchor = db().execute("SELECT * FROM customers WHERE id=?", (customer_id,)).fetchone()
    if not anchor:
        abort(404)

    phone_key = normalize_phone(anchor["phone"])
    all_customers = db().execute(
        "SELECT c.*, s.name AS shop_name FROM customers c JOIN shops s ON s.id=c.shop_id ORDER BY s.name, c.name"
    ).fetchall()
    if phone_key:
        matched = [c for c in all_customers if normalize_phone(c["phone"]) == phone_key]
    else:
        # Do not merge customers with missing phone numbers based on name alone.
        matched = [c for c in all_customers if c["id"] == customer_id]

    customer_ids = [c["id"] for c in matched]
    placeholders = ",".join("?" for _ in customer_ids)
    total_entries = db().execute(f"SELECT COUNT(*) n FROM khata_entries WHERE customer_id IN ({placeholders})", customer_ids).fetchone()["n"]
    page, pages, offset = paginate(total_entries, request.args.get("page", 1, type=int), 100)
    entries = db().execute(
        f"""SELECT k.*, c.name AS customer_name, c.phone AS customer_phone,
                   s.name AS shop_name, u.full_name,
                   CASE WHEN k.note LIKE 'Credit sale #%'
                   THEN CAST(substr(k.note,14) AS INTEGER) ELSE NULL END AS linked_sale_id
            FROM khata_entries k
            JOIN customers c ON c.id=k.customer_id
            JOIN shops s ON s.id=k.shop_id
            JOIN users u ON u.id=k.created_by
            WHERE k.customer_id IN ({placeholders})
            ORDER BY k.created_at DESC, k.id DESC LIMIT 100 OFFSET ?""",
        [*customer_ids, offset],
    ).fetchall()

    per_customer = []
    for customer in matched:
        balance_row = db().execute(
            """SELECT COALESCE(SUM(CASE WHEN kind='credit' THEN amount_paisa ELSE -amount_paisa END),0) balance
               FROM khata_entries WHERE customer_id=?""",
            (customer["id"],),
        ).fetchone()
        per_customer.append({"customer": customer, "balance": balance_row["balance"]})

    total_balance = sum(item["balance"] for item in per_customer)
    all_shops = db().execute("SELECT * FROM shops ORDER BY name").fetchall()
    customer_by_shop = {item["customer"]["shop_id"]: item for item in per_customer}
    shop_cards = []
    for shop in all_shops:
        item = customer_by_shop.get(shop["id"])
        shop_cards.append({"shop": shop, "customer": item["customer"] if item else None, "balance": item["balance"] if item else 0})
    return render_template(
        "combined_khata.html", anchor=anchor, customers=per_customer, shop_cards=shop_cards,
        entries=entries, balance=total_balance, matched_count=len(matched),
        page=page, pages=pages, total=total_entries,
    )

@app.route("/combined-khata/<int:customer_id>/shop/<int:shop_id>")
@roles_required("owner")
def combined_shop_khata(customer_id, shop_id):
    anchor = db().execute("SELECT * FROM customers WHERE id=?", (customer_id,)).fetchone()
    shop = db().execute("SELECT * FROM shops WHERE id=?", (shop_id,)).fetchone()
    if not anchor or not shop:
        abort(404)
    phone_key = normalize_phone(anchor["phone"])
    candidates = db().execute("SELECT * FROM customers WHERE shop_id=?", (shop_id,)).fetchall()
    customer = next((c for c in candidates if normalize_phone(c["phone"]) == phone_key), None) if phone_key else (anchor if anchor["shop_id"] == shop_id else None)
    entries = []
    balance = 0
    page, pages, total = 1, 1, 0
    if customer:
        agg = db().execute("""SELECT COUNT(*) n, COALESCE(SUM(CASE WHEN kind='credit' THEN amount_paisa ELSE -amount_paisa END),0) bal
            FROM khata_entries WHERE customer_id=?""", (customer["id"],)).fetchone()
        balance, total = agg["bal"], agg["n"]
        page, pages, offset = paginate(total, request.args.get("page", 1, type=int), 100)
        entries = db().execute("SELECT k.*,u.full_name,CASE WHEN k.note LIKE 'Credit sale #%' THEN CAST(substr(k.note,14) AS INTEGER) ELSE NULL END AS linked_sale_id FROM khata_entries k JOIN users u ON u.id=k.created_by WHERE k.customer_id=? ORDER BY k.created_at DESC,k.id DESC LIMIT 100 OFFSET ?", (customer["id"], offset)).fetchall()
    return render_template("combined_shop_khata.html", anchor=anchor, shop=shop, customer=customer, entries=entries, balance=balance, page=page, pages=pages, total=total)

@app.route("/combined-khata/<int:customer_id>/send-sms", methods=["POST"])
@roles_required("owner")
def send_combined_khata_sms(customer_id):
    anchor = db().execute("SELECT * FROM customers WHERE id=?", (customer_id,)).fetchone()
    if not anchor:
        abort(404)
    phone_key = normalize_phone(anchor["phone"])
    all_customers = db().execute("SELECT * FROM customers WHERE active IN (0,1)").fetchall()
    matched = [c for c in all_customers if normalize_phone(c["phone"]) == phone_key] if phone_key else [anchor]
    ids = [c["id"] for c in matched]
    if not ids:
        ids = [anchor["id"]]
    placeholders = ",".join("?" for _ in ids)
    total = db().execute(f"SELECT COALESCE(SUM(CASE WHEN kind='credit' THEN amount_paisa ELSE -amount_paisa END),0) balance FROM khata_entries WHERE customer_id IN ({placeholders})", ids).fetchone()["balance"]
    message = f"Ali Umair Group combined khata for {anchor['name']}. Combined outstanding balance across shops: {money(total)}. This statement includes matching customer records across your shops."
    record_sms(anchor["shop_id"], anchor["id"], "combined_statement", message, owner_only=True)
    return redirect(url_for("combined_customer_khata", customer_id=customer_id))


@app.route("/messages")
@login_required
def messages():
    ids = visible_shop_ids()
    placeholders = ",".join("?" for _ in ids) or "NULL"
    if current_user()["role"] == "owner":
        rows = db().execute("""SELECT m.*, c.name customer_name, s.name shop_name, u.full_name sender_name
            FROM message_logs m LEFT JOIN customers c ON c.id=m.customer_id
            LEFT JOIN shops s ON s.id=m.shop_id LEFT JOIN users u ON u.id=m.user_id
            ORDER BY m.id DESC LIMIT 250""").fetchall()
    else:
        rows = db().execute(f"""SELECT m.*, c.name customer_name, s.name shop_name, u.full_name sender_name
            FROM message_logs m LEFT JOIN customers c ON c.id=m.customer_id
            LEFT JOIN shops s ON s.id=m.shop_id LEFT JOIN users u ON u.id=m.user_id
            WHERE m.shop_id IN ({placeholders}) AND m.owner_only=0
            ORDER BY m.id DESC LIMIT 250""", ids).fetchall()
    return render_template("messages.html", messages=rows, sms_configured=sms_gateway_configured())


@app.route("/khata/<int:entry_id>/edit", methods=["GET", "POST"])
@roles_required("owner", "manager")
def edit_khata_entry(entry_id):
    entry = db().execute("SELECT * FROM khata_entries WHERE id=?", (entry_id,)).fetchone()
    if not entry:
        abort(404)
    require_shop(entry["shop_id"])
    if entry["note"].startswith("Credit sale #"):
        flash("Credit sale entries must be corrected by editing or deleting the linked sale.", "error")
        return redirect(url_for("customer_khata", customer_id=entry["customer_id"]))
    if request.method == "POST":
        kind = request.form.get("kind")
        amount = to_paisa(request.form.get("amount"))
        note = request.form.get("note", "").strip()
        if kind not in ("credit", "payment") or amount <= 0:
            flash("Choose a valid type and amount above zero.", "error")
        else:
            db().execute("UPDATE khata_entries SET kind=?, amount_paisa=?, note=? WHERE id=?", (kind, amount, note, entry_id))
            db().commit()
            log_action("Khata entry edited", f"Entry #{entry_id}", shop_id=entry["shop_id"])
            flash("Khata entry updated.", "success")
            return redirect(url_for("customer_khata", customer_id=entry["customer_id"]))
    return render_template("edit_khata.html", entry=entry)


@app.route("/khata/<int:entry_id>/delete", methods=["POST"])
@roles_required("owner", "manager")
def delete_khata_entry(entry_id):
    entry = db().execute("SELECT * FROM khata_entries WHERE id=?", (entry_id,)).fetchone()
    if not entry:
        abort(404)
    require_shop(entry["shop_id"])
    # Credit entries generated by a sale are removed by deleting that sale, to keep records consistent.
    if entry["note"].startswith("Credit sale #"):
        flash("This entry belongs to a credit sale. Remove the sale to reverse it safely.", "error")
    else:
        db().execute("DELETE FROM khata_entries WHERE id=?", (entry_id,))
        db().commit()
        log_action("Khata entry deleted", f"Entry #{entry_id}, amount={entry['amount_paisa']}", shop_id=entry["shop_id"])
        flash("Khata entry deleted.", "success")
    return redirect(url_for("customer_khata", customer_id=entry["customer_id"]))

@app.route("/sales", methods=["GET", "POST"])
@login_required
def sales():
    user = current_user()
    if request.method == "POST":
        shop_id = request.form.get("shop_id", type=int) if user["role"] == "owner" else user["shop_id"]
        require_shop(shop_id)
        product_id = request.form.get("product_id", type=int)
        customer_id = request.form.get("customer_id", type=int) or None
        qty = request.form.get("quantity", type=int, default=0)
        payment_type = request.form.get("payment_type", "cash")
        sale_datetime = request.form.get("sale_datetime", "").strip().replace("T", " ")
        if not sale_datetime:
            sale_datetime = now()
        try:
            datetime.strptime(sale_datetime, "%Y-%m-%d %H:%M")
        except ValueError:
            sale_datetime = now()
        p = db().execute("SELECT * FROM products WHERE id=? AND shop_id=? AND active=1", (product_id,shop_id)).fetchone()
        c = db().execute("SELECT * FROM customers WHERE id=? AND shop_id=? AND active=1", (customer_id,shop_id)).fetchone() if customer_id else None
        if not p or qty <= 0 or qty > p["quantity"] or payment_type not in ("cash","credit") or (payment_type=="credit" and not c):
            flash("Check product, available stock, quantity, and customer for credit sales.", "error")
        else:
            total = qty * p["price_paisa"]
            cur = db().execute("INSERT INTO sales(shop_id,product_id,customer_id,quantity,unit_price_paisa,total_paisa,payment_type,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                               (shop_id,product_id,customer_id,qty,p["price_paisa"],total,payment_type,session["user_id"],sale_datetime + (":00" if len(sale_datetime)==16 else "")))
            db().execute("UPDATE products SET quantity=quantity-? WHERE id=?", (qty,product_id))
            if payment_type == "credit":
                db().execute("INSERT INTO khata_entries(shop_id,customer_id,kind,amount_paisa,note,created_by,created_at) VALUES(?,?,?,?,?,?,?)",
                             (shop_id,customer_id,"credit",total,f"Credit sale #{cur.lastrowid}",session["user_id"],sale_datetime + (":00" if len(sale_datetime)==16 else "")))
            db().commit()
            log_action("Sale recorded", f"{p['name']} x{qty}, total={total}, type={payment_type}", shop_id=shop_id)
            flash("Sale recorded and stock updated.", "success")
            return redirect(url_for("sales"))
    ids = visible_shop_ids()
    ph = ",".join("?" for _ in ids) or "NULL"
    products_list = db().execute(f"SELECT * FROM products WHERE shop_id IN ({ph}) AND active=1 AND quantity>0 ORDER BY name",ids).fetchall()
    customers_list = db().execute(f"SELECT * FROM customers WHERE shop_id IN ({ph}) AND active=1 ORDER BY name",ids).fetchall()
    selected_date = request.args.get("date", "").strip()
    if selected_date:
        try:
            d0, d1 = day_range(selected_date)
            rows = db().execute(f"SELECT sa.*,p.name product_name,c.name customer_name,s.name shop_name,u.full_name FROM sales sa JOIN products p ON p.id=sa.product_id LEFT JOIN customers c ON c.id=sa.customer_id JOIN shops s ON s.id=sa.shop_id JOIN users u ON u.id=sa.created_by WHERE sa.shop_id IN ({ph}) AND sa.created_at>=? AND sa.created_at<? ORDER BY sa.created_at DESC,sa.id DESC", [*ids, d0, d1]).fetchall()
        except ValueError:
            selected_date = ""
    if not selected_date:
        rows = db().execute(f"SELECT sa.*,p.name product_name,c.name customer_name,s.name shop_name,u.full_name FROM sales sa JOIN products p ON p.id=sa.product_id LEFT JOIN customers c ON c.id=sa.customer_id JOIN shops s ON s.id=sa.shop_id JOIN users u ON u.id=sa.created_by WHERE sa.shop_id IN ({ph}) ORDER BY sa.created_at DESC,sa.id DESC LIMIT 200",ids).fetchall()
    shops_list = db().execute("SELECT * FROM shops WHERE active=1 ORDER BY name").fetchall() if user["role"]=="owner" else []
    return render_template("sales.html", products=products_list, customers=customers_list, sales=rows, shops=shops_list, selected_date=selected_date)

@app.route("/sales/<int:sale_id>/edit", methods=["GET", "POST"])
@roles_required("owner", "manager")
def edit_sale(sale_id):
    sale = db().execute("SELECT * FROM sales WHERE id=?", (sale_id,)).fetchone()
    if not sale:
        abort(404)
    require_shop(sale["shop_id"])
    if request.method == "POST":
        product_id = request.form.get("product_id", type=int)
        customer_id = request.form.get("customer_id", type=int) or None
        qty = request.form.get("quantity", type=int, default=0)
        payment_type = request.form.get("payment_type", "cash")
        sale_datetime = request.form.get("sale_datetime", "").strip().replace("T", " ")
        try:
            datetime.strptime(sale_datetime, "%Y-%m-%d %H:%M")
        except ValueError:
            flash("Choose a valid sale date and time.", "error")
            sale_datetime = ""
        product = db().execute("SELECT * FROM products WHERE id=? AND shop_id=?", (product_id, sale["shop_id"])).fetchone()
        customer = db().execute("SELECT * FROM customers WHERE id=? AND shop_id=?", (customer_id, sale["shop_id"])).fetchone() if customer_id else None
        available = None
        if product:
            available = product["quantity"] + (sale["quantity"] if product_id == sale["product_id"] else 0)
        if not sale_datetime:
            pass
        elif not product or qty <= 0 or qty > available or payment_type not in ("cash", "credit") or (payment_type == "credit" and not customer):
            flash("Check product, stock, quantity, payment type and customer.", "error")
        else:
            conn = db()
            conn.execute("UPDATE products SET quantity=quantity+? WHERE id=?", (sale["quantity"], sale["product_id"]))
            total = qty * product["price_paisa"]
            conn.execute("UPDATE products SET quantity=quantity-? WHERE id=?", (qty, product_id))
            conn.execute("UPDATE sales SET product_id=?,customer_id=?,quantity=?,unit_price_paisa=?,total_paisa=?,payment_type=?,created_at=? WHERE id=?", (product_id, customer_id, qty, product["price_paisa"], total, payment_type, sale_datetime + ":00", sale_id))
            conn.execute("DELETE FROM khata_entries WHERE note=?", (f"Credit sale #{sale_id}",))
            if payment_type == "credit":
                conn.execute("INSERT INTO khata_entries(shop_id,customer_id,kind,amount_paisa,note,created_by,created_at) VALUES(?,?,?,?,?,?,?)", (sale["shop_id"], customer_id, "credit", total, f"Credit sale #{sale_id}", session["user_id"], sale_datetime + ":00"))
            conn.commit()
            log_action("Sale edited", f"Sale #{sale_id}, total={total}", shop_id=sale["shop_id"])
            flash("Sale updated. Stock and linked customer khata were recalculated.", "success")
            return redirect(url_for("sales", date=sale_datetime[:10]))
    products = db().execute("SELECT * FROM products WHERE shop_id=? ORDER BY name", (sale["shop_id"],)).fetchall()
    customers = db().execute("SELECT * FROM customers WHERE shop_id=? ORDER BY name", (sale["shop_id"],)).fetchall()
    return render_template("edit_sale.html", sale=sale, products=products, customers=customers)

@app.route("/sales/<int:sale_id>/send-sms", methods=["POST"])
@roles_required("owner", "manager")
def send_sale_receipt_sms(sale_id):
    sale = db().execute("""SELECT sa.*, p.name AS product_name, c.name AS customer_name,
        c.phone AS customer_phone, c.sms_consent, s.name AS shop_name
        FROM sales sa JOIN products p ON p.id=sa.product_id
        LEFT JOIN customers c ON c.id=sa.customer_id
        JOIN shops s ON s.id=sa.shop_id WHERE sa.id=?""", (sale_id,)).fetchone()
    if not sale:
        abort(404)
    require_shop(sale["shop_id"])
    if not sale["customer_id"]:
        flash("This sale has no customer contact. Link a customer to send a receipt.", "error")
        return redirect(url_for("sales"))
    message = (f"{sale['shop_name']} sales receipt #{sale_id}. Item: {sale['product_name']}. "
               f"Quantity: {sale['quantity']}. Total: {money(sale['total_paisa'])}. "
               f"Payment: {sale['payment_type'].title()}. Thank you.")
    record_sms(sale["shop_id"], sale["customer_id"], "sales_receipt", message)
    return redirect(url_for("sales"))


@app.route("/khata/<int:entry_id>/send-sms", methods=["POST"])
@roles_required("owner", "manager")
def send_payment_confirmation_sms(entry_id):
    entry = db().execute("""SELECT k.*, c.name AS customer_name, s.name AS shop_name
        FROM khata_entries k JOIN customers c ON c.id=k.customer_id
        JOIN shops s ON s.id=k.shop_id WHERE k.id=?""", (entry_id,)).fetchone()
    if not entry:
        abort(404)
    require_shop(entry["shop_id"])
    if entry["kind"] != "payment":
        abort(400)
    balance = db().execute("""SELECT COALESCE(SUM(CASE WHEN kind='credit' THEN amount_paisa ELSE -amount_paisa END),0) balance
        FROM khata_entries WHERE customer_id=?""", (entry["customer_id"],)).fetchone()["balance"]
    message = (f"{entry['shop_name']} payment confirmation. {entry['customer_name']}, "
               f"your payment of {money(entry['amount_paisa'])} has been recorded. "
               f"Remaining khata balance: {money(balance)}. Thank you.")
    record_sms(entry["shop_id"], entry["customer_id"], "payment_confirmation", message)
    return redirect(url_for("customer_khata", customer_id=entry["customer_id"]))


@app.route("/sales/<int:sale_id>/delete", methods=["POST"])
@roles_required("owner", "manager")
def delete_sale(sale_id):
    sale = db().execute("SELECT sa.*, p.name product_name FROM sales sa JOIN products p ON p.id=sa.product_id WHERE sa.id=?", (sale_id,)).fetchone()
    if not sale:
        abort(404)
    require_shop(sale["shop_id"])
    db().execute("UPDATE products SET quantity=quantity+? WHERE id=?", (sale["quantity"], sale["product_id"]))
    if sale["payment_type"] == "credit" and sale["customer_id"]:
        db().execute("DELETE FROM khata_entries WHERE customer_id=? AND shop_id=? AND note=?", (sale["customer_id"], sale["shop_id"], f"Credit sale #{sale_id}"))
    db().execute("DELETE FROM sales WHERE id=?", (sale_id,))
    db().commit()
    log_action("Sale deleted and stock restored", f"Sale #{sale_id}: {sale['product_name']} x{sale['quantity']}", shop_id=sale["shop_id"])
    flash("Sale deleted. Stock was restored and linked credit entry reversed if applicable.", "success")
    return redirect(url_for("sales"))

@app.route("/expenses", methods=["GET", "POST"])
@login_required
def expenses():
    user = current_user()
    if request.method == "POST":
        shop_id = request.form.get("shop_id", type=int) if user["role"]=="owner" else user["shop_id"]
        require_shop(shop_id)
        title = request.form.get("title","").strip()
        amount = to_paisa(request.form.get("amount"))
        note = request.form.get("note","").strip()
        if not title or amount <= 0:
            flash("Enter an expense description and amount above zero.", "error")
        else:
            db().execute("INSERT INTO expenses(shop_id,title,amount_paisa,note,created_by,created_at) VALUES(?,?,?,?,?,?)",
                         (shop_id,title,amount,note,session["user_id"],now()))
            db().commit()
            log_action("Expense recorded", f"{title}: {amount}", shop_id=shop_id)
            flash("Expense saved.", "success")
            return redirect(url_for("expenses"))
    ids=visible_shop_ids()
    ph=",".join("?" for _ in ids) or "NULL"
    rows=db().execute(f"SELECT e.*,s.name shop_name,u.full_name FROM expenses e JOIN shops s ON s.id=e.shop_id JOIN users u ON u.id=e.created_by WHERE e.shop_id IN ({ph}) ORDER BY e.id DESC LIMIT 100",ids).fetchall()
    shops_list=db().execute("SELECT * FROM shops WHERE active=1 ORDER BY name").fetchall() if user["role"]=="owner" else []
    return render_template("expenses.html", expenses=rows, shops=shops_list)

@app.route("/expenses/<int:expense_id>/edit", methods=["GET", "POST"])
@roles_required("owner", "manager")
def edit_expense(expense_id):
    expense = db().execute("SELECT * FROM expenses WHERE id=?", (expense_id,)).fetchone()
    if not expense:
        abort(404)
    require_shop(expense["shop_id"])
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        amount = to_paisa(request.form.get("amount"))
        note = request.form.get("note", "").strip()
        if not title or amount <= 0:
            flash("Enter a description and an amount above zero.", "error")
        else:
            db().execute("UPDATE expenses SET title=?,amount_paisa=?,note=? WHERE id=?", (title, amount, note, expense_id))
            db().commit()
            log_action("Expense edited", f"{title}: {amount}", shop_id=expense["shop_id"])
            flash("Expense updated.", "success")
            return redirect(url_for("expenses"))
    return render_template("edit_expense.html", expense=expense)

@app.route("/expenses/<int:expense_id>/delete", methods=["POST"])
@roles_required("owner", "manager")
def delete_expense(expense_id):
    expense = db().execute("SELECT * FROM expenses WHERE id=?", (expense_id,)).fetchone()
    if not expense:
        abort(404)
    require_shop(expense["shop_id"])
    db().execute("DELETE FROM expenses WHERE id=?", (expense_id,))
    db().commit()
    log_action("Expense deleted", f"{expense['title']}: {expense['amount_paisa']}", shop_id=expense["shop_id"])
    flash("Expense deleted.", "success")
    return redirect(url_for("expenses"))

@app.route("/reports")
@login_required
def reports():
    user=current_user()
    report_date=request.args.get("date", date.today().isoformat())
    try:
        d0, d1 = day_range(report_date)
    except ValueError:
        report_date=date.today().isoformat()
        d0, d1 = day_range(report_date)
    ids=visible_shop_ids()
    ph=",".join("?" for _ in ids) or "NULL"
    rows=db().execute(f"""
      SELECT s.id shop_id,s.name shop_name,
      COALESCE(sa.total,0) sales, COALESCE(ex.total,0) expenses,
      COALESCE(sa.cash,0) cash_sales, COALESCE(sa.credit,0) credit_sales, COALESCE(sa.cnt,0) sale_count
      FROM shops s
      LEFT JOIN (SELECT shop_id, SUM(total_paisa) total,
                   SUM(CASE WHEN payment_type='cash' THEN total_paisa ELSE 0 END) cash,
                   SUM(CASE WHEN payment_type='credit' THEN total_paisa ELSE 0 END) credit, COUNT(*) cnt
                 FROM sales WHERE created_at>=? AND created_at<? GROUP BY shop_id) sa ON sa.shop_id=s.id
      LEFT JOIN (SELECT shop_id, SUM(amount_paisa) total FROM expenses
                 WHERE created_at>=? AND created_at<? GROUP BY shop_id) ex ON ex.shop_id=s.id
      WHERE s.id IN ({ph}) ORDER BY s.name
    """, [d0, d1, d0, d1, *ids]).fetchall()
    totals={k:sum(r[k] for r in rows) for k in ("sales","expenses","cash_sales","credit_sales","sale_count")}
    return render_template("reports.html", rows=rows, totals=totals, report_date=report_date)

@app.route("/activity")
@login_required
def activity():
    ids=visible_shop_ids()
    ph=",".join("?" for _ in ids) or "NULL"
    rows=db().execute(f"SELECT a.*,u.full_name,s.name shop_name FROM activity_logs a LEFT JOIN users u ON u.id=a.user_id LEFT JOIN shops s ON s.id=a.shop_id WHERE a.shop_id IN ({ph}) OR a.shop_id IS NULL ORDER BY a.id DESC LIMIT 200",ids).fetchall()
    return render_template("activity.html", logs=rows)

@app.errorhandler(403)
def forbidden(_e):
    return render_template("error.html", code=403, message="You do not have permission to access this page or shop."), 403

@app.errorhandler(404)
def not_found(_e):
    return render_template("error.html", code=404, message="The requested record or page was not found."), 404

if __name__ == "__main__":
    init_db()
    try:
        from waitress import serve   # multi-threaded production server: many users at once
        serve(app, host="127.0.0.1", port=5000, threads=8)
    except ImportError:
        app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)
