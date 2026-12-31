import os
import re
import csv
import io
import uuid
import sqlite3
import secrets
from datetime import datetime
from functools import wraps
from urllib.parse import quote

from flask import (Flask, g, request, session, redirect, url_for, render_template,
                   flash, abort, jsonify, make_response)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
    DATABASE=os.environ.get("SHOP_POS_DATABASE", os.path.join(app.root_path, "shop.db")),
    MAX_CONTENT_LENGTH=5 * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
)
ALLOWED_IMAGES = {"jpg", "jpeg", "png", "webp"}
PAYMENT_METHODS = ("Cash", "Airtel Money", "TNM Mpamba")
NY = {"Sell":"Gulitsa", "Products":"Katundu", "Reports":"Malipoti",
      "Workers":"Ogwira ntchito", "Log out":"Tulukani", "Log in":"Lowani",
      "Register shop":"Lembetsani sitolo", "Username":"Dzina",
      "Password":"Mawu achinsinsi", "Scan barcode":"Jambulani",
      "Total":"Zonse pamodzi", "Cash":"Ndalama", "Profit":"Phindu",
      "Sales":"Malonda", "Save":"Sungani", "Price":"Mtengo"}

SCHEMA = """
CREATE TABLE IF NOT EXISTS shops(
 id INTEGER PRIMARY KEY, name TEXT NOT NULL, phone TEXT
);
CREATE TABLE IF NOT EXISTS users(
 id INTEGER PRIMARY KEY, shop_id INTEGER NOT NULL, username TEXT NOT NULL UNIQUE,
 password TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'worker',
 active INTEGER NOT NULL DEFAULT 1,
 FOREIGN KEY(shop_id) REFERENCES shops(id)
);
CREATE TABLE IF NOT EXISTS products(
 id INTEGER PRIMARY KEY, shop_id INTEGER NOT NULL, name TEXT NOT NULL,
 barcode TEXT, cost REAL NOT NULL DEFAULT 0, price REAL NOT NULL DEFAULT 0,
 stock REAL NOT NULL DEFAULT 0, unit TEXT NOT NULL DEFAULT 'piece', image TEXT,
 FOREIGN KEY(shop_id) REFERENCES shops(id)
);
CREATE TABLE IF NOT EXISTS sales(
 id INTEGER PRIMARY KEY, shop_id INTEGER NOT NULL, user_id INTEGER,
 method TEXT NOT NULL, total REAL NOT NULL DEFAULT 0, profit REAL NOT NULL DEFAULT 0,
 created TEXT NOT NULL DEFAULT (datetime('now','localtime')),
 FOREIGN KEY(shop_id) REFERENCES shops(id)
);
CREATE TABLE IF NOT EXISTS sale_items(
 id INTEGER PRIMARY KEY, sale_id INTEGER NOT NULL, product_id INTEGER,
 product_name TEXT NOT NULL DEFAULT '', qty REAL NOT NULL,
 price REAL NOT NULL, cost REAL NOT NULL,
 FOREIGN KEY(sale_id) REFERENCES sales(id)
);
CREATE TABLE IF NOT EXISTS stock_movements(
 id INTEGER PRIMARY KEY, shop_id INTEGER NOT NULL, product_id INTEGER NOT NULL,
 user_id INTEGER, quantity REAL NOT NULL, note TEXT,
 created TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);
CREATE INDEX IF NOT EXISTS idx_products_shop ON products(shop_id);
CREATE INDEX IF NOT EXISTS idx_sales_shop_date ON sales(shop_id, created);
CREATE INDEX IF NOT EXISTS idx_sale_items_sale ON sale_items(sale_id);
"""

def db():
    if "db" not in g:
        con = sqlite3.connect(app.config["DATABASE"])
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA foreign_keys=ON")
        con.execute("PRAGMA busy_timeout=5000")
        con.executescript(SCHEMA)
        # Safe, additive migration for databases made by the original project.
        cols = {r["name"] for r in con.execute("PRAGMA table_info(sale_items)")}
        if "product_name" not in cols:
            con.execute("ALTER TABLE sale_items ADD COLUMN product_name TEXT NOT NULL DEFAULT ''")
            con.execute("""UPDATE sale_items SET product_name=(SELECT name FROM products
                         WHERE products.id=sale_items.product_id) WHERE product_name=''""")
        g.db = con
    return g.db

@app.teardown_appcontext
def close_db(_error):
    con = g.pop("db", None)
    if con is not None:
        con.close()

def rows(sql, params=()):
    return db().execute(sql, params).fetchall()

def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(24)
    return session["csrf"]

@app.before_request
def load_user_and_check_csrf():
    csrf_token()
    if request.method == "POST":
        sent = request.form.get("csrf") or request.headers.get("X-CSRF")
        if not sent or not secrets.compare_digest(sent, session["csrf"]):
            abort(400, "Security token expired. Refresh the page and try again.")
    g.user = None
    uid = session.get("uid")
    if uid:
        found = rows("""SELECT u.*, s.name AS shop, s.phone
                        FROM users u JOIN shops s ON s.id=u.shop_id
                        WHERE u.id=? AND u.active=1""", (uid,))
        if found:
            g.user = found[0]
        else:
            session.clear()
            csrf_token()

@app.context_processor
def template_helpers():
    return {"t": lambda word: NY.get(word, word) if session.get("lang") == "ny" else word,
            "csrf": csrf_token}

def login_required(owner=False):
    def decorate(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            if not g.user:
                return redirect(url_for("login", next=request.path))
            if owner and g.user["role"] != "owner":
                abort(403)
            return fn(*args, **kwargs)
        return wrapped
    return decorate

def valid_number(value, label, minimum=0, maximum=1e9):
    try:
        n = float(value)
    except (TypeError, ValueError):
        raise ValueError(f"{label} must be a number.")
    if not (minimum <= n < maximum):
        raise ValueError(f"{label} must be between {minimum:g} and {maximum:g}.")
    return n

def add_user(shop_id, username, password, role):
    username = (username or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,40}", username):
        flash("Username must be 3–40 characters: letters, numbers, dot, dash or underscore.")
        return False
    if len(password or "") < 8:
        flash("Password must contain at least 8 characters.")
        return False
    try:
        db().execute("INSERT INTO users(shop_id,username,password,role) VALUES(?,?,?,?)",
                     (shop_id, username, generate_password_hash(password), role))
        db().commit()
        return True
    except sqlite3.IntegrityError:
        db().rollback()
        flash("That username is already in use.")
        return False

@app.route("/lang/<code>")
def language(code):
    if code in ("en", "ny"):
        session["lang"] = code
    return redirect(request.referrer or url_for("sell"))

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        shop_name = request.form.get("shop", "").strip()
        phone = request.form.get("phone", "").strip()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if not shop_name or len(shop_name) > 100 or not phone:
            flash("Enter the shop name and contact phone number.")
            return render_template("auth.html", register=True)
        con = db()
        try:
            con.execute("BEGIN IMMEDIATE")
            shop_id = con.execute("INSERT INTO shops(name,phone) VALUES(?,?)",
                                  (shop_name, phone)).lastrowid
            if not re.fullmatch(r"[A-Za-z0-9_.-]{3,40}", username) or len(password) < 8:
                con.rollback()
                flash("Use a username of at least 3 characters and password of at least 8 characters.")
            else:
                con.execute("INSERT INTO users(shop_id,username,password,role) VALUES(?,?,?,'owner')",
                            (shop_id, username, generate_password_hash(password)))
                con.commit()
                flash("Shop registered. Please log in.")
                return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            con.rollback()
            flash("That username is already in use.")
    return render_template("auth.html", register=True)

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = rows("SELECT * FROM users WHERE username=? AND active=1",
                    (request.form.get("username", "").strip(),))
        if user and check_password_hash(user[0]["password"], request.form.get("password", "")):
            session.clear()
            session["uid"] = user[0]["id"]
            csrf_token()
            return redirect(url_for("sell"))
        flash("Incorrect username or password, or account disabled.")
    return render_template("auth.html", register=False)

@app.post("/logout")
@login_required()
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/")
@login_required()
def sell():
    products = rows("""SELECT id,name,barcode,price,stock,unit,image
                       FROM products WHERE shop_id=? ORDER BY name COLLATE NOCASE""",
                    (g.user["shop_id"],))
    return render_template("sell.html", products=[dict(p) for p in products])

@app.post("/sale")
@login_required()
def create_sale():
    data = request.get_json(silent=True) or {}
    method = data.get("method")
    items = data.get("items")
    if method not in PAYMENT_METHODS or not isinstance(items, list) or not items:
        return jsonify(error="Add products and choose a valid payment method."), 400
    if len(items) > 100:
        return jsonify(error="Too many different products in one sale."), 400
    con = db()
    total = profit = 0.0
    try:
        con.execute("BEGIN IMMEDIATE")
        sid = con.execute("""INSERT INTO sales(shop_id,user_id,method,total,profit)
                             VALUES(?,?,?,0,0)""",
                          (g.user["shop_id"], g.user["id"], method)).lastrowid
        combined = {}
        for item in items:
            pid = int(item["id"])
            qty = valid_number(item["qty"], "Quantity", 0.000001, 1e6)
            combined[pid] = combined.get(pid, 0) + qty
        for pid, qty in combined.items():
            p = con.execute("SELECT * FROM products WHERE id=? AND shop_id=?",
                            (pid, g.user["shop_id"])).fetchone()
            if not p:
                raise ValueError("A selected product was not found.")
            changed = con.execute("UPDATE products SET stock=stock-? WHERE id=? AND shop_id=? AND stock>=?",
                                  (qty, pid, g.user["shop_id"], qty)).rowcount
            if not changed:
                raise ValueError(f"Not enough stock for {p['name']}. Available: {p['stock']:g}.")
            line_total = qty * p["price"]
            line_profit = qty * (p["price"] - p["cost"])
            total += line_total
            profit += line_profit
            con.execute("""INSERT INTO sale_items(sale_id,product_id,product_name,qty,price,cost)
                           VALUES(?,?,?,?,?,?)""",
                        (sid, pid, p["name"], qty, p["price"], p["cost"]))
        con.execute("UPDATE sales SET total=?,profit=? WHERE id=?", (total, profit, sid))
        con.commit()
        return jsonify(id=sid, total=round(total, 2), receipt=url_for("receipt", sale_id=sid))
    except (ValueError, KeyError, TypeError, OverflowError) as exc:
        con.rollback()
        return jsonify(error=str(exc) or "Invalid sale details."), 400

@app.route("/products", methods=["GET", "POST"])
@login_required(owner=True)
def products():
    shop_id = g.user["shop_id"]
    edit_id = request.args.get("id", type=int)
    old = rows("SELECT * FROM products WHERE id=? AND shop_id=?", (edit_id, shop_id)) if edit_id else []
    old = old[0] if old else None
    if request.method == "POST":
        f = request.form
        try:
            name = f.get("name", "").strip()
            barcode = f.get("barcode", "").strip() or None
            unit = f.get("unit", "piece").strip() or "piece"
            if not name or len(name) > 120:
                raise ValueError("Enter a product name (maximum 120 characters).")
            cost = valid_number(f.get("cost"), "Cost")
            price = valid_number(f.get("price"), "Selling price")
            stock = valid_number(f.get("stock"), "Stock")
            if price < cost:
                flash("Warning: selling price is below cost, so this item makes a loss.")
            if barcode:
                duplicate = rows("SELECT id FROM products WHERE shop_id=? AND barcode=? AND id!=?",
                                 (shop_id, barcode, old["id"] if old else -1))
                if duplicate:
                    raise ValueError("That barcode is already assigned to another product.")
            image = old["image"] if old else None
            pic = request.files.get("image")
            if pic and pic.filename:
                filename = secure_filename(pic.filename)
                ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
                if ext not in ALLOWED_IMAGES:
                    raise ValueError("Product picture must be JPG, JPEG, PNG or WEBP.")
                image = uuid.uuid4().hex + "." + ext
                os.makedirs(os.path.join(app.static_folder, "uploads"), exist_ok=True)
                pic.save(os.path.join(app.static_folder, "uploads", image))
            if old:
                db().execute("""UPDATE products SET name=?,barcode=?,cost=?,price=?,stock=?,unit=?,image=?
                                WHERE id=? AND shop_id=?""",
                             (name, barcode, cost, price, stock, unit, image, old["id"], shop_id))
            else:
                db().execute("""INSERT INTO products(name,barcode,cost,price,stock,unit,image,shop_id)
                                VALUES(?,?,?,?,?,?,?,?)""",
                             (name, barcode, cost, price, stock, unit, image, shop_id))
            db().commit()
            flash("Product saved successfully.")
            return redirect(url_for("products"))
        except ValueError as exc:
            flash(str(exc))
    products_list = rows("SELECT * FROM products WHERE shop_id=? ORDER BY name", (shop_id,))
    return render_template("products.html", old=old, products=products_list)

@app.post("/products/<int:product_id>/delete")
@login_required(owner=True)
def delete_product(product_id):
    p = rows("SELECT id,image FROM products WHERE id=? AND shop_id=?",
             (product_id, g.user["shop_id"]))
    if not p:
        abort(404)
    # Keep historical sale lines intact; only remove the current catalogue record.
    db().execute("UPDATE sale_items SET product_id=NULL WHERE product_id=?", (product_id,))
    db().execute("DELETE FROM products WHERE id=? AND shop_id=?", (product_id, g.user["shop_id"]))
    db().commit()
    if p[0]["image"]:
        path = os.path.join(app.static_folder, "uploads", p[0]["image"])
        try:
            os.remove(path)
        except OSError:
            pass
    flash("Product deleted. Previous sales remain in transaction history.")
    return redirect(url_for("products"))

@app.post("/products/<int:product_id>/restock")
@login_required(owner=True)
def restock(product_id):
    try:
        qty = valid_number(request.form.get("quantity"), "Restock quantity", 0.000001, 1e9)
        note = request.form.get("note", "").strip()[:200]
        con = db()
        con.execute("BEGIN IMMEDIATE")
        changed = con.execute("UPDATE products SET stock=stock+? WHERE id=? AND shop_id=?",
                              (qty, product_id, g.user["shop_id"])).rowcount
        if not changed:
            con.rollback()
            abort(404)
        con.execute("""INSERT INTO stock_movements(shop_id,product_id,user_id,quantity,note)
                       VALUES(?,?,?,?,?)""",
                    (g.user["shop_id"], product_id, g.user["id"], qty, note or "Restock"))
        con.commit()
        flash("Stock updated.")
    except ValueError as exc:
        flash(str(exc))
    return redirect(url_for("products"))

@app.route("/reports")
@login_required(owner=True)
def reports():
    shop = g.user["shop_id"]
    totals = rows("""SELECT COALESCE(SUM(total),0) total, COALESCE(SUM(profit),0) profit,
                            COUNT(*) count FROM sales
                     WHERE shop_id=? AND date(created)=date('now','localtime')""", (shop,))[0]
    payments = rows("""SELECT method, SUM(total) total FROM sales
                       WHERE shop_id=? AND date(created)=date('now','localtime') GROUP BY method""",
                    (shop,))
    low = rows("SELECT name,stock,unit FROM products WHERE shop_id=? AND stock<=5 ORDER BY stock",
               (shop,))
    history = rows("""SELECT s.id,s.total,s.method,s.created,u.username FROM sales s
                      LEFT JOIN users u ON u.id=s.user_id WHERE s.shop_id=?
                      ORDER BY s.id DESC LIMIT 10""", (shop,))
    report_text = (f"{g.user['shop']} - today's report\nSales: MK {totals['total']:,.2f}\n"
                   f"Profit: MK {totals['profit']:,.2f}\nTransactions: {totals['count']}\n")
    report_text += "".join(f"{p['method']}: MK {p['total']:,.2f}\n" for p in payments)
    report_text += "Low stock: " + (", ".join(x["name"] for x in low) or "None")
    phone = "".join(c for c in (g.user["phone"] or "") if c.isdigit())
    if phone.startswith("0"):
        phone = "265" + phone[1:]
    wa = f"https://wa.me/{phone}?text={quote(report_text)}" if phone else None
    return render_template("reports.html", tot=totals, pay=payments, low=low,
                           history=history, wa=wa)

@app.route("/sales")
@login_required(owner=True)
def sales_history():
    start = request.args.get("start", "")
    end = request.args.get("end", "")
    sql = """SELECT s.*,u.username FROM sales s LEFT JOIN users u ON u.id=s.user_id
             WHERE s.shop_id=?"""
    params = [g.user["shop_id"]]
    if start:
        sql += " AND date(s.created)>=date(?)"; params.append(start)
    if end:
        sql += " AND date(s.created)<=date(?)"; params.append(end)
    sql += " ORDER BY s.id DESC LIMIT 500"
    sales_list = rows(sql, params)
    return render_template("sales.html", sales=sales_list, start=start, end=end)

@app.route("/receipt/<int:sale_id>")
@login_required()
def receipt(sale_id):
    sale_row = rows("SELECT * FROM sales WHERE id=? AND shop_id=?",
                    (sale_id, g.user["shop_id"]))
    if not sale_row:
        abort(404)
    items = rows("SELECT * FROM sale_items WHERE sale_id=? ORDER BY id", (sale_id,))
    return render_template("receipt.html", sale=sale_row[0], items=items)

@app.route("/sales/export.csv")
@login_required(owner=True)
def export_sales():
    sales_list = rows("""SELECT s.id,s.created,s.method,s.total,s.profit,u.username
                         FROM sales s LEFT JOIN users u ON u.id=s.user_id
                         WHERE s.shop_id=? ORDER BY s.id DESC""", (g.user["shop_id"],))
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Sale ID", "Date", "Payment method", "Total MWK", "Profit MWK", "Cashier"])
    for sale_row in sales_list:
        writer.writerow([sale_row["id"], sale_row["created"], sale_row["method"],
                         sale_row["total"], sale_row["profit"], sale_row["username"] or ""])
    response = make_response("\\ufeff" + output.getvalue())
    response.headers["Content-Type"] = "text/csv; charset=utf-8"
    response.headers["Content-Disposition"] = "attachment; filename=shop_sales.csv"
    return response

@app.route("/workers", methods=["GET", "POST"])
@login_required(owner=True)
def workers():
    shop = g.user["shop_id"]
    if request.method == "POST":
        if "toggle" in request.form:
            worker_id = request.form.get("toggle", type=int)
            db().execute("""UPDATE users SET active=1-active
                            WHERE id=? AND shop_id=? AND role='worker'""", (worker_id, shop))
            db().commit()
            flash("Worker account status updated.")
        else:
            add_user(shop, request.form.get("username"), request.form.get("password"), "worker")
        return redirect(url_for("workers"))
    return render_template("workers.html",
                           workers=rows("SELECT * FROM users WHERE shop_id=? AND role='worker' ORDER BY username",
                                        (shop,)))

@app.route("/account/password", methods=["GET", "POST"])
@login_required()
def change_password():
    if request.method == "POST":
        current = request.form.get("current", "")
        new = request.form.get("new", "")
        user = rows("SELECT * FROM users WHERE id=?", (g.user["id"],))[0]
        if not check_password_hash(user["password"], current):
            flash("Current password is incorrect.")
        elif len(new) < 8:
            flash("New password must contain at least 8 characters.")
        else:
            db().execute("UPDATE users SET password=? WHERE id=?",
                         (generate_password_hash(new), g.user["id"]))
            db().commit()
            session.clear()
            flash("Password changed. Please log in again.")
            return redirect(url_for("login"))
    return render_template("password.html")

@app.errorhandler(403)
def forbidden(_):
    return render_template("error.html", code=403, message="You do not have permission to access this page."), 403

@app.errorhandler(404)
def missing(_):
    return render_template("error.html", code=404, message="The requested page or record was not found."), 404

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)
