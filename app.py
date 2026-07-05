from flask import Flask, request, redirect, url_for, session, abort, render_template_string, flash, jsonify
from functools import wraps
import datetime
import logging
import os
import secrets
import hashlib
import hmac
import html
import ipaddress
import uuid
import json
from logging.handlers import RotatingFileHandler

app = Flask(__name__)

# Secure session configuration
app.secret_key = os.environ.get('SECRET_KEY', secrets.token_hex(32))
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=os.environ.get('HTTPS','false').lower()=='true',
    SESSION_COOKIE_SAMESITE='Lax',
    PERMANENT_SESSION_LIFETIME=datetime.timedelta(minutes=30),
)

# Logging setup with directory creation FIRST
LOG_DIR = os.environ.get('LOG_DIR', '/var/log/vpn-app')
LOG_FILE = os.path.join(LOG_DIR, 'access.log')
os.makedirs(LOG_DIR, exist_ok=True)

handler = RotatingFileHandler(LOG_FILE, maxBytes=10_000_000, backupCount=5)
handler.setFormatter(logging.Formatter('%(asctime)s - %(message)s'))
logger = logging.getLogger('vpn_app')
logger.setLevel(logging.INFO)
logger.addHandler(handler)

# VPN network configuration
VPN_NETWORKS = [ipaddress.ip_network(os.environ.get('VPN_NETWORK', '10.8.0.0/16'))]

# Admin credentials (use env vars in production)
ADMIN_USER = os.environ.get('ADMIN_USERNAME', 'admin')
ADMIN_PASS_HASH = os.environ.get('ADMIN_PASSWORD_HASH', hashlib.sha256(b'admin123').hexdigest())

# ============ IN-MEMORY DATA STORES ============
PRODUCTS = [
    {"id": "prod-001", "name": "Pro Laptop X1", "price": 129900, "currency": "XAF", "category": "Electronics", "stock": 15, "description": "High-performance laptop for professionals", "icon": "💻", "status": "active"},
    {"id": "prod-002", "name": "SecurePhone 15", "price": 89900, "currency": "XAF", "category": "Electronics", "stock": 23, "description": "Enterprise-grade mobile security", "icon": "📱", "status": "active"},
    {"id": "prod-003", "name": "SmartWatch Ultra", "price": 44900, "currency": "XAF", "category": "Wearables", "stock": 8, "description": "Advanced health monitoring & security", "icon": "⌚", "status": "active"},
    {"id": "prod-004", "name": "Wireless Earbuds Pro", "price": 25900, "currency": "XAF", "category": "Audio", "stock": 42, "description": "Noise-cancelling wireless earbuds", "icon": "🎧", "status": "active"},
    {"id": "prod-005", "name": "USB-C Hub", "price": 18900, "currency": "XAF", "category": "Accessories", "stock": 30, "description": "7-in-1 USB-C hub with HDMI", "icon": "🔌", "status": "active"},
]

ORDERS = [
    {"id": "ORD-2026-001", "customer": "Jean K.", "email": "jean@example.cm", "phone": "+237 677123456", "items": [{"product_id": "prod-001", "name": "Pro Laptop X1", "qty": 1, "price": 129900}], "total": 129900, "payment_method": "MTN MoMo", "status": "completed", "date": "2026-07-01 14:30:00", "address": "Yaoundé, Cameroon"},
    {"id": "ORD-2026-002", "customer": "Marie T.", "email": "marie@example.cm", "phone": "+237 699987654", "items": [{"product_id": "prod-002", "name": "SecurePhone 15", "qty": 2, "price": 89900}], "total": 179800, "payment_method": "Card", "status": "processing", "date": "2026-07-02 09:15:00", "address": "Douala, Cameroon"},
    {"id": "ORD-2026-003", "customer": "Paul N.", "email": "paul@example.cm", "phone": "+237 677555888", "items": [{"product_id": "prod-003", "name": "SmartWatch Ultra", "qty": 1, "price": 44900}, {"product_id": "prod-005", "name": "USB-C Hub", "qty": 1, "price": 18900}], "total": 63800, "payment_method": "MTN MoMo", "status": "pending", "date": "2026-07-03 16:45:00", "address": "Bamenda, Cameroon"},
    {"id": "ORD-2026-004", "customer": "Grace M.", "email": "grace@example.cm", "phone": "+237 699111222", "items": [{"product_id": "prod-004", "name": "Wireless Earbuds Pro", "qty": 3, "price": 25900}], "total": 77700, "payment_method": "Orange Money", "status": "completed", "date": "2026-07-04 11:20:00", "address": "Buea, Cameroon"},
    {"id": "ORD-2026-005", "customer": "Frank O.", "email": "frank@example.cm", "phone": "+237 677333444", "items": [{"product_id": "prod-001", "name": "Pro Laptop X1", "qty": 1, "price": 129900}, {"product_id": "prod-004", "name": "Wireless Earbuds Pro", "qty": 1, "price": 25900}], "total": 155800, "payment_method": "MTN MoMo", "status": "processing", "date": "2026-07-05 08:00:00", "address": "Yaoundé, Cameroon"},
]

USERS = [
    {"id": "usr-001", "username": "admin", "role": "Super Admin", "status": "active", "last_login": "2026-07-05 04:30:00", "vpn_ip": "10.8.0.2"},
    {"id": "usr-002", "username": "manager1", "role": "Store Manager", "status": "active", "last_login": "2026-07-04 18:15:00", "vpn_ip": "10.8.0.5"},
    {"id": "usr-003", "username": "support1", "role": "Support Agent", "status": "inactive", "last_login": "2026-07-01 12:00:00", "vpn_ip": "10.8.0.7"},
]

ACTIVITY_LOG = [
    {"time": "2026-07-05 04:30:00", "user": "admin", "action": "Login", "details": "Successful VPN login from 10.8.0.2", "severity": "info"},
    {"time": "2026-07-05 04:28:00", "user": "system", "action": "VPN Bypass Blocked", "details": "Blocked access from 192.168.1.45 to /admin", "severity": "warning"},
    {"time": "2026-07-05 04:25:00", "user": "admin", "action": "Product Updated", "details": "Updated stock for Pro Laptop X1 (15 -> 12)", "severity": "info"},
    {"time": "2026-07-05 04:20:00", "user": "system", "action": "Certificate Revoked", "details": "Client certificate client2 revoked by admin", "severity": "danger"},
    {"time": "2026-07-05 04:15:00", "user": "manager1", "action": "Order Processed", "details": "Order ORD-2026-002 marked as processing", "severity": "info"},
    {"time": "2026-07-05 04:10:00", "user": "system", "action": "VPN Bypass Blocked", "details": "Blocked access from 203.0.113.12 to /admin/dashboard", "severity": "warning"},
    {"time": "2026-07-05 04:05:00", "user": "admin", "action": "Product Added", "details": "Added new product: Wireless Earbuds Pro", "severity": "info"},
    {"time": "2026-07-05 04:00:00", "user": "system", "action": "Failed Login", "details": "3 failed login attempts from 10.8.0.9", "severity": "warning"},
]


def get_client_ip():
    forwarded = request.environ.get('HTTP_X_FORWARDED_FOR')
    if forwarded:
        return forwarded.split(',')[0].strip()
    return request.remote_addr


def is_vpn_ip(ip_str):
    try:
        client_ip = ipaddress.ip_address(ip_str)
        return any(client_ip in network for network in VPN_NETWORKS)
    except ValueError:
        return False


def log_access(page, user_type, username=None):
    ip = get_client_ip()
    user = username or session.get('username', 'anonymous')
    safe_user = str(user).replace('\n', '').replace('\r', '')[:50]
    safe_page = str(page).replace('\n', '').replace('\r', '')[:100]
    logger.info(f"IP: {ip} | User: {safe_user} | Type: {user_type} | Page: {safe_page}")


def vpn_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        ip = get_client_ip()
        if not is_vpn_ip(ip):
            logger.warning(f"VPN bypass attempt from IP: {ip}")
            return render_template_string(VPN_DENIED_PAGE), 403
        return f(*args, **kwargs)
    return decorated_function


def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if "username" not in session:
            return redirect(url_for("admin_login"))
        return f(*args, **kwargs)
    return decorated_function


def verify_credentials(username, password):
    user_match = hmac.compare_digest(username, ADMIN_USER)
    password_hash = hashlib.sha256(password.encode()).hexdigest()
    pass_match = hmac.compare_digest(password_hash, ADMIN_PASS_HASH)
    return user_match and pass_match


# ============ CSS & UI COMPONENTS ============

BASE_CSS = """
:root {
    --primary: #4f46e5;
    --primary-dark: #4338ca;
    --secondary: #06b6d4;
    --danger: #ef4444;
    --success: #10b981;
    --warning: #f59e0b;
    --info: #3b82f6;
    --bg: #f8fafc;
    --card: #ffffff;
    --text: #1e293b;
    --text-light: #64748b;
    --border: #e2e8f0;
    --shadow: 0 4px 6px -1px rgba(0,0,0,0.1), 0 2px 4px -2px rgba(0,0,0,0.1);
    --shadow-lg: 0 20px 25px -5px rgba(0,0,0,0.1), 0 8px 10px -6px rgba(0,0,0,0.1);
}
* { margin: 0; padding: 0; box-sizing: border-box; }
body {
    font-family: 'Segoe UI', system-ui, -apple-system, sans-serif;
    background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
    min-height: 100vh;
    color: var(--text);
}
.container { max-width: 1200px; margin: 0 auto; padding: 2rem; }
.card {
    background: var(--card);
    border-radius: 16px;
    box-shadow: var(--shadow-lg);
    padding: 2rem;
    margin-bottom: 1.5rem;
    transition: transform 0.2s, box-shadow 0.2s;
}
.card:hover { transform: translateY(-2px); box-shadow: 0 25px 50px -12px rgba(0,0,0,0.25); }
.btn {
    display: inline-flex; align-items: center; gap: 0.5rem;
    padding: 0.75rem 1.5rem; border-radius: 10px; border: none;
    font-size: 1rem; font-weight: 600; cursor: pointer;
    transition: all 0.2s; text-decoration: none;
}
.btn-primary { background: linear-gradient(135deg, var(--primary), var(--secondary)); color: white; }
.btn-primary:hover { transform: translateY(-2px); box-shadow: 0 10px 20px -5px rgba(79, 70, 229, 0.4); }
.btn-danger { background: var(--danger); color: white; }
.btn-success { background: var(--success); color: white; }
.btn-warning { background: var(--warning); color: white; }
.btn-info { background: var(--info); color: white; }
.btn-outline { background: transparent; border: 2px solid var(--border); color: var(--text); }
.btn-outline:hover { border-color: var(--primary); color: var(--primary); }
.btn-sm { padding: 0.5rem 1rem; font-size: 0.875rem; }
.form-group { margin-bottom: 1.25rem; }
.form-label { display: block; margin-bottom: 0.5rem; font-weight: 600; color: var(--text); }
.form-input, .form-select, .form-textarea {
    width: 100%; padding: 0.875rem 1rem; border: 2px solid var(--border);
    border-radius: 10px; font-size: 1rem; transition: border-color 0.2s, box-shadow 0.2s;
    font-family: inherit;
}
.form-input:focus, .form-select:focus, .form-textarea:focus {
    outline: none; border-color: var(--primary); box-shadow: 0 0 0 3px rgba(79, 70, 229, 0.1);
}
.form-textarea { min-height: 100px; resize: vertical; }
.navbar {
    background: rgba(255,255,255,0.95); backdrop-filter: blur(10px);
    border-bottom: 1px solid var(--border); padding: 1rem 2rem;
    position: sticky; top: 0; z-index: 100;
}
.navbar-content { max-width: 1200px; margin: 0 auto; display: flex; justify-content: space-between; align-items: center; }
.nav-brand {
    font-size: 1.5rem; font-weight: 800;
    background: linear-gradient(135deg, var(--primary), var(--secondary));
    -webkit-background-clip: text; -webkit-text-fill-color: transparent;
}
.nav-links { display: flex; gap: 2rem; align-items: center; }
.nav-link { color: var(--text-light); text-decoration: none; font-weight: 600; transition: color 0.2s; }
.nav-link:hover { color: var(--primary); }
.badge { display: inline-flex; align-items: center; padding: 0.375rem 0.875rem; border-radius: 9999px; font-size: 0.875rem; font-weight: 600; }
.badge-success { background: #d1fae5; color: #065f46; }
.badge-warning { background: #fef3c7; color: #92400e; }
.badge-danger { background: #fee2e2; color: #991b1b; }
.badge-info { background: #dbeafe; color: #1e40af; }
.badge-outline { background: transparent; border: 2px solid var(--border); color: var(--text-light); }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 1.5rem; }
.product-card { background: var(--card); border-radius: 16px; overflow: hidden; box-shadow: var(--shadow); transition: transform 0.3s; }
.product-card:hover { transform: translateY(-5px); }
.product-img { height: 200px; background: linear-gradient(135deg, #667eea, #764ba2); display: flex; align-items: center; justify-content: center; color: white; font-size: 3rem; }
.product-body { padding: 1.5rem; }
.product-title { font-size: 1.25rem; font-weight: 700; margin-bottom: 0.5rem; }
.product-price { font-size: 1.5rem; font-weight: 800; color: var(--primary); margin-bottom: 1rem; }
.hero { text-align: center; padding: 4rem 2rem; color: white; }
.hero h1 { font-size: 3.5rem; font-weight: 800; margin-bottom: 1rem; text-shadow: 0 2px 10px rgba(0,0,0,0.2); }
.hero p { font-size: 1.25rem; opacity: 0.9; max-width: 600px; margin: 0 auto 2rem; }
.alert { padding: 1rem 1.5rem; border-radius: 10px; margin-bottom: 1rem; display: flex; align-items: center; gap: 0.75rem; }
.alert-danger { background: #fee2e2; border: 1px solid #fecaca; color: #991b1b; }
.alert-success { background: #d1fae5; border: 1px solid #a7f3d0; color: #065f46; }
.alert-warning { background: #fef3c7; border: 1px solid #fde68a; color: #92400e; }
.alert-info { background: #dbeafe; border: 1px solid #bfdbfe; color: #1e40af; }
.log-container { background: #1e293b; border-radius: 12px; padding: 1.5rem; overflow-x: auto; }
.log-container pre { color: #e2e8f0; font-family: 'Fira Code', 'Consolas', monospace; font-size: 0.875rem; line-height: 1.6; margin: 0; }
.status-indicator { display: inline-flex; align-items: center; gap: 0.5rem; }
.status-dot { width: 8px; height: 8px; border-radius: 50%; animation: pulse 2s infinite; }
.status-dot.online { background: var(--success); }
.status-dot.offline { background: var(--danger); }
.status-dot.warning { background: var(--warning); }
@keyframes pulse { 0%, 100% { opacity: 1; } 50% { opacity: 0.5; } }
.table-container { overflow-x: auto; border-radius: 12px; border: 1px solid var(--border); }
table { width: 100%; border-collapse: collapse; font-size: 0.875rem; }
thead { background: #f1f5f9; }
th, td { padding: 0.875rem 1rem; text-align: left; border-bottom: 1px solid var(--border); }
th { font-weight: 700; color: var(--text-light); text-transform: uppercase; font-size: 0.75rem; letter-spacing: 0.05em; }
tr:hover { background: #f8fafc; }
.actions { display: flex; gap: 0.5rem; }
.momo-badge { background: linear-gradient(135deg, #ffcc00, #ff9900); color: #1a1a1a; font-weight: 800; padding: 0.25rem 0.75rem; border-radius: 6px; font-size: 0.75rem; display: inline-flex; align-items: center; gap: 0.25rem; }
.payment-methods { display: flex; flex-direction: column; gap: 1rem; margin: 1.5rem 0; }
.payment-option { display: flex; align-items: center; gap: 1rem; padding: 1rem; border: 2px solid var(--border); border-radius: 12px; cursor: pointer; transition: all 0.2s; }
.payment-option:hover { border-color: var(--primary); background: #f8fafc; }
.payment-option.selected { border-color: var(--primary); background: #eef2ff; }
.payment-icon { font-size: 2rem; }
.payment-details { flex: 1; }
.payment-name { font-weight: 700; font-size: 1rem; }
.payment-desc { color: var(--text-light); font-size: 0.875rem; }
.tabs { display: flex; gap: 0.5rem; margin-bottom: 1.5rem; border-bottom: 2px solid var(--border); padding-bottom: 0.5rem; }
.tab { padding: 0.75rem 1.25rem; border-radius: 8px; font-weight: 600; cursor: pointer; transition: all 0.2s; border: none; background: transparent; color: var(--text-light); }
.tab:hover { background: #f1f5f9; color: var(--text); }
.tab.active { background: linear-gradient(135deg, var(--primary), var(--secondary)); color: white; }
.stat-card { background: var(--card); border-radius: 16px; padding: 1.5rem; box-shadow: var(--shadow); transition: transform 0.2s; }
.stat-card:hover { transform: translateY(-2px); }
.stat-value { font-size: 2rem; font-weight: 800; color: var(--primary); margin-bottom: 0.25rem; }
.stat-label { color: var(--text-light); font-size: 0.875rem; font-weight: 600; }
.stat-change { font-size: 0.75rem; margin-top: 0.5rem; font-weight: 600; }
.stat-change.up { color: var(--success); }
.stat-change.down { color: var(--danger); }
.order-status-pending { background: #fef3c7; color: #92400e; }
.order-status-processing { background: #dbeafe; color: #1e40af; }
.order-status-completed { background: #d1fae5; color: #065f46; }
.order-status-cancelled { background: #fee2e2; color: #991b1b; }
@media (max-width: 768px) {
    .hero h1 { font-size: 2rem; }
    .grid { grid-template-columns: 1fr; }
    .navbar-content { flex-direction: column; gap: 1rem; }
    .container { padding: 1rem; }
    .tabs { overflow-x: auto; }
}
"""

NAVBAR = """
<nav class="navbar">
    <div class="navbar-content">
        <div class="nav-brand">🔒 Chung's Market</div>
        <div class="nav-links">
            <a href="/" class="nav-link">Home</a>
            <a href="/products" class="nav-link">Products</a>
            <a href="/buy" class="nav-link">Buy</a>
            <a href="/admin" class="nav-link">Admin</a>
        </div>
    </div>
</nav>
"""

ADMIN_NAVBAR = """
<nav class="navbar">
    <div class="navbar-content">
        <div class="nav-brand">🔒 Chung's Market Admin</div>
        <div class="nav-links">
            <a href="/admin/dashboard" class="nav-link">Dashboard</a>
            <a href="/admin/products" class="nav-link">Products</a>
            <a href="/admin/orders" class="nav-link">Orders</a>
            <a href="/admin/users" class="nav-link">Users</a>
            <a href="/admin/logs" class="nav-link">Logs</a>
            <span class="badge badge-success">{{ session.get('username', 'Admin') }}</span>
            <a href="/admin/logout" class="btn btn-danger" style="padding: 0.5rem 1rem; font-size: 0.875rem;">Logout</a>
        </div>
    </div>
</nav>
"""

VPN_DENIED_PAGE = """
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Access Denied - VPN Required</title>
    <style>""" + BASE_CSS + """
    .error-page { min-height: 100vh; display: flex; align-items: center; justify-content: center; text-align: center; padding: 2rem; }
    .error-icon { font-size: 6rem; margin-bottom: 1rem; }
    .error-code { font-size: 6rem; font-weight: 800; color: var(--danger); line-height: 1; margin-bottom: 1rem; }
    </style>
</head>
<body>
    <div class="error-page">
        <div class="card" style="max-width: 500px;">
            <div class="error-icon">🚫</div>
            <div class="error-code">403</div>
            <h1 style="margin-bottom: 1rem; color: var(--text);">ADMIN ACCESS DENIED</h1>
            <p style="color: var(--text-light); margin-bottom: 2rem;">
                You must connect through the company VPN to access admin features.
                Your current IP does not match the authorized VPN network.
            </p>
            <a href="/" class="btn btn-primary">← Back to Home</a>
        </div>
    </div>
</body>
</html>
"""


# ============ PUBLIC ROUTES ============

@app.route("/")
def home():
    log_access("home", "public")
    total_products = len([p for p in PRODUCTS if p["status"] == "active"])
    return render_template_string("""
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Chung's Market - Welcome</title>
    <style>""" + BASE_CSS + """</style>
</head>
<body>
    """ + NAVBAR + """
    <div class="hero">
        <h1>Welcome to Chung's Market</h1>
        <p>Discover premium products with enterprise-grade security. Browse our collection and shop with confidence.</p>
        <a href="/products" class="btn btn-primary" style="font-size: 1.125rem; padding: 1rem 2rem;">
            🛍️ Browse {{ total_products }} Products
        </a>
    </div>
    <div class="container">
        <div class="grid">
            <div class="card" style="text-align: center;">
                <div style="font-size: 3rem; margin-bottom: 1rem;">🔐</div>
                <h3 style="margin-bottom: 0.5rem;">Secure by Design</h3>
                <p style="color: var(--text-light);">Enterprise-grade security with VPN-protected admin access</p>
            </div>
            <div class="card" style="text-align: center;">
                <div style="font-size: 3rem; margin-bottom: 1rem;">💳</div>
                <h3 style="margin-bottom: 0.5rem;">MTN MoMo Ready</h3>
                <p style="color: var(--text-light);">Pay securely with MTN Mobile Money, Orange Money, or Card</p>
            </div>
            <div class="card" style="text-align: center;">
                <div style="font-size: 3rem; margin-bottom: 1rem;">🛡️</div>
                <h3 style="margin-bottom: 0.5rem;">Always Protected</h3>
                <p style="color: var(--text-light);">Comprehensive audit logging and access controls</p>
            </div>
        </div>
    </div>
</body>
</html>
""", total_products=total_products)

@app.route("/products")
def products():
    log_access("products", "public")
    active_products = [p for p in PRODUCTS if p["status"] == "active"]
    return render_template_string("""
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Products - Chung's Market</title>
    <style>""" + BASE_CSS + """</style>
</head>
<body>
    """ + NAVBAR + """
    <div class="container" style="padding-top: 2rem;">
        <h1 style="margin-bottom: 0.5rem; color: white; text-align: center;">Our Products</h1>
        <p style="color: rgba(255,255,255,0.8); text-align: center; margin-bottom: 2rem;">{{ products|length }} products available</p>
        <div class="grid">
            {% for product in products %}
            <div class="product-card">
                <div class="product-img">{{ product.icon }}</div>
                <div class="product-body">
                    <div style="display: flex; justify-content: space-between; align-items: start; margin-bottom: 0.5rem;">
                        <div class="product-title">{{ product.name }}</div>
                        <span class="badge badge-outline">{{ product.category }}</span>
                    </div>
                    <div class="product-price">{{ "{:,}".format(product.price) }} {{ product.currency }}</div>
                    <p style="color: var(--text-light); margin-bottom: 1rem;">{{ product.description }}</p>
                    <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 1rem;">
                        <span style="font-size: 0.875rem; color: var(--text-light);">Stock: {{ product.stock }} units</span>
                        {% if product.stock < 10 %}
                        <span class="badge badge-warning">Low Stock</span>
                        {% else %}
                        <span class="badge badge-success">In Stock</span>
                        {% endif %}
                    </div>
                    <a href="/buy?product={{ product.id }}" class="btn btn-primary" style="width: 100%; justify-content: center;">Buy Now</a>
                </div>
            </div>
            {% endfor %}
        </div>
    </div>
</body>
</html>
""", products=active_products)

@app.route("/buy")
def buy():
    log_access("buy", "public")
    product_id = request.args.get('product', '')
    selected_product = None
    if product_id:
        selected_product = next((p for p in PRODUCTS if p["id"] == product_id and p["status"] == "active"), None)

    return render_template_string("""
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Checkout - Chung's Market</title>
    <style>""" + BASE_CSS + """</style>
</head>
<body>
    """ + NAVBAR + """
    <div class="container" style="max-width: 700px; padding-top: 2rem;">
        <div class="card">
            <h1 style="margin-bottom: 0.5rem;">🛒 Secure Checkout</h1>
            <p style="color: var(--text-light); margin-bottom: 1.5rem;">Complete your purchase securely</p>

            <div class="alert alert-success">
                <span>✅</span> Your connection is secure and encrypted
            </div>

            {% if selected_product %}
            <div style="background: #f8fafc; border-radius: 12px; padding: 1rem; margin-bottom: 1.5rem; display: flex; align-items: center; gap: 1rem;">
                <div style="font-size: 2.5rem;">{{ selected_product.icon }}</div>
                <div>
                    <div style="font-weight: 700;">{{ selected_product.name }}</div>
                    <div style="color: var(--primary); font-weight: 800; font-size: 1.25rem;">{{ "{:,}".format(selected_product.price) }} {{ selected_product.currency }}</div>
                </div>
            </div>
            {% endif %}

            <form>
                <div class="form-group">
                    <label class="form-label">Full Name</label>
                    <input type="text" class="form-input" placeholder="John Doe" required>
                </div>
                <div class="form-group">
                    <label class="form-label">Email Address</label>
                    <input type="email" class="form-input" placeholder="john@example.com" required>
                </div>
                <div class="form-group">
                    <label class="form-label">Phone Number</label>
                    <input type="tel" class="form-input" placeholder="+237 677 123 456" required>
                </div>
                <div class="form-group">
                    <label class="form-label">Delivery Address</label>
                    <input type="text" class="form-input" placeholder="Yaoundé, Cameroon" required>
                </div>

                <h3 style="margin: 1.5rem 0 1rem; font-size: 1.125rem;">💳 Select Payment Method</h3>

                <div class="payment-methods">
                    <label class="payment-option selected">
                        <input type="radio" name="payment" value="momo" checked style="display: none;">
                        <div class="payment-icon">📱</div>
                        <div class="payment-details">
                            <div class="payment-name">MTN Mobile Money</div>
                            <div class="payment-desc">Pay with your MTN MoMo wallet. Fast & secure.</div>
                        </div>
                        <span class="momo-badge">MTN MoMo</span>
                    </label>

                    <label class="payment-option">
                        <input type="radio" name="payment" value="orange" style="display: none;">
                        <div class="payment-icon">🍊</div>
                        <div class="payment-details">
                            <div class="payment-name">Orange Money</div>
                            <div class="payment-desc">Pay with your Orange Money account</div>
                        </div>
                    </label>

                    <label class="payment-option">
                        <input type="radio" name="payment" value="card" style="display: none;">
                        <div class="payment-icon">💳</div>
                        <div class="payment-details">
                            <div class="payment-name">Credit/Debit Card</div>
                            <div class="payment-desc">Visa, Mastercard, or Verve card</div>
                        </div>
                    </label>

                    <label class="payment-option">
                        <input type="radio" name="payment" value="cash" style="display: none;">
                        <div class="payment-icon">💵</div>
                        <div class="payment-details">
                            <div class="payment-name">Cash on Delivery</div>
                            <div class="payment-desc">Pay when your order arrives</div>
                        </div>
                    </label>
                </div>

                <div class="form-group" id="momo-field">
                    <label class="form-label">MTN MoMo Number</label>
                    <input type="tel" class="form-input" placeholder="+237 677 XXX XXX" pattern="\+237[0-9]{9}">
                    <p style="font-size: 0.75rem; color: var(--text-light); margin-top: 0.5rem;">You will receive a prompt on your phone to confirm payment</p>
                </div>

                <div style="border-top: 2px solid var(--border); padding-top: 1.5rem; margin-top: 1.5rem;">
                    <div style="display: flex; justify-content: space-between; margin-bottom: 0.5rem;">
                        <span>Subtotal</span>
                        <span style="font-weight: 600;">{{ "{:,}".format(selected_product.price) if selected_product else "0" }} XAF</span>
                    </div>
                    <div style="display: flex; justify-content: space-between; margin-bottom: 0.5rem;">
                        <span>Delivery</span>
                        <span style="font-weight: 600;">1,500 XAF</span>
                    </div>
                    <div style="display: flex; justify-content: space-between; font-size: 1.25rem; font-weight: 800; color: var(--primary); margin-top: 1rem; padding-top: 1rem; border-top: 2px solid var(--border);">
                        <span>Total</span>
                        <span>{{ "{:,}".format(selected_product.price + 1500) if selected_product else "1,500" }} XAF</span>
                    </div>
                </div>

                <button type="submit" class="btn btn-primary" style="width: 100%; justify-content: center; margin-top: 1.5rem; font-size: 1.125rem; padding: 1rem;">
                    📱 Pay with MTN MoMo
                </button>
                <p style="text-align: center; margin-top: 1rem; font-size: 0.75rem; color: var(--text-light);">
                    🔒 Secured by Chung's Market Payment Gateway
                </p>
            </form>
        </div>
    </div>
    <script>
        document.querySelectorAll('.payment-option').forEach(opt => {
            opt.addEventListener('click', function() {
                document.querySelectorAll('.payment-option').forEach(o => o.classList.remove('selected'));
                this.classList.add('selected');
                this.querySelector('input').checked = true;
            });
        });
    </script>
</body>
</html>
""", selected_product=selected_product)


# ============ ADMIN ROUTES ============

@app.route("/admin")
@vpn_required
def admin_login():
    log_access("admin_login", "admin")
    return render_template_string("""
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Admin Login - Chung's Market</title>
    <style>""" + BASE_CSS + """</style>
</head>
<body>
    <div style="min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 2rem;">
        <div class="card" style="max-width: 420px; width: 100%;">
            <div style="text-align: center; margin-bottom: 2rem;">
                <div style="font-size: 4rem; margin-bottom: 1rem;">🔐</div>
                <h1 style="margin-bottom: 0.5rem;">Admin Portal</h1>
                <p style="color: var(--text-light);">VPN-secured administrative access</p>
            </div>
            <div class="alert alert-success" style="margin-bottom: 1.5rem;">
                <span>🔒</span> VPN connection verified
            </div>
            <form method="POST" action="/admin/login">
                <div class="form-group">
                    <label class="form-label">Username</label>
                    <input type="text" name="username" class="form-input" placeholder="Enter username" required>
                </div>
                <div class="form-group">
                    <label class="form-label">Password</label>
                    <input type="password" name="password" class="form-input" placeholder="Enter password" required>
                </div>
                <button type="submit" class="btn btn-primary" style="width: 100%; justify-content: center;">
                    🔑 Sign In
                </button>
            </form>
            <p style="text-align: center; margin-top: 1.5rem; color: var(--text-light); font-size: 0.875rem;">
                <a href="/" style="color: var(--primary); text-decoration: none;">← Back to Store</a>
            </p>
        </div>
    </div>
</body>
</html>
""")

@app.route("/admin/login", methods=["POST"])
@vpn_required
def admin_auth():
    username = request.form.get("username", "")
    password = request.form.get("password", "")

    if verify_credentials(username, password):
        session.permanent = True
        session["username"] = username
        log_access("admin_auth_success", "admin", username)
        return redirect("/admin/dashboard")

    log_access("admin_auth_failed", "admin", username)
    return render_template_string("""
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Login Failed - Chung's Market</title>
    <style>""" + BASE_CSS + """</style>
</head>
<body>
    <div style="min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 2rem;">
        <div class="card" style="max-width: 420px; width: 100%; text-align: center;">
            <div style="font-size: 4rem; margin-bottom: 1rem;">❌</div>
            <h1 style="margin-bottom: 1rem; color: var(--danger);">Authentication Failed</h1>
            <p style="color: var(--text-light); margin-bottom: 2rem;">Invalid username or password. Please try again.</p>
            <a href="/admin" class="btn btn-primary">Try Again</a>
        </div>
    </div>
</body>
</html>
""", 401)

@app.route("/admin/dashboard")
@vpn_required
@login_required
def admin_dashboard():
    log_access("admin_dashboard", "admin")
    total_products = len(PRODUCTS)
    total_orders = len(ORDERS)
    total_revenue = sum(o["total"] for o in ORDERS)
    active_users = len([u for u in USERS if u["status"] == "active"])
    pending_orders = len([o for o in ORDERS if o["status"] == "pending"])
    momo_orders = len([o for o in ORDERS if o["payment_method"] == "MTN MoMo"])

    return render_template_string("""
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Dashboard - Chung's Market Admin</title>
    <style>""" + BASE_CSS + """</style>
</head>
<body style="background: var(--bg);">
    """ + ADMIN_NAVBAR + """
    <div class="container" style="padding-top: 2rem;">
        <h1 style="margin-bottom: 0.5rem;">Dashboard</h1>
        <p style="color: var(--text-light); margin-bottom: 2rem;">Welcome back, {{ session.get('username', 'Admin') }}! Here's what's happening today.</p>

        <div class="grid" style="grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));">
            <div class="stat-card">
                <div class="stat-value">{{ total_products }}</div>
                <div class="stat-label">Total Products</div>
                <div class="stat-change up">↑ 2 new this week</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{{ total_orders }}</div>
                <div class="stat-label">Total Orders</div>
                <div class="stat-change up">↑ 12% vs last week</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{{ "{:,}".format(total_revenue) }} XAF</div>
                <div class="stat-label">Total Revenue</div>
                <div class="stat-change up">↑ 8% vs last week</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{{ active_users }}</div>
                <div class="stat-label">Active Users</div>
                <div class="stat-change down">↓ 1 inactive</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{{ pending_orders }}</div>
                <div class="stat-label">Pending Orders</div>
                <div class="stat-change warning" style="color: var(--warning);">Needs attention</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{{ momo_orders }}</div>
                <div class="stat-label">MTN MoMo Orders</div>
                <div class="stat-change up">60% of all orders</div>
            </div>
        </div>

        <div class="grid" style="margin-top: 2rem;">
            <div class="card">
                <div style="display: flex; align-items: center; justify-content: space-between; margin-bottom: 1rem;">
                    <h3>System Status</h3>
                    <span class="badge badge-success">Operational</span>
                </div>
                <div class="status-indicator" style="margin-bottom: 0.5rem;">
                    <span class="status-dot online"></span>
                    <span>VPN Gateway: Online</span>
                </div>
                <div class="status-indicator" style="margin-bottom: 0.5rem;">
                    <span class="status-dot online"></span>
                    <span>Database: Connected</span>
                </div>
                <div class="status-indicator" style="margin-bottom: 0.5rem;">
                    <span class="status-dot online"></span>
                    <span>Payment Gateway: Active</span>
                </div>
                <div class="status-indicator">
                    <span class="status-dot online"></span>
                    <span>Logging: Active</span>
                </div>
            </div>

            <div class="card">
                <h3 style="margin-bottom: 1rem;">Quick Actions</h3>
                <div style="display: flex; flex-direction: column; gap: 0.75rem;">
                    <a href="/admin/products/new" class="btn btn-primary" style="justify-content: flex-start;">
                        ➕ Add New Product
                    </a>
                    <a href="/admin/orders" class="btn btn-outline" style="justify-content: flex-start;">
                        📦 View Orders ({{ pending_orders }} pending)
                    </a>
                    <a href="/admin/users" class="btn btn-outline" style="justify-content: flex-start;">
                        👥 Manage Users
                    </a>
                    <a href="/admin/logs" class="btn btn-outline" style="justify-content: flex-start;">
                        📊 View Access Logs
                    </a>
                </div>
            </div>

            <div class="card">
                <h3 style="margin-bottom: 1rem;">Security Overview</h3>
                <div style="display: flex; flex-direction: column; gap: 0.75rem;">
                    <div style="display: flex; justify-content: space-between; align-items: center;">
                        <span>Failed Logins (24h)</span>
                        <span class="badge badge-warning">3</span>
                    </div>
                    <div style="display: flex; justify-content: space-between; align-items: center;">
                        <span>VPN Bypass Attempts</span>
                        <span class="badge badge-danger">12</span>
                    </div>
                    <div style="display: flex; justify-content: space-between; align-items: center;">
                        <span>Active Sessions</span>
                        <span class="badge badge-success">1</span>
                    </div>
                    <div style="display: flex; justify-content: space-between; align-items: center;">
                        <span>Revoked Certificates</span>
                        <span class="badge badge-danger">1</span>
                    </div>
                </div>
            </div>
        </div>

        <div class="card" style="margin-top: 1.5rem;">
            <h3 style="margin-bottom: 1rem;">Recent Activity</h3>
            <div class="table-container">
                <table>
                    <thead>
                        <tr><th>Time</th><th>User</th><th>Action</th><th>Details</th><th>Severity</th></tr>
                    </thead>
                    <tbody>
                        {% for activity in activity_log[:5] %}
                        <tr>
                            <td>{{ activity.time }}</td>
                            <td><strong>{{ activity.user }}</strong></td>
                            <td>{{ activity.action }}</td>
                            <td>{{ activity.details }}</td>
                            <td>
                                {% if activity.severity == 'danger' %}
                                <span class="badge badge-danger">Critical</span>
                                {% elif activity.severity == 'warning' %}
                                <span class="badge badge-warning">Warning</span>
                                {% else %}
                                <span class="badge badge-info">Info</span>
                                {% endif %}
                            </td>
                        </tr>
                        {% endfor %}
                    </tbody>
                </table>
            </div>
        </div>
    </div>
</body>
</html>
""", total_products=total_products, total_orders=total_orders, total_revenue=total_revenue,
    active_users=active_users, pending_orders=pending_orders, momo_orders=momo_orders, activity_log=ACTIVITY_LOG)


# ============ PRODUCTS MANAGEMENT ============

@app.route("/admin/products")
@vpn_required
@login_required
def admin_products():
    log_access("admin_products", "admin")
    return render_template_string("""
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Products - Chung's Market Admin</title>
    <style>""" + BASE_CSS + """</style>
</head>
<body style="background: var(--bg);">
    """ + ADMIN_NAVBAR + """
    <div class="container" style="padding-top: 2rem;">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 2rem;">
            <div>
                <h1>Products</h1>
                <p style="color: var(--text-light);">Manage your product catalog</p>
            </div>
            <a href="/admin/products/new" class="btn btn-primary">➕ Add Product</a>
        </div>

        <div class="card" style="padding: 0; overflow: hidden;">
            <div class="table-container" style="border: none;">
                <table>
                    <thead>
                        <tr><th>Product</th><th>Category</th><th>Price</th><th>Stock</th><th>Status</th><th>Actions</th></tr>
                    </thead>
                    <tbody>
                        {% for product in products %}
                        <tr>
                            <td>
                                <div style="display: flex; align-items: center; gap: 0.75rem;">
                                    <span style="font-size: 1.5rem;">{{ product.icon }}</span>
                                    <div>
                                        <div style="font-weight: 700;">{{ product.name }}</div>
                                        <div style="font-size: 0.75rem; color: var(--text-light);">{{ product.id }}</div>
                                    </div>
                                </div>
                            </td>
                            <td><span class="badge badge-outline">{{ product.category }}</span></td>
                            <td style="font-weight: 700;">{{ "{:,}".format(product.price) }} {{ product.currency }}</td>
                            <td>
                                {% if product.stock < 10 %}
                                <span style="color: var(--danger); font-weight: 700;">{{ product.stock }}</span>
                                {% else %}
                                <span style="font-weight: 600;">{{ product.stock }}</span>
                                {% endif %}
                            </td>
                            <td>
                                {% if product.status == 'active' %}
                                <span class="badge badge-success">Active</span>
                                {% else %}
                                <span class="badge badge-outline">Inactive</span>
                                {% endif %}
                            </td>
                            <td>
                                <div class="actions">
                                    <a href="/admin/products/edit/{{ product.id }}" class="btn btn-sm btn-outline">✏️ Edit</a>
                                    <a href="/admin/products/delete/{{ product.id }}" class="btn btn-sm btn-danger" onclick="return confirm('Delete this product?')">🗑️</a>
                                </div>
                            </td>
                        </tr>
                        {% endfor %}
                    </tbody>
                </table>
            </div>
        </div>
    </div>
</body>
</html>
""", products=PRODUCTS)

@app.route("/admin/products/new")
@vpn_required
@login_required
def admin_products_new():
    log_access("admin_products_new", "admin")
    return render_template_string("""
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Add Product - Chung's Market Admin</title>
    <style>""" + BASE_CSS + """</style>
</head>
<body style="background: var(--bg);">
    """ + ADMIN_NAVBAR + """
    <div class="container" style="max-width: 700px; padding-top: 2rem;">
        <div style="margin-bottom: 1.5rem;">
            <a href="/admin/products" class="nav-link" style="display: inline-flex; align-items: center; gap: 0.5rem;">← Back to Products</a>
        </div>
        <div class="card">
            <h1 style="margin-bottom: 0.5rem;">➕ Add New Product</h1>
            <p style="color: var(--text-light); margin-bottom: 1.5rem;">Create a new product listing</p>

            <form method="POST" action="/admin/products/create">
                <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 1rem;">
                    <div class="form-group">
                        <label class="form-label">Product Name</label>
                        <input type="text" name="name" class="form-input" placeholder="e.g. Wireless Mouse" required>
                    </div>
                    <div class="form-group">
                        <label class="form-label">Icon Emoji</label>
                        <input type="text" name="icon" class="form-input" placeholder="e.g. 🖱️" maxlength="2">
                    </div>
                </div>
                <div class="form-group">
                    <label class="form-label">Description</label>
                    <textarea name="description" class="form-textarea" placeholder="Product description..." required></textarea>
                </div>
                <div style="display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 1rem;">
                    <div class="form-group">
                        <label class="form-label">Price (XAF)</label>
                        <input type="number" name="price" class="form-input" placeholder="29900" required>
                    </div>
                    <div class="form-group">
                        <label class="form-label">Stock Quantity</label>
                        <input type="number" name="stock" class="form-input" placeholder="10" required>
                    </div>
                    <div class="form-group">
                        <label class="form-label">Category</label>
                        <select name="category" class="form-select" required>
                            <option value="Electronics">Electronics</option>
                            <option value="Accessories">Accessories</option>
                            <option value="Wearables">Wearables</option>
                            <option value="Audio">Audio</option>
                            <option value="Software">Software</option>
                        </select>
                    </div>
                </div>
                <div style="display: flex; gap: 1rem; margin-top: 1.5rem;">
                    <button type="submit" class="btn btn-primary">💾 Save Product</button>
                    <a href="/admin/products" class="btn btn-outline">Cancel</a>
                </div>
            </form>
        </div>
    </div>
</body>
</html>
""")

@app.route("/admin/products/create", methods=["POST"])
@vpn_required
@login_required
def admin_products_create():
    name = request.form.get("name", "")
    icon = request.form.get("icon", "📦")
    description = request.form.get("description", "")
    price = int(request.form.get("price", 0))
    stock = int(request.form.get("stock", 0))
    category = request.form.get("category", "General")

    new_product = {
        "id": f"prod-{uuid.uuid4().hex[:6]}",
        "name": name,
        "icon": icon,
        "description": description,
        "price": price,
        "currency": "XAF",
        "stock": stock,
        "category": category,
        "status": "active"
    }
    PRODUCTS.append(new_product)

    ACTIVITY_LOG.insert(0, {
        "time": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "user": session.get("username", "admin"),
        "action": "Product Added",
        "details": f"Added new product: {name}",
        "severity": "info"
    })

    log_access("admin_products_create", "admin")
    return redirect(url_for("admin_products"))

@app.route("/admin/products/edit/<product_id>")
@vpn_required
@login_required
def admin_products_edit(product_id):
    log_access("admin_products_edit", "admin")
    product = next((p for p in PRODUCTS if p["id"] == product_id), None)
    if not product:
        return "Product not found", 404
    return render_template_string("""
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Edit Product - Chung's Market Admin</title>
    <style>""" + BASE_CSS + """</style>
</head>
<body style="background: var(--bg);">
    """ + ADMIN_NAVBAR + """
    <div class="container" style="max-width: 700px; padding-top: 2rem;">
        <div style="margin-bottom: 1.5rem;">
            <a href="/admin/products" class="nav-link" style="display: inline-flex; align-items: center; gap: 0.5rem;">← Back to Products</a>
        </div>
        <div class="card">
            <h1 style="margin-bottom: 0.5rem;">✏️ Edit Product</h1>
            <p style="color: var(--text-light); margin-bottom: 1.5rem;">Update product details</p>

            <form method="POST" action="/admin/products/update/{{ product.id }}">
                <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 1rem;">
                    <div class="form-group">
                        <label class="form-label">Product Name</label>
                        <input type="text" name="name" class="form-input" value="{{ product.name }}" required>
                    </div>
                    <div class="form-group">
                        <label class="form-label">Icon Emoji</label>
                        <input type="text" name="icon" class="form-input" value="{{ product.icon }}" maxlength="2">
                    </div>
                </div>
                <div class="form-group">
                    <label class="form-label">Description</label>
                    <textarea name="description" class="form-textarea" required>{{ product.description }}</textarea>
                </div>
                <div style="display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 1rem;">
                    <div class="form-group">
                        <label class="form-label">Price (XAF)</label>
                        <input type="number" name="price" class="form-input" value="{{ product.price }}" required>
                    </div>
                    <div class="form-group">
                        <label class="form-label">Stock Quantity</label>
                        <input type="number" name="stock" class="form-input" value="{{ product.stock }}" required>
                    </div>
                    <div class="form-group">
                        <label class="form-label">Category</label>
                        <select name="category" class="form-select" required>
                            <option value="Electronics" {% if product.category == 'Electronics' %}selected{% endif %}>Electronics</option>
                            <option value="Accessories" {% if product.category == 'Accessories' %}selected{% endif %}>Accessories</option>
                            <option value="Wearables" {% if product.category == 'Wearables' %}selected{% endif %}>Wearables</option>
                            <option value="Audio" {% if product.category == 'Audio' %}selected{% endif %}>Audio</option>
                            <option value="Software" {% if product.category == 'Software' %}selected{% endif %}>Software</option>
                        </select>
                    </div>
                </div>
                <div class="form-group">
                    <label class="form-label">Status</label>
                    <select name="status" class="form-select">
                        <option value="active" {% if product.status == 'active' %}selected{% endif %}>Active</option>
                        <option value="inactive" {% if product.status == 'inactive' %}selected{% endif %}>Inactive</option>
                    </select>
                </div>
                <div style="display: flex; gap: 1rem; margin-top: 1.5rem;">
                    <button type="submit" class="btn btn-primary">💾 Update Product</button>
                    <a href="/admin/products" class="btn btn-outline">Cancel</a>
                </div>
            </form>
        </div>
    </div>
</body>
</html>
""", product=product)

@app.route("/admin/products/update/<product_id>", methods=["POST"])
@vpn_required
@login_required
def admin_products_update(product_id):
    product = next((p for p in PRODUCTS if p["id"] == product_id), None)
    if not product:
        return "Product not found", 404

    product["name"] = request.form.get("name", product["name"])
    product["icon"] = request.form.get("icon", product["icon"])
    product["description"] = request.form.get("description", product["description"])
    product["price"] = int(request.form.get("price", product["price"]))
    product["stock"] = int(request.form.get("stock", product["stock"]))
    product["category"] = request.form.get("category", product["category"])
    product["status"] = request.form.get("status", product["status"])

    ACTIVITY_LOG.insert(0, {
        "time": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "user": session.get("username", "admin"),
        "action": "Product Updated",
        "details": f"Updated product: {product['name']}",
        "severity": "info"
    })

    log_access("admin_products_update", "admin")
    return redirect(url_for("admin_products"))

@app.route("/admin/products/delete/<product_id>")
@vpn_required
@login_required
def admin_products_delete(product_id):
    product = next((p for p in PRODUCTS if p["id"] == product_id), None)
    if product:
        product["status"] = "inactive"
        ACTIVITY_LOG.insert(0, {
            "time": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "user": session.get("username", "admin"),
            "action": "Product Deleted",
            "details": f"Deactivated product: {product['name']}",
            "severity": "warning"
        })
    log_access("admin_products_delete", "admin")
    return redirect(url_for("admin_products"))


# ============ ORDERS MANAGEMENT ============

@app.route("/admin/orders")
@vpn_required
@login_required
def admin_orders():
    log_access("admin_orders", "admin")
    status_filter = request.args.get('status', 'all')

    if status_filter != 'all':
        filtered_orders = [o for o in ORDERS if o["status"] == status_filter]
    else:
        filtered_orders = ORDERS

    return render_template_string("""
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Orders - Chung's Market Admin</title>
    <style>""" + BASE_CSS + """</style>
</head>
<body style="background: var(--bg);">
    """ + ADMIN_NAVBAR + """
    <div class="container" style="padding-top: 2rem;">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 2rem;">
            <div>
                <h1>📦 Orders</h1>
                <p style="color: var(--text-light);">Manage customer orders and payments</p>
            </div>
            <div style="display: flex; gap: 0.5rem;">
                <a href="/admin/orders?status=all" class="btn btn-sm {% if status_filter == 'all' %}btn-primary{% else %}btn-outline{% endif %}">All</a>
                <a href="/admin/orders?status=pending" class="btn btn-sm {% if status_filter == 'pending' %}btn-warning{% else %}btn-outline{% endif %}">Pending</a>
                <a href="/admin/orders?status=processing" class="btn btn-sm {% if status_filter == 'processing' %}btn-info{% else %}btn-outline{% endif %}">Processing</a>
                <a href="/admin/orders?status=completed" class="btn btn-sm {% if status_filter == 'completed' %}btn-success{% else %}btn-outline{% endif %}">Completed</a>
            </div>
        </div>

        <div class="grid" style="grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); margin-bottom: 2rem;">
            <div class="stat-card">
                <div class="stat-value">{{ orders|length }}</div>
                <div class="stat-label">{{ status_filter|title }} Orders</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{{ "{:,}".format(orders|sum(attribute='total')) }} XAF</div>
                <div class="stat-label">Total Value</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{{ orders|selectattr('payment_method', 'equalto', 'MTN MoMo')|list|length }}</div>
                <div class="stat-label">MTN MoMo Orders</div>
            </div>
        </div>

        <div class="card" style="padding: 0; overflow: hidden;">
            <div class="table-container" style="border: none;">
                <table>
                    <thead>
                        <tr>
                            <th>Order ID</th>
                            <th>Customer</th>
                            <th>Items</th>
                            <th>Total</th>
                            <th>Payment</th>
                            <th>Status</th>
                            <th>Date</th>
                            <th>Actions</th>
                        </tr>
                    </thead>
                    <tbody>
                        {% for order in orders %}
                        <tr>
                            <td><strong>{{ order.id }}</strong></td>
                            <td>
                                <div>{{ order.customer }}</div>
                                <div style="font-size: 0.75rem; color: var(--text-light);">{{ order.phone }}</div>
                            </td>
                            <td>
                                {% for item in order.items %}
                                <div style="font-size: 0.875rem;">{{ item.qty }}x {{ item.name }}</div>
                                {% endfor %}
                            </td>
                            <td style="font-weight: 700;">{{ "{:,}".format(order.total) }} XAF</td>
                            <td>
                                {% if order.payment_method == 'MTN MoMo' %}
                                <span class="momo-badge">📱 MTN MoMo</span>
                                {% elif order.payment_method == 'Orange Money' %}
                                <span class="badge badge-warning">🍊 Orange</span>
                                {% elif order.payment_method == 'Card' %}
                                <span class="badge badge-info">💳 Card</span>
                                {% else %}
                                <span class="badge badge-outline">💵 Cash</span>
                                {% endif %}
                            </td>
                            <td>
                                {% if order.status == 'pending' %}
                                <span class="badge badge-warning">⏳ Pending</span>
                                {% elif order.status == 'processing' %}
                                <span class="badge badge-info">📦 Processing</span>
                                {% elif order.status == 'completed' %}
                                <span class="badge badge-success">✅ Completed</span>
                                {% else %}
                                <span class="badge badge-outline">❌ Cancelled</span>
                                {% endif %}
                            </td>
                            <td style="font-size: 0.875rem; color: var(--text-light);">{{ order.date }}</td>
                            <td>
                                <div class="actions">
                                    <a href="/admin/orders/view/{{ order.id }}" class="btn btn-sm btn-outline">👁️ View</a>
                                    {% if order.status == 'pending' %}
                                    <a href="/admin/orders/status/{{ order.id }}?status=processing" class="btn btn-sm btn-info">Process</a>
                                    {% elif order.status == 'processing' %}
                                    <a href="/admin/orders/status/{{ order.id }}?status=completed" class="btn btn-sm btn-success">Complete</a>
                                    {% endif %}
                                </div>
                            </td>
                        </tr>
                        {% endfor %}
                    </tbody>
                </table>
            </div>
        </div>
    </div>
</body>
</html>
""", orders=filtered_orders, status_filter=status_filter)

@app.route("/admin/orders/view/<order_id>")
@vpn_required
@login_required
def admin_order_view(order_id):
    log_access("admin_order_view", "admin")
    order = next((o for o in ORDERS if o["id"] == order_id), None)
    if not order:
        return "Order not found", 404

    return render_template_string("""
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Order {{ order.id }} - Chung's Market Admin</title>
    <style>""" + BASE_CSS + """</style>
</head>
<body style="background: var(--bg);">
    """ + ADMIN_NAVBAR + """
    <div class="container" style="max-width: 800px; padding-top: 2rem;">
        <div style="margin-bottom: 1.5rem;">
            <a href="/admin/orders" class="nav-link" style="display: inline-flex; align-items: center; gap: 0.5rem;">← Back to Orders</a>
        </div>

        <div class="card">
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 1.5rem;">
                <div>
                    <h1 style="margin-bottom: 0.25rem;">📦 Order {{ order.id }}</h1>
                    <p style="color: var(--text-light);">Placed on {{ order.date }}</p>
                </div>
                {% if order.status == 'pending' %}
                <span class="badge badge-warning" style="font-size: 1rem; padding: 0.5rem 1rem;">⏳ Pending</span>
                {% elif order.status == 'processing' %}
                <span class="badge badge-info" style="font-size: 1rem; padding: 0.5rem 1rem;">📦 Processing</span>
                {% elif order.status == 'completed' %}
                <span class="badge badge-success" style="font-size: 1rem; padding: 0.5rem 1rem;">✅ Completed</span>
                {% endif %}
            </div>

            <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 1.5rem; margin-bottom: 1.5rem;">
                <div style="background: #f8fafc; border-radius: 12px; padding: 1.5rem;">
                    <h3 style="margin-bottom: 1rem; font-size: 1rem; color: var(--text-light);">👤 Customer Details</h3>
                    <p style="margin-bottom: 0.5rem;"><strong>Name:</strong> {{ order.customer }}</p>
                    <p style="margin-bottom: 0.5rem;"><strong>Email:</strong> {{ order.email }}</p>
                    <p style="margin-bottom: 0.5rem;"><strong>Phone:</strong> {{ order.phone }}</p>
                    <p><strong>Address:</strong> {{ order.address }}</p>
                </div>
                <div style="background: #f8fafc; border-radius: 12px; padding: 1.5rem;">
                    <h3 style="margin-bottom: 1rem; font-size: 1rem; color: var(--text-light);">💳 Payment Information</h3>
                    <p style="margin-bottom: 0.5rem;">
                        <strong>Method:</strong> 
                        {% if order.payment_method == 'MTN MoMo' %}
                        <span class="momo-badge">📱 MTN MoMo</span>
                        {% elif order.payment_method == 'Orange Money' %}
                        <span class="badge badge-warning">🍊 Orange Money</span>
                        {% elif order.payment_method == 'Card' %}
                        <span class="badge badge-info">💳 Card</span>
                        {% else %}
                        <span class="badge badge-outline">💵 Cash on Delivery</span>
                        {% endif %}
                    </p>
                    <p style="margin-bottom: 0.5rem;"><strong>Transaction ID:</strong> TXN-{{ order.id.replace('ORD-', '') }}-{{ order.date.replace('-', '').replace(':', '').replace(' ', '')[:8] }}</p>
                    <p><strong>Status:</strong> 
                        {% if order.status == 'completed' %}
                        <span style="color: var(--success); font-weight: 700;">✅ Paid</span>
                        {% else %}
                        <span style="color: var(--warning); font-weight: 700;">⏳ Awaiting Payment</span>
                        {% endif %}
                    </p>
                </div>
            </div>

            <h3 style="margin-bottom: 1rem;">🛒 Order Items</h3>
            <div class="table-container" style="margin-bottom: 1.5rem;">
                <table>
                    <thead>
                        <tr><th>Product</th><th>Qty</th><th>Unit Price</th><th>Subtotal</th></tr>
                    </thead>
                    <tbody>
                        {% for item in order.items %}
                        <tr>
                            <td><strong>{{ item.name }}</strong></td>
                            <td>{{ item.qty }}</td>
                            <td>{{ "{:,}".format(item.price) }} XAF</td>
                            <td style="font-weight: 700;">{{ "{:,}".format(item.price * item.qty) }} XAF</td>
                        </tr>
                        {% endfor %}
                    </tbody>
                </table>
            </div>

            <div style="border-top: 2px solid var(--border); padding-top: 1.5rem;">
                <div style="display: flex; justify-content: space-between; margin-bottom: 0.5rem;">
                    <span>Subtotal</span>
                    <span style="font-weight: 600;">{{ "{:,}".format(order.total) }} XAF</span>
                </div>
                <div style="display: flex; justify-content: space-between; margin-bottom: 0.5rem;">
                    <span>Delivery</span>
                    <span style="font-weight: 600;">1,500 XAF</span>
                </div>
                <div style="display: flex; justify-content: space-between; font-size: 1.25rem; font-weight: 800; color: var(--primary); margin-top: 1rem; padding-top: 1rem; border-top: 2px solid var(--border);">
                    <span>Total</span>
                    <span>{{ "{:,}".format(order.total + 1500) }} XAF</span>
                </div>
            </div>

            <div style="display: flex; gap: 1rem; margin-top: 1.5rem;">
                {% if order.status == 'pending' %}
                <a href="/admin/orders/status/{{ order.id }}?status=processing" class="btn btn-info">📦 Mark as Processing</a>
                {% elif order.status == 'processing' %}
                <a href="/admin/orders/status/{{ order.id }}?status=completed" class="btn btn-success">✅ Mark as Completed</a>
                {% endif %}
                <a href="/admin/orders" class="btn btn-outline">← Back to Orders</a>
            </div>
        </div>
    </div>
</body>
</html>
""", order=order)

@app.route("/admin/orders/status/<order_id>")
@vpn_required
@login_required
def admin_order_status(order_id):
    order = next((o for o in ORDERS if o["id"] == order_id), None)
    if order:
        new_status = request.args.get('status', order["status"])
        old_status = order["status"]
        order["status"] = new_status

        ACTIVITY_LOG.insert(0, {
            "time": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "user": session.get("username", "admin"),
            "action": "Order Status Changed",
            "details": f"Order {order_id}: {old_status} → {new_status}",
            "severity": "info"
        })

    log_access("admin_order_status", "admin")
    return redirect(url_for("admin_orders"))

# ============ USERS MANAGEMENT ============

@app.route("/admin/users")
@vpn_required
@login_required
def admin_users():
    log_access("admin_users", "admin")
    return render_template_string("""
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Users - Chung's Market Admin</title>
    <style>""" + BASE_CSS + """</style>
</head>
<body style="background: var(--bg);">
    """ + ADMIN_NAVBAR + """
    <div class="container" style="padding-top: 2rem;">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 2rem;">
            <div>
                <h1>👥 Users</h1>
                <p style="color: var(--text-light);">Manage admin users and their access</p>
            </div>
            <a href="/admin/users/new" class="btn btn-primary">➕ Add User</a>
        </div>

        <div class="card" style="padding: 0; overflow: hidden;">
            <div class="table-container" style="border: none;">
                <table>
                    <thead>
                        <tr><th>User</th><th>Role</th><th>Status</th><th>Last Login</th><th>VPN IP</th><th>Actions</th></tr>
                    </thead>
                    <tbody>
                        {% for user in users %}
                        <tr>
                            <td>
                                <div style="display: flex; align-items: center; gap: 0.75rem;">
                                    <div style="width: 40px; height: 40px; border-radius: 50%; background: linear-gradient(135deg, var(--primary), var(--secondary)); display: flex; align-items: center; justify-content: center; color: white; font-weight: 700;">{{ user.username[0]|upper }}</div>
                                    <div>
                                        <div style="font-weight: 700;">{{ user.username }}</div>
                                        <div style="font-size: 0.75rem; color: var(--text-light);">{{ user.id }}</div>
                                    </div>
                                </div>
                            </td>
                            <td><span class="badge badge-outline">{{ user.role }}</span></td>
                            <td>
                                {% if user.status == 'active' %}
                                <span class="badge badge-success">● Active</span>
                                {% else %}
                                <span class="badge badge-outline">○ Inactive</span>
                                {% endif %}
                            </td>
                            <td style="font-size: 0.875rem; color: var(--text-light);">{{ user.last_login }}</td>
                            <td><code style="background: #f1f5f9; padding: 0.25rem 0.5rem; border-radius: 6px; font-size: 0.875rem;">{{ user.vpn_ip }}</code></td>
                            <td>
                                <div class="actions">
                                    <a href="/admin/users/toggle/{{ user.id }}" class="btn btn-sm {% if user.status == 'active' %}btn-danger{% else %}btn-success{% endif %}">
                                        {% if user.status == 'active' %}Deactivate{% else %}Activate{% endif %}
                                    </a>
                                </div>
                            </td>
                        </tr>
                        {% endfor %}
                    </tbody>
                </table>
            </div>
        </div>
    </div>
</body>
</html>
""", users=USERS)

@app.route("/admin/users/toggle/<user_id>")
@vpn_required
@login_required
def admin_users_toggle(user_id):
    user = next((u for u in USERS if u["id"] == user_id), None)
    if user:
        user["status"] = "inactive" if user["status"] == "active" else "active"
        ACTIVITY_LOG.insert(0, {
            "time": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "user": session.get("username", "admin"),
            "action": "User Status Changed",
            "details": f"User {user['username']} is now {user['status']}",
            "severity": "warning"
        })
    log_access("admin_users_toggle", "admin")
    return redirect(url_for("admin_users"))

@app.route("/admin/users/new")
@vpn_required
@login_required
def admin_users_new():
    log_access("admin_users_new", "admin")
    return render_template_string("""
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Add User - Chung's Market Admin</title>
    <style>""" + BASE_CSS + """</style>
</head>
<body style="background: var(--bg);">
    """ + ADMIN_NAVBAR + """
    <div class="container" style="max-width: 600px; padding-top: 2rem;">
        <div style="margin-bottom: 1.5rem;">
            <a href="/admin/users" class="nav-link" style="display: inline-flex; align-items: center; gap: 0.5rem;">← Back to Users</a>
        </div>
        <div class="card">
            <h1 style="margin-bottom: 0.5rem;">➕ Add New User</h1>
            <p style="color: var(--text-light); margin-bottom: 1.5rem;">Create a new admin user account</p>

            <form method="POST" action="/admin/users/create">
                <div class="form-group">
                    <label class="form-label">Username</label>
                    <input type="text" name="username" class="form-input" placeholder="e.g. manager2" required>
                </div>
                <div class="form-group">
                    <label class="form-label">Role</label>
                    <select name="role" class="form-select" required>
                        <option value="Super Admin">Super Admin</option>
                        <option value="Store Manager">Store Manager</option>
                        <option value="Support Agent">Support Agent</option>
                    </select>
                </div>
                <div class="form-group">
                    <label class="form-label">VPN IP Address</label>
                    <input type="text" name="vpn_ip" class="form-input" placeholder="10.8.0.x" pattern="10\.8\.0\.[0-9]+" required>
                </div>
                <div style="display: flex; gap: 1rem; margin-top: 1.5rem;">
                    <button type="submit" class="btn btn-primary">💾 Create User</button>
                    <a href="/admin/users" class="btn btn-outline">Cancel</a>
                </div>
            </form>
        </div>
    </div>
</body>
</html>
""")

@app.route("/admin/users/create", methods=["POST"])
@vpn_required
@login_required
def admin_users_create():
    username = request.form.get("username", "")
    role = request.form.get("role", "Support Agent")
    vpn_ip = request.form.get("vpn_ip", "10.8.0.10")

    new_user = {
        "id": f"usr-{uuid.uuid4().hex[:6]}",
        "username": username,
        "role": role,
        "status": "active",
        "last_login": "Never",
        "vpn_ip": vpn_ip
    }
    USERS.append(new_user)

    ACTIVITY_LOG.insert(0, {
        "time": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "user": session.get("username", "admin"),
        "action": "User Created",
        "details": f"Created user: {username} ({role})",
        "severity": "info"
    })

    log_access("admin_users_create", "admin")
    return redirect(url_for("admin_users"))


# ============ LOGS ============

@app.route("/admin/logs")
@vpn_required
@login_required
def admin_logs():
    log_access("admin_logs", "admin")

    try:
        with open(LOG_FILE, 'r') as f:
            logs = f.read()
    except OSError as e:
        logs = f"Error reading logs: {e}"

    safe_logs = html.escape(logs)

    return render_template_string("""
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Access Logs - Chung's Market Admin</title>
    <style>""" + BASE_CSS + """</style>
</head>
<body style="background: var(--bg);">
    """ + ADMIN_NAVBAR + """
    <div class="container" style="padding-top: 2rem;">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 2rem;">
            <div>
                <h1>📊 Access Logs</h1>
                <p style="color: var(--text-light);">Real-time audit trail of all system access</p>
            </div>
            <span class="badge badge-success">Live</span>
        </div>

        <div class="card" style="padding: 0; overflow: hidden;">
            <div style="padding: 1rem 1.5rem; background: #f1f5f9; border-bottom: 1px solid var(--border);">
                <span style="font-weight: 600; color: var(--text-light);">📁 {{ log_file }}</span>
            </div>
            <div class="log-container" style="border-radius: 0; margin: 0;">
                <pre>{{ logs }}</pre>
            </div>
        </div>
    </div>
</body>
</html>
""", logs=safe_logs, log_file=LOG_FILE)

@app.route("/admin/logout")
@vpn_required
def admin_logout():
    session.clear()
    return redirect(url_for("home"))

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)

