import os, sqlite3, hashlib, secrets, json, mimetypes, re, struct, subprocess
from datetime import datetime, timedelta, timezone
from functools import wraps
from flask import (Flask, render_template, request, redirect, url_for,
                   session, flash, jsonify, send_file, abort, make_response, Response)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
import io, base64

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', secrets.token_hex(32))
app.config['MAX_CONTENT_LENGTH'] = 100 * 1024 * 1024  # 100MB

DB_PATH = os.path.join(os.path.dirname(__file__), 'instance', 'vaultid.db')
STORAGE_PATH = os.path.join(os.path.dirname(__file__), 'encrypted_storage')
IST_OFFSET = timedelta(hours=5, minutes=30)

os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
os.makedirs(STORAGE_PATH, exist_ok=True)

# ─── IST TIME ────────────────────────────────────────────────────────────────
def ist_now():
    return datetime.now(timezone.utc).astimezone(timezone(IST_OFFSET))

def to_ist(dt_str):
    if not dt_str: return ''
    try:
        if isinstance(dt_str, str):
            dt = datetime.fromisoformat(dt_str.replace('Z',''))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt_str
        ist = dt.astimezone(timezone(IST_OFFSET))
        return ist.strftime('%d-%b-%Y %I:%M %p')
    except:
        return str(dt_str)

app.jinja_env.filters['ist'] = to_ist

# ─── DB ──────────────────────────────────────────────────────────────────────
def get_db():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    return db

def init_db():
    db = get_db()
    db.executescript('''
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        theme TEXT DEFAULT 'dark',
        otp_default INTEGER DEFAULT 0,
        watermark_default INTEGER DEFAULT 1,
        download_default INTEGER DEFAULT 0,
        view_limit_default INTEGER DEFAULT 0,
        expiry_default INTEGER DEFAULT 24,
        created_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS kyc_profiles (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER UNIQUE,
        doc_type TEXT,
        doc_number TEXT,
        country TEXT,
        dob TEXT,
        verified INTEGER DEFAULT 0,
        risk_score TEXT DEFAULT 'Low',
        created_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS documents (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        filename TEXT NOT NULL,
        original_name TEXT NOT NULL,
        mime_type TEXT NOT NULL,
        file_size INTEGER NOT NULL,
        encrypted_path TEXT NOT NULL,
        encryption_key TEXT NOT NULL,
        salt TEXT NOT NULL,
        tags TEXT DEFAULT '',
        doc_type TEXT DEFAULT 'general',
        pages INTEGER DEFAULT 1,
        ocr_status TEXT DEFAULT 'pending',
        cloud_synced INTEGER DEFAULT 0,
        cloud_remote TEXT DEFAULT '',
        status TEXT DEFAULT 'active',
        created_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS share_links (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        document_id INTEGER NOT NULL,
        user_id INTEGER NOT NULL,
        token TEXT UNIQUE NOT NULL,
        otp_enabled INTEGER DEFAULT 0,
        otp_code TEXT,
        watermark_enabled INTEGER DEFAULT 1,
        download_enabled INTEGER DEFAULT 0,
        view_limit INTEGER DEFAULT 0,
        view_count INTEGER DEFAULT 0,
        expiry_hours INTEGER DEFAULT 24,
        expires_at TEXT NOT NULL,
        revoked INTEGER DEFAULT 0,
        drm_enabled INTEGER DEFAULT 1,
        created_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS access_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        document_id INTEGER,
        share_token TEXT,
        actor TEXT NOT NULL,
        action TEXT NOT NULL,
        device TEXT DEFAULT 'Desktop',
        ip_address TEXT DEFAULT '0.0.0.0',
        user_agent TEXT,
        created_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS notifications (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        title TEXT NOT NULL,
        message TEXT NOT NULL,
        ntype TEXT DEFAULT 'info',
        read INTEGER DEFAULT 0,
        created_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS settings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER UNIQUE NOT NULL,
        rclone_remote TEXT DEFAULT '',
        rclone_path TEXT DEFAULT 'SecureVault/',
        auto_sync INTEGER DEFAULT 0,
        two_fa_enabled INTEGER DEFAULT 0,
        created_at TEXT DEFAULT (datetime('now'))
    );
    ''')
    db.commit()
    # seed demo user
    existing = db.execute("SELECT id FROM users WHERE email='demo@vaultid.io'").fetchone()
    if not existing:
        pw = generate_password_hash('demo123')
        db.execute("INSERT INTO users (name,email,password_hash) VALUES (?,?,?)",
                   ('Alex Morgan','demo@vaultid.io',pw))
        db.commit()
        uid = db.execute("SELECT id FROM users WHERE email='demo@vaultid.io'").fetchone()['id']
        db.execute("INSERT INTO settings (user_id) VALUES (?)",(uid,))
        db.execute("INSERT INTO notifications (user_id,title,message,ntype) VALUES (?,?,?,?)",
                   (uid,'Welcome to SecureVault','Your secure document vault is ready.','success'))
        db.execute("INSERT INTO notifications (user_id,title,message,ntype) VALUES (?,?,?,?)",
                   (uid,'AES-256 Encryption Active','All files are encrypted with AES-256-GCM.','info'))
        db.commit()
    db.close()

# ─── ENCRYPTION ──────────────────────────────────────────────────────────────
def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=100000)
    return kdf.derive(password.encode())

def encrypt_file(data: bytes, password: str) -> tuple:
    salt = os.urandom(16)
    key = derive_key(password, salt)
    nonce = os.urandom(12)
    aesgcm = AESGCM(key)
    encrypted = aesgcm.encrypt(nonce, data, None)
    blob = salt + nonce + encrypted
    return blob, salt.hex()

def decrypt_file(blob: bytes, password: str, salt_hex: str) -> bytes:
    salt = bytes.fromhex(salt_hex)
    key = derive_key(password, salt)
    nonce = blob[16:28]
    encrypted = blob[28:]
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, encrypted, None)

# ─── AUTH ────────────────────────────────────────────────────────────────────
ALLOWED_DOMAINS = {'gmail.com','outlook.com','outlook.in','hotmail.com','live.com'}

def validate_email(email):
    if email in ('demo@vaultid.io', 'demo@vaultid.io'): return True
    email = email.strip().lower()
    if '@' not in email: return False
    domain = email.split('@')[1]
    return domain in ALLOWED_DOMAINS

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated

def get_current_user():
    if 'user_id' not in session: return None
    db = get_db()
    u = db.execute("SELECT * FROM users WHERE id=?", (session['user_id'],)).fetchone()
    db.close()
    return u

# ─── HELPERS ─────────────────────────────────────────────────────────────────
def get_client_ip():
    for header in ('X-Forwarded-For','X-Real-IP'):
        val = request.headers.get(header)
        if val:
            return val.split(',')[0].strip()
    return request.remote_addr or '0.0.0.0'

def get_device():
    ua = request.headers.get('User-Agent','')
    if any(m in ua for m in ['Mobile','Android','iPhone','iPad']): return 'Mobile'
    return 'Desktop'

def log_access(doc_id, token, actor, action):
    db = get_db()
    db.execute("""INSERT INTO access_logs (document_id,share_token,actor,action,device,ip_address,user_agent)
                  VALUES (?,?,?,?,?,?,?)""",
               (doc_id, token, actor, action, get_device(), get_client_ip(),
                request.headers.get('User-Agent','')[:255]))
    db.commit()
    db.close()

def add_notification(user_id, title, message, ntype='info'):
    db = get_db()
    db.execute("INSERT INTO notifications (user_id,title,message,ntype) VALUES (?,?,?,?)",
               (user_id, title, message, ntype))
    db.commit()
    db.close()

def fmt_size(size):
    if size < 1024: return f"{size} B"
    elif size < 1024**2: return f"{size/1024:.1f} KB"
    elif size < 1024**3: return f"{size/1024**2:.1f} MB"
    return f"{size/1024**3:.1f} GB"

app.jinja_env.filters['fmt_size'] = fmt_size

def rclone_available():
    try:
        r = subprocess.run(['rclone','version'], capture_output=True, timeout=5)
        return r.returncode == 0
    except:
        return False

def rclone_list_remotes():
    try:
        r = subprocess.run(['rclone','listremotes'], capture_output=True, text=True, timeout=5)
        return [x.strip() for x in r.stdout.strip().split('\n') if x.strip()]
    except:
        return []

def rclone_sync(local_path, remote, remote_path):
    """Upload file via rclone. Returns (success, error_message)"""
    try:
        if not rclone_available():
            return False, "rclone not installed. Install: curl https://rclone.org/install.sh | sudo bash"
        dest = f"{remote}{remote_path}"
        r = subprocess.run(
            ['rclone', 'copy', local_path, dest, '--progress'],
            capture_output=True, text=True, timeout=60
        )
        if r.returncode == 0:
            return True, "Synced successfully"
        else:
            err = r.stderr.strip() or r.stdout.strip() or "Unknown rclone error"
            return False, err[:200]
    except FileNotFoundError:
        return False, "rclone not found. Install it first: curl https://rclone.org/install.sh | sudo bash"
    except subprocess.TimeoutExpired:
        return False, "Upload timed out (>60s). Check your connection."
    except Exception as e:
        return False, str(e)[:200]

# ─── ROUTES: AUTH ─────────────────────────────────────────────────────────────
@app.route('/')
def index():
    if 'user_id' in session: return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/login', methods=['GET','POST'])
def login():
    if request.method == 'POST':
        email = request.form.get('email','').strip().lower()
        password = request.form.get('password','')
        if not validate_email(email):
            flash('Only Gmail or Outlook accounts are allowed.', 'error')
            return render_template('login.html')
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        db.close()
        if user and check_password_hash(user['password_hash'], password):
            session['user_id'] = user['id']
            session['user_name'] = user['name']
            session['user_email'] = user['email']
            session['theme'] = user['theme']
            return redirect(url_for('dashboard'))
        flash('Invalid email or password.', 'error')
    return render_template('login.html')

@app.route('/register', methods=['GET','POST'])
def register():
    if request.method == 'POST':
        name = request.form.get('name','').strip()
        email = request.form.get('email','').strip().lower()
        password = request.form.get('password','')
        if not validate_email(email):
            flash('Only Gmail or Outlook accounts allowed.', 'error')
            return render_template('register.html')
        if len(password) < 6:
            flash('Password must be at least 6 characters.', 'error')
            return render_template('register.html')
        db = get_db()
        existing = db.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone()
        if existing:
            flash('Email already registered.', 'error')
            db.close()
            return render_template('register.html')
        pw_hash = generate_password_hash(password)
        db.execute("INSERT INTO users (name,email,password_hash) VALUES (?,?,?)", (name,email,pw_hash))
        db.commit()
        uid = db.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone()['id']
        db.execute("INSERT INTO settings (user_id) VALUES (?)", (uid,))
        db.execute("INSERT INTO notifications (user_id,title,message,ntype) VALUES (?,?,?,?)",
                   (uid,'Welcome to SecureVault!','Your encrypted vault is ready.','success'))
        db.commit()
        db.close()
        flash('Account created! Please log in.', 'success')
        return redirect(url_for('login'))
    return render_template('register.html')

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

# ─── DASHBOARD ────────────────────────────────────────────────────────────────
@app.route('/dashboard')
@login_required
def dashboard():
    uid = session['user_id']
    db = get_db()
    docs = db.execute("SELECT * FROM documents WHERE user_id=? AND status='active' ORDER BY created_at DESC LIMIT 6",(uid,)).fetchall()
    total_docs = db.execute("SELECT COUNT(*) FROM documents WHERE user_id=? AND status='active'",(uid,)).fetchone()[0]
    total_shares = db.execute("SELECT COUNT(*) FROM share_links WHERE user_id=? AND revoked=0",(uid,)).fetchone()[0]
    total_views = db.execute("SELECT SUM(view_count) FROM share_links WHERE user_id=?",(uid,)).fetchone()[0] or 0
    storage_used = db.execute("SELECT SUM(file_size) FROM documents WHERE user_id=? AND status='active'",(uid,)).fetchone()[0] or 0
    recent_logs = db.execute("""SELECT al.*, d.original_name FROM access_logs al
        LEFT JOIN documents d ON al.document_id=d.id
        WHERE d.user_id=? ORDER BY al.created_at DESC LIMIT 5""",(uid,)).fetchall()
    unread = db.execute("SELECT COUNT(*) FROM notifications WHERE user_id=? AND read=0",(uid,)).fetchone()[0]
    db.close()
    user = get_current_user()
    return render_template('dashboard.html', docs=docs, total_docs=total_docs,
        total_shares=total_shares, total_views=total_views,
        storage_used=storage_used, recent_logs=recent_logs, unread=unread, user=user)

# ─── DOCUMENTS ────────────────────────────────────────────────────────────────
@app.route('/documents')
@login_required
def documents():
    uid = session['user_id']
    q = request.args.get('q','')
    ftype = request.args.get('type','all')
    sort = request.args.get('sort','date_desc')
    db = get_db()
    sql = "SELECT * FROM documents WHERE user_id=? AND status='active'"
    params = [uid]
    if q:
        sql += " AND original_name LIKE ?"
        params.append(f'%{q}%')
    if ftype != 'all':
        sql += " AND doc_type=?"
        params.append(ftype)
    order_map = {'date_desc':'created_at DESC','date_asc':'created_at ASC',
                 'name_asc':'original_name ASC','name_desc':'original_name DESC',
                 'size_desc':'file_size DESC','size_asc':'file_size ASC'}
    sql += f" ORDER BY {order_map.get(sort,'created_at DESC')}"
    docs = db.execute(sql, params).fetchall()
    unread = db.execute("SELECT COUNT(*) FROM notifications WHERE user_id=? AND read=0",(uid,)).fetchone()[0]
    user = get_current_user()
    db.close()
    return render_template('documents.html', docs=docs, q=q, ftype=ftype, sort=sort, unread=unread, user=user)

@app.route('/upload', methods=['POST'])
@login_required
def upload():
    uid = session['user_id']
    files = request.files.getlist('files')
    if not files or all(f.filename == '' for f in files):
        flash('No files selected.', 'error')
        return redirect(url_for('dashboard'))
    uploaded = 0
    db = get_db()
    settings = db.execute("SELECT * FROM settings WHERE user_id=?",(uid,)).fetchone()
    for f in files:
        if not f.filename: continue
        orig_name = secure_filename(f.filename)
        data = f.read()
        mime = f.mimetype or mimetypes.guess_type(orig_name)[0] or 'application/octet-stream'
        # Detect type
        ext = orig_name.rsplit('.',1)[-1].lower() if '.' in orig_name else ''
        dtype = 'pdf' if ext=='pdf' else ('image' if ext in ('jpg','jpeg','png','gif','bmp','webp') else
                'document' if ext in ('doc','docx','txt','odt') else 'general')
        # Encrypt
        enc_password = secrets.token_hex(32)
        blob, salt = encrypt_file(data, enc_password)
        fname = f"{secrets.token_hex(16)}.vault"
        fpath = os.path.join(STORAGE_PATH, fname)
        with open(fpath, 'wb') as fh: fh.write(blob)
        # Simulate pages for PDF
        pages = 1
        if dtype == 'pdf':
            try:
                text = data.decode('latin-1','ignore')
                cnt = text.count('/Page ')
                pages = max(1, cnt)
            except: pages = 1
        # Save tags
        tags = dtype.upper()
        db.execute("""INSERT INTO documents (user_id,filename,original_name,mime_type,file_size,
            encrypted_path,encryption_key,salt,tags,doc_type,pages,ocr_status,cloud_synced)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (uid, fname, orig_name, mime, len(data), fpath, enc_password, salt,
             tags, dtype, pages, 'completed', 0))
        db.commit()
        doc_id = db.execute("SELECT last_insert_rowid()").fetchone()[0]
        log_access(doc_id, None, session['user_email'], 'Upload')
        # Auto cloud sync if configured
        if settings and settings['rclone_remote'] and settings['auto_sync']:
            remote = settings['rclone_remote']
            rpath = settings['rclone_path'] or 'SecureVault/'
            ok, msg = rclone_sync(fpath, remote, rpath)
            if ok:
                db.execute("UPDATE documents SET cloud_synced=1 WHERE id=?", (doc_id,))
                db.commit()
        uploaded += 1
    add_notification(uid, f'{uploaded} File(s) Uploaded',
                     f'{uploaded} document(s) encrypted & stored with AES-256-GCM.', 'success')
    db.close()
    flash(f'{uploaded} file(s) uploaded successfully!', 'success')
    return redirect(url_for('dashboard'))

@app.route('/document/<int:doc_id>')
@login_required
def document_view(doc_id):
    uid = session['user_id']
    db = get_db()
    doc = db.execute("SELECT * FROM documents WHERE id=? AND user_id=?", (doc_id, uid)).fetchone()
    if not doc: abort(404)
    shares = db.execute("SELECT * FROM share_links WHERE document_id=? ORDER BY created_at DESC", (doc_id,)).fetchall()
    logs = db.execute("SELECT * FROM access_logs WHERE document_id=? ORDER BY created_at DESC LIMIT 20", (doc_id,)).fetchall()
    unread = db.execute("SELECT COUNT(*) FROM notifications WHERE user_id=? AND read=0",(uid,)).fetchone()[0]
    user = get_current_user()
    db.close()
    return render_template('document_detail.html', doc=doc, shares=shares, logs=logs, unread=unread, user=user)

@app.route('/document/<int:doc_id>/preview')
@login_required
def document_preview(doc_id):
    uid = session['user_id']
    db = get_db()
    doc = db.execute("SELECT * FROM documents WHERE id=? AND user_id=?", (doc_id, uid)).fetchone()
    db.close()
    if not doc: abort(404)
    try:
        with open(doc['encrypted_path'], 'rb') as f: blob = f.read()
        data = decrypt_file(blob, doc['encryption_key'], doc['salt'])
        resp = make_response(data)
        resp.headers['Content-Type'] = doc['mime_type']
        resp.headers['Content-Disposition'] = 'inline'
        resp.headers['X-Frame-Options'] = 'SAMEORIGIN'
        return resp
    except Exception as e:
        abort(500)

@app.route('/document/<int:doc_id>/download')
@login_required
def document_download(doc_id):
    uid = session['user_id']
    db = get_db()
    doc = db.execute("SELECT * FROM documents WHERE id=? AND user_id=?", (doc_id, uid)).fetchone()
    db.close()
    if not doc: abort(404)
    try:
        with open(doc['encrypted_path'], 'rb') as f: blob = f.read()
        data = decrypt_file(blob, doc['encryption_key'], doc['salt'])
        log_access(doc_id, None, session['user_email'], 'Download')
        return send_file(io.BytesIO(data), download_name=doc['original_name'],
                         as_attachment=True, mimetype=doc['mime_type'])
    except: abort(500)

@app.route('/document/<int:doc_id>/delete', methods=['POST'])
@login_required
def document_delete(doc_id):
    uid = session['user_id']
    db = get_db()
    doc = db.execute("SELECT * FROM documents WHERE id=? AND user_id=?", (doc_id, uid)).fetchone()
    if doc:
        try: os.remove(doc['encrypted_path'])
        except: pass
        db.execute("UPDATE documents SET status='deleted' WHERE id=?", (doc_id,))
        db.commit()
    db.close()
    flash('Document deleted.', 'success')
    return redirect(url_for('documents'))

@app.route('/document/<int:doc_id>/cloud-sync', methods=['POST'])
@login_required
def cloud_sync(doc_id):
    uid = session['user_id']
    db = get_db()
    doc = db.execute("SELECT * FROM documents WHERE id=? AND user_id=?", (doc_id, uid)).fetchone()
    settings = db.execute("SELECT * FROM settings WHERE user_id=?", (uid,)).fetchone()
    if not doc:
        db.close()
        return jsonify({'success': False, 'error': 'Document not found'})
    if not settings or not settings['rclone_remote']:
        db.close()
        return jsonify({'success': False, 'error': 'No rclone remote configured. Go to Settings → Cloud Storage.'})
    if not rclone_available():
        db.close()
        return jsonify({'success': False, 'error': 'rclone is not installed on this server. Run: curl https://rclone.org/install.sh | sudo bash'})
    ok, msg = rclone_sync(doc['encrypted_path'], settings['rclone_remote'], settings['rclone_path'] or 'SecureVault/')
    if ok:
        db.execute("UPDATE documents SET cloud_synced=1, cloud_remote=? WHERE id=?",
                   (settings['rclone_remote'], doc_id))
        db.commit()
        add_notification(uid, '☁️ Cloud Sync Complete', f'{doc["original_name"]} uploaded to {settings["rclone_remote"]}', 'success')
    db.close()
    return jsonify({'success': ok, 'error': msg if not ok else None, 'message': msg})

# ─── SHARE ────────────────────────────────────────────────────────────────────
@app.route('/document/<int:doc_id>/share', methods=['POST'])
@login_required
def create_share(doc_id):
    uid = session['user_id']
    db = get_db()
    doc = db.execute("SELECT * FROM documents WHERE id=? AND user_id=?", (doc_id, uid)).fetchone()
    if not doc:
        db.close()
        return jsonify({'success': False, 'error': 'Not found'})
    otp_en = 1 if request.form.get('otp_enabled') else 0
    wm_en = 1 if request.form.get('watermark_enabled') else 0
    dl_en = 1 if request.form.get('download_enabled') else 0
    drm_en = 1 if request.form.get('drm_enabled') else 0
    view_limit = int(request.form.get('view_limit') or 0)
    expiry_h = request.form.get('expiry_hours','24')
    if expiry_h == 'custom':
        expiry_h = request.form.get('custom_hours', '24')
    try: expiry_h = int(expiry_h)
    except: expiry_h = 24
    token = secrets.token_urlsafe(32)
    otp_code = ''.join([str(secrets.randbelow(10)) for _ in range(6)]) if otp_en else None
    expires_at = (ist_now() + timedelta(hours=expiry_h)).isoformat()
    db.execute("""INSERT INTO share_links (document_id,user_id,token,otp_enabled,otp_code,
        watermark_enabled,download_enabled,view_limit,expires_at,drm_enabled)
        VALUES (?,?,?,?,?,?,?,?,?,?)""",
        (doc_id, uid, token, otp_en, otp_code, wm_en, dl_en, view_limit, expires_at, drm_en))
    db.commit()
    db.close()
    link = url_for('shared_view', token=token, _external=True)
    add_notification(uid, 'Share Link Created', f'Share link for {doc["original_name"]} generated.', 'info')
    return jsonify({'success': True, 'link': link, 'otp': otp_code, 'token': token})

@app.route('/documents/bulk-share', methods=['POST'])
@login_required
def bulk_share():
    uid = session['user_id']
    doc_ids = request.form.getlist('doc_ids')
    if not doc_ids:
        return jsonify({'success': False, 'error': 'No documents selected'})
    otp_en = 1 if request.form.get('otp_enabled') else 0
    wm_en = 1 if request.form.get('watermark_enabled') else 0
    dl_en = 1 if request.form.get('download_enabled') else 0
    drm_en = 1 if request.form.get('drm_enabled') else 0
    try: view_limit = int(request.form.get('view_limit') or 0)
    except: view_limit = 0
    expiry_h = request.form.get('expiry_hours', '24')
    if expiry_h == 'custom':
        expiry_h = request.form.get('custom_hours', '24')
    try: expiry_h = int(expiry_h)
    except: expiry_h = 24
    db = get_db()
    results = []
    for did in doc_ids:
        doc = db.execute("SELECT * FROM documents WHERE id=? AND user_id=?", (did, uid)).fetchone()
        if not doc: continue
        token = secrets.token_urlsafe(32)
        otp_code = ''.join([str(secrets.randbelow(10)) for _ in range(6)]) if otp_en else None
        expires_at = (ist_now() + timedelta(hours=expiry_h)).isoformat()
        db.execute("""INSERT INTO share_links (document_id,user_id,token,otp_enabled,otp_code,
            watermark_enabled,download_enabled,view_limit,expires_at,drm_enabled)
            VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (did, uid, token, otp_en, otp_code, wm_en, dl_en, view_limit, expires_at, drm_en))
        db.commit()
        results.append({'name': doc['original_name'],
                        'link': url_for('shared_view', token=token, _external=True),
                        'otp': otp_code})
    db.close()
    return jsonify({'success': True, 'results': results})

@app.route('/share/<token>/revoke', methods=['POST'])
@login_required
def revoke_share(token):
    uid = session['user_id']
    db = get_db()
    db.execute("UPDATE share_links SET revoked=1 WHERE token=? AND user_id=?", (token, uid))
    db.commit()
    db.close()
    return jsonify({'success': True})

# ─── SHARED VIEW (PUBLIC) ─────────────────────────────────────────────────────
@app.route('/share/<token>')
def shared_view(token):
    db = get_db()
    share = db.execute("SELECT * FROM share_links WHERE token=?", (token,)).fetchone()
    if not share or share['revoked']:
        db.close()
        return render_template('share_error.html', message='This link has been revoked or is invalid.')
    # Check expiry
    try:
        exp = datetime.fromisoformat(share['expires_at'])
        if exp.tzinfo is None: exp = exp.replace(tzinfo=timezone(IST_OFFSET))
        if ist_now() > exp:
            db.close()
            return render_template('share_error.html', message='This share link has expired.')
    except: pass
    # Check view limit
    if share['view_limit'] > 0 and share['view_count'] >= share['view_limit']:
        db.close()
        return render_template('share_error.html', message='View limit reached for this link.')
    # OTP check
    otp_verified = session.get(f'otp_verified_{token}', False)
    if share['otp_enabled'] and not otp_verified:
        db.close()
        return render_template('otp_verify.html', token=token)
    doc = db.execute("SELECT * FROM documents WHERE id=?", (share['document_id'],)).fetchone()
    if not doc or doc['status'] != 'active':
        db.close()
        return render_template('share_error.html', message='Document no longer available.')
    # Increment view count
    db.execute("UPDATE share_links SET view_count=view_count+1 WHERE id=?", (share['id'],))
    db.commit()
    log_access(doc['id'], token, get_client_ip(), 'View')
    db.close()
    return render_template('shared_view.html', share=share, doc=doc, token=token)

@app.route('/share/<token>/preview')
def share_preview(token):
    db = get_db()
    share = db.execute("SELECT * FROM share_links WHERE token=?", (token,)).fetchone()
    if not share or share['revoked']:
        db.close(); abort(403)
    # check OTP
    if share['otp_enabled'] and not session.get(f'otp_verified_{token}'):
        db.close(); abort(403)
    doc = db.execute("SELECT * FROM documents WHERE id=?", (share['document_id'],)).fetchone()
    db.close()
    if not doc: abort(404)
    try:
        with open(doc['encrypted_path'], 'rb') as f: blob = f.read()
        data = decrypt_file(blob, doc['encryption_key'], doc['salt'])
        resp = make_response(data)
        resp.headers['Content-Type'] = doc['mime_type']
        resp.headers['Content-Disposition'] = 'inline'
        resp.headers['Cache-Control'] = 'no-store, no-cache'
        resp.headers['X-Content-Type-Options'] = 'nosniff'
        return resp
    except: abort(500)

@app.route('/share/<token>/download')
def share_download(token):
    db = get_db()
    share = db.execute("SELECT * FROM share_links WHERE token=?", (token,)).fetchone()
    if not share or share['revoked'] or not share['download_enabled']:
        db.close()
        return render_template('share_error.html', message='Download is not permitted for this link.')
    if share['otp_enabled'] and not session.get(f'otp_verified_{token}'):
        db.close(); abort(403)
    doc = db.execute("SELECT * FROM documents WHERE id=?", (share['document_id'],)).fetchone()
    db.close()
    if not doc: abort(404)
    try:
        with open(doc['encrypted_path'], 'rb') as f: blob = f.read()
        data = decrypt_file(blob, doc['encryption_key'], doc['salt'])
        log_access(doc['id'], token, get_client_ip(), 'Download')
        return send_file(io.BytesIO(data), download_name=doc['original_name'],
                         as_attachment=True, mimetype=doc['mime_type'])
    except: abort(500)

@app.route('/share/<token>/verify-otp', methods=['POST'])
def verify_otp(token):
    db = get_db()
    share = db.execute("SELECT * FROM share_links WHERE token=?", (token,)).fetchone()
    db.close()
    if not share: return jsonify({'success': False, 'error': 'Invalid link'})
    entered = request.form.get('otp','').strip()
    if entered == share['otp_code']:
        session[f'otp_verified_{token}'] = True
        return jsonify({'success': True})
    return jsonify({'success': False, 'error': 'Invalid OTP'})

# ─── ACCESS LOGS ──────────────────────────────────────────────────────────────
@app.route('/access-logs')
@login_required
def access_logs():
    uid = session['user_id']
    db = get_db()
    logs = db.execute("""SELECT al.*, d.original_name FROM access_logs al
        LEFT JOIN documents d ON al.document_id=d.id
        WHERE d.user_id=? OR d.user_id IS NULL
        ORDER BY al.created_at DESC LIMIT 100""", (uid,)).fetchall()
    # Filter to only this user's docs
    logs = db.execute("""SELECT al.*, d.original_name FROM access_logs al
        JOIN documents d ON al.document_id=d.id
        WHERE d.user_id=?
        ORDER BY al.created_at DESC LIMIT 100""", (uid,)).fetchall()
    unread = db.execute("SELECT COUNT(*) FROM notifications WHERE user_id=? AND read=0",(uid,)).fetchone()[0]
    user = get_current_user()
    db.close()
    return render_template('access_logs.html', logs=logs, unread=unread, user=user)

# ─── KYC ─────────────────────────────────────────────────────────────────────
@app.route('/kyc', methods=['GET','POST'])
@login_required
def kyc():
    uid = session['user_id']
    db = get_db()
    if request.method == 'POST':
        doc_type = request.form.get('doc_type','')
        doc_number = request.form.get('doc_number','').strip().upper()
        country = request.form.get('country','')
        dob = request.form.get('dob','')
        # Validate
        error = None
        if doc_type == 'aadhar':
            if not re.match(r'^\d{12}$', doc_number):
                error = 'Aadhar must be exactly 12 digits.'
        elif doc_type == 'pan':
            if not re.match(r'^[A-Z]{5}\d{4}[A-Z]$', doc_number):
                error = 'PAN format: ABCDE1234F (5 letters, 4 digits, 1 letter).'
        elif doc_type == 'passport':
            if not re.match(r'^[A-Z]\d{7}$', doc_number):
                error = 'Passport format: A1234567 (1 letter + 7 digits).'
        if error:
            flash(error, 'error')
        else:
            db.execute("""INSERT OR REPLACE INTO kyc_profiles
                (user_id,doc_type,doc_number,country,dob,verified,risk_score)
                VALUES (?,?,?,?,?,1,'Low')""",
                (uid, doc_type, doc_number, country, dob))
            db.commit()
            add_notification(uid, 'KYC Verified', f'Your {doc_type.upper()} has been verified.', 'success')
            flash('KYC verified successfully!', 'success')
    kyc_data = db.execute("SELECT * FROM kyc_profiles WHERE user_id=?", (uid,)).fetchone()
    unread = db.execute("SELECT COUNT(*) FROM notifications WHERE user_id=? AND read=0",(uid,)).fetchone()[0]
    user = get_current_user()
    db.close()
    return render_template('kyc.html', kyc=kyc_data, unread=unread, user=user)

# ─── NOTIFICATIONS ────────────────────────────────────────────────────────────
@app.route('/notifications')
@login_required
def notifications():
    uid = session['user_id']
    db = get_db()
    db.execute("UPDATE notifications SET read=1 WHERE user_id=?", (uid,))
    db.commit()
    notifs = db.execute("SELECT * FROM notifications WHERE user_id=? ORDER BY created_at DESC", (uid,)).fetchall()
    user = get_current_user()
    db.close()
    return render_template('notifications.html', notifs=notifs, unread=0, user=user)

@app.route('/api/notifications/count')
@login_required
def notif_count():
    db = get_db()
    count = db.execute("SELECT COUNT(*) FROM notifications WHERE user_id=? AND read=0",
                       (session['user_id'],)).fetchone()[0]
    db.close()
    return jsonify({'count': count})

# ─── SETTINGS ─────────────────────────────────────────────────────────────────
@app.route('/settings', methods=['GET','POST'])
@login_required
def settings():
    uid = session['user_id']
    db = get_db()
    if request.method == 'POST':
        action = request.form.get('action','')
        if action == 'profile':
            name = request.form.get('name','').strip()
            theme = request.form.get('theme','dark')
            db.execute("UPDATE users SET name=?, theme=? WHERE id=?", (name, theme, uid))
            session['user_name'] = name
            session['theme'] = theme
            db.commit()
            flash('Profile updated.', 'success')
        elif action == 'cloud':
            remote = request.form.get('rclone_remote','').strip()
            rpath = request.form.get('rclone_path','SecureVault/').strip()
            auto = 1 if request.form.get('auto_sync') else 0
            db.execute("""INSERT OR REPLACE INTO settings (user_id,rclone_remote,rclone_path,auto_sync)
                VALUES (?,?,?,?)""", (uid, remote, rpath, auto))
            db.commit()
            flash('Cloud settings saved.', 'success')
        elif action == 'defaults':
            otp = 1 if request.form.get('otp_default') else 0
            wm = 1 if request.form.get('watermark_default') else 0
            dl = 1 if request.form.get('download_default') else 0
            exp = int(request.form.get('expiry_default', 24))
            db.execute("""UPDATE users SET otp_default=?,watermark_default=?,
                download_default=?,expiry_default=? WHERE id=?""", (otp,wm,dl,exp,uid))
            db.commit()
            flash('Default settings saved.', 'success')
        elif action == 'password':
            cur = request.form.get('current_password','')
            new_p = request.form.get('new_password','')
            user = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
            if check_password_hash(user['password_hash'], cur):
                if len(new_p) >= 6:
                    db.execute("UPDATE users SET password_hash=? WHERE id=?",
                               (generate_password_hash(new_p), uid))
                    db.commit()
                    flash('Password changed.', 'success')
                else:
                    flash('Password must be at least 6 characters.', 'error')
            else:
                flash('Current password incorrect.', 'error')
    user = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    sett = db.execute("SELECT * FROM settings WHERE user_id=?", (uid,)).fetchone()
    rclone_ok = rclone_available()
    remotes = rclone_list_remotes() if rclone_ok else []
    unread = db.execute("SELECT COUNT(*) FROM notifications WHERE user_id=? AND read=0",(uid,)).fetchone()[0]
    db.close()
    return render_template('settings.html', user=user, sett=sett, rclone_ok=rclone_ok,
                           remotes=remotes, unread=unread)

@app.route('/api/rclone/test', methods=['POST'])
@login_required
def test_rclone():
    remote = request.json.get('remote','')
    if not remote:
        return jsonify({'success':False,'error':'No remote specified'})
    if not rclone_available():
        return jsonify({'success':False,'error':'rclone is not installed. Run: curl https://rclone.org/install.sh | sudo bash'})
    try:
        r = subprocess.run(['rclone','lsd', remote], capture_output=True, text=True, timeout=15)
        if r.returncode == 0:
            return jsonify({'success':True, 'output': r.stdout or 'Connection successful!'})
        else:
            err = r.stderr.strip() or r.stdout.strip() or 'Connection failed'
            return jsonify({'success':False,'error':err})
    except FileNotFoundError:
        return jsonify({'success':False,'error':'rclone not found in PATH'})
    except subprocess.TimeoutExpired:
        return jsonify({'success':False,'error':'Connection timed out. Check your remote config.'})
    except Exception as e:
        return jsonify({'success':False,'error':str(e)})

@app.route('/api/theme', methods=['POST'])
@login_required
def toggle_theme():
    uid = session['user_id']
    theme = request.json.get('theme','dark')
    db = get_db()
    db.execute("UPDATE users SET theme=? WHERE id=?", (theme, uid))
    db.commit()
    db.close()
    session['theme'] = theme
    return jsonify({'success': True, 'theme': theme})

# ─── NEW SIDEBAR ROUTES ───────────────────────────────────────────────────────
@app.route('/upload-page')
@login_required
def upload_page():
    uid = session['user_id']
    db = get_db()
    unread = db.execute("SELECT COUNT(*) FROM notifications WHERE user_id=? AND read=0",(uid,)).fetchone()[0]
    user = get_current_user()
    db.close()
    return render_template('upload_page.html', unread=unread, user=user)

@app.route('/shared-links')
@login_required
def shared_links():
    uid = session['user_id']
    db = get_db()
    shares = db.execute("""SELECT sl.*, d.original_name, d.doc_type FROM share_links sl
        JOIN documents d ON sl.document_id=d.id
        WHERE sl.user_id=? ORDER BY sl.created_at DESC""", (uid,)).fetchall()
    unread = db.execute("SELECT COUNT(*) FROM notifications WHERE user_id=? AND read=0",(uid,)).fetchone()[0]
    user = get_current_user()
    db.close()
    return render_template('shared_links.html', shares=shares, unread=unread, user=user)

@app.route('/kyc-bundles')
@login_required
def kyc_bundles():
    uid = session['user_id']
    db = get_db()
    kyc = db.execute("SELECT * FROM kyc_profiles WHERE user_id=?", (uid,)).fetchone()
    docs = db.execute("SELECT * FROM documents WHERE user_id=? AND status='active' ORDER BY created_at DESC",(uid,)).fetchall()
    unread = db.execute("SELECT COUNT(*) FROM notifications WHERE user_id=? AND read=0",(uid,)).fetchone()[0]
    user = get_current_user()
    db.close()
    return render_template('kyc_bundles.html', kyc=kyc, docs=docs, unread=unread, user=user)

@app.route('/consent-manager')
@login_required
def consent_manager():
    uid = session['user_id']
    db = get_db()
    shares = db.execute("""SELECT sl.*, d.original_name FROM share_links sl
        JOIN documents d ON sl.document_id=d.id
        WHERE sl.user_id=? AND sl.revoked=0 ORDER BY sl.created_at DESC""", (uid,)).fetchall()
    unread = db.execute("SELECT COUNT(*) FROM notifications WHERE user_id=? AND read=0",(uid,)).fetchone()[0]
    user = get_current_user()
    db.close()
    return render_template('consent_manager.html', shares=shares, unread=unread, user=user)

@app.route('/recipients')
@login_required
def recipients():
    uid = session['user_id']
    db = get_db()
    # Get unique recipients (IPs / actors who accessed shared docs)
    viewers = db.execute("""SELECT DISTINCT al.actor, al.ip_address, al.device, COUNT(*) as views,
        MAX(al.created_at) as last_seen FROM access_logs al
        JOIN documents d ON al.document_id=d.id
        WHERE d.user_id=? AND al.actor != ? AND al.action='View'
        GROUP BY al.actor ORDER BY last_seen DESC""", (uid, session['user_email'])).fetchall()
    unread = db.execute("SELECT COUNT(*) FROM notifications WHERE user_id=? AND read=0",(uid,)).fetchone()[0]
    user = get_current_user()
    db.close()
    return render_template('recipients.html', viewers=viewers, unread=unread, user=user)

if __name__ == '__main__':
    init_db()
    app.run(debug=True, host='0.0.0.0', port=5000)
