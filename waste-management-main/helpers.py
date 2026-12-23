import json
import math
import os
import secrets
import sqlite3
import uuid
from datetime import datetime
from werkzeug.security import generate_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, "Waste2Worth.db")
AUTH_DB_PATH = os.path.join(BASE_DIR, "database.db")
ECOCONNECT_DB_PATH = os.path.join(BASE_DIR, "ecoconnect.db")
UPLOAD_FOLDER = os.path.join(BASE_DIR, "static", "uploads")
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "webp"}

os.makedirs(UPLOAD_FOLDER, exist_ok=True)


def get_db():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def get_storedetails_db():
    conn = sqlite3.connect(AUTH_DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def init_storedetails_db():
    """Ensure the storedetails table exists in the dedicated database.db file."""
    with get_storedetails_db() as edb:
        edb.execute("""
            CREATE TABLE IF NOT EXISTS storedetails (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                event_type TEXT NOT NULL CHECK(event_type IN ('signup', 'login')),
                name TEXT DEFAULT '',
                email TEXT NOT NULL,
                password_hash TEXT DEFAULT '',
                role TEXT DEFAULT '',
                business TEXT DEFAULT '',
                location TEXT DEFAULT '',
                phone TEXT DEFAULT '',
                status TEXT NOT NULL DEFAULT 'success',
                ip_address TEXT DEFAULT '',
                user_agent TEXT DEFAULT '',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Seed once from existing ecoconnect.db storedetails (preserving login history),
        # or from Waste2Worth.db users if ecoconnect.db doesn't have it.
        if edb.execute("SELECT COUNT(*) FROM storedetails").fetchone()[0] == 0:
            copied = False
            if os.path.isfile(ECOCONNECT_DB_PATH):
                src = sqlite3.connect(ECOCONNECT_DB_PATH, timeout=10)
                src.row_factory = sqlite3.Row
                try:
                    has_table = src.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='storedetails'"
                    ).fetchone()
                    if has_table:
                        rows = src.execute(
                            """SELECT user_id, event_type, name, email, password_hash, role,
                                      business, location, phone, status, ip_address, user_agent, created_at
                               FROM storedetails ORDER BY id ASC"""
                        ).fetchall()
                        for r in rows:
                            edb.execute(
                                """INSERT INTO storedetails
                                   (user_id, event_type, name, email, password_hash, role, business,
                                    location, phone, status, ip_address, user_agent, created_at)
                                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                                tuple(r),
                            )
                        copied = len(rows) > 0
                finally:
                    src.close()

            if not copied:
                with get_db() as db:
                    existing_users = db.execute(
                        """SELECT id, name, email, password_hash, role, business, location, phone, created_at
                           FROM users ORDER BY id ASC"""
                    ).fetchall()
                for u in existing_users:
                    edb.execute(
                        """INSERT INTO storedetails
                           (user_id, event_type, name, email, password_hash, role, business, location, phone, status, created_at)
                           VALUES (?, 'signup', ?, ?, ?, ?, ?, ?, ?, 'success', ?)""",
                        (
                            u["id"],
                            u["name"],
                            u["email"],
                            u["password_hash"],
                            u["role"],
                            u["business"],
                            u["location"],
                            u["phone"] or "",
                            u["created_at"],
                        ),
                    )


def record_auth_event(
    event_type,
    email,
    user_id=None,
    name="",
    password_hash="",
    role="",
    business="",
    location="",
    phone="",
    status="success",
    ip_address="",
    user_agent="",
):
    """Record a signup or login event in storedetails inside database.db."""
    with get_storedetails_db() as edb:
        edb.execute(
            """INSERT INTO storedetails
               (user_id, event_type, name, email, password_hash, role, business, location, phone, status, ip_address, user_agent)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                user_id,
                event_type,
                name or "",
                email or "",
                password_hash or "",
                role or "",
                business or "",
                location or "",
                phone or "",
                status,
                ip_address or "",
                (user_agent or "")[:500],
            ),
        )


def _table_columns(db, table_name):
    return {row["name"] for row in db.execute(f"PRAGMA table_info({table_name})").fetchall()}


def _ensure_column(db, table_name, column_name, definition):
    cols = _table_columns(db, table_name)
    if column_name not in cols:
        db.execute(f"ALTER TABLE {table_name} ADD COLUMN {column_name} {definition}")


def _migrate_users_role_constraint(db):
    """Allow 'admin' role in existing users table while preserving all rows."""
    row = db.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='users'"
    ).fetchone()
    if not row or "'admin'" in (row["sql"] or ""):
        return

    db.execute("PRAGMA foreign_keys = OFF")
    try:
        old_cols = _table_columns(db, "users")
        db.execute("""
            CREATE TABLE users_new (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('supplier','buyer','both','admin')),
                business TEXT NOT NULL,
                location TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        common = [c for c in ("id", "name", "email", "password_hash", "role", "business", "location", "created_at") if c in old_cols]
        col_list = ", ".join(common)
        db.execute(f"INSERT INTO users_new ({col_list}) SELECT {col_list} FROM users")
        db.execute("DROP TABLE users")
        db.execute("ALTER TABLE users_new RENAME TO users")
    finally:
        db.execute("PRAGMA foreign_keys = ON")


def init_db():
    """Create tables and safely migrate any existing Waste2Worth.db without data loss."""
    with get_db() as db:
        # Base tables (for fresh installs)
        db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('supplier','buyer','both','admin')),
            business TEXT NOT NULL,
            location TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS listings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            supplier_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            category TEXT NOT NULL,
            description TEXT NOT NULL,
            quantity REAL NOT NULL,
            unit TEXT NOT NULL,
            quality TEXT NOT NULL,
            location TEXT NOT NULL,
            price REAL DEFAULT 0,
            status TEXT DEFAULT 'Available',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(supplier_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS material_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            listing_id INTEGER NOT NULL,
            buyer_id INTEGER NOT NULL,
            requested_quantity REAL NOT NULL,
            message TEXT DEFAULT '',
            status TEXT DEFAULT 'Pending',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(listing_id) REFERENCES listings(id),
            FOREIGN KEY(buyer_id) REFERENCES users(id)
        );
        """)

        # Migrate users CHECK constraint to include 'admin'
        _migrate_users_role_constraint(db)

        # Safe column additions on users
        _ensure_column(db, "users", "phone", "TEXT DEFAULT ''")
        _ensure_column(db, "users", "website", "TEXT DEFAULT ''")
        _ensure_column(db, "users", "bio", "TEXT DEFAULT ''")
        _ensure_column(db, "users", "latitude", "REAL")
        _ensure_column(db, "users", "longitude", "REAL")
        _ensure_column(db, "users", "verification_status", "TEXT DEFAULT 'Unverified'")
        _ensure_column(db, "users", "verification_note", "TEXT DEFAULT ''")
        _ensure_column(db, "users", "verified_at", "TIMESTAMP")
        _ensure_column(db, "users", "is_active", "INTEGER DEFAULT 1")
        _ensure_column(db, "users", "preferred_categories", "TEXT DEFAULT ''")
        _ensure_column(db, "users", "preferred_min_qty", "REAL")
        _ensure_column(db, "users", "preferred_max_price", "REAL")
        _ensure_column(db, "users", "preferred_radius_km", "REAL DEFAULT 100")

        # Safe column additions on listings
        _ensure_column(db, "listings", "image_filename", "TEXT DEFAULT ''")
        _ensure_column(db, "listings", "latitude", "REAL")
        _ensure_column(db, "listings", "longitude", "REAL")
        _ensure_column(db, "listings", "updated_at", "TIMESTAMP")

        # Safe column additions on material_requests
        _ensure_column(db, "material_requests", "exchange_code", "TEXT DEFAULT ''")
        _ensure_column(db, "material_requests", "pickup_date", "TEXT DEFAULT ''")
        _ensure_column(db, "material_requests", "collection_notes", "TEXT DEFAULT ''")
        _ensure_column(db, "material_requests", "supplier_notes", "TEXT DEFAULT ''")
        _ensure_column(db, "material_requests", "buyer_confirmed", "INTEGER DEFAULT 0")
        _ensure_column(db, "material_requests", "supplier_confirmed", "INTEGER DEFAULT 0")
        _ensure_column(db, "material_requests", "updated_at", "TIMESTAMP")
        _ensure_column(db, "material_requests", "completed_at", "TIMESTAMP")

        # New feature tables
        db.executescript("""
        CREATE TABLE IF NOT EXISTS categories (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE NOT NULL,
            description TEXT DEFAULT '',
            icon TEXT DEFAULT '◈',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS favorites (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            listing_id INTEGER NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(user_id, listing_id),
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY(listing_id) REFERENCES listings(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS notifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            message TEXT NOT NULL,
            kind TEXT DEFAULT 'info',
            link TEXT DEFAULT '',
            is_read INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS reviews (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            request_id INTEGER NOT NULL,
            listing_id INTEGER NOT NULL,
            reviewer_id INTEGER NOT NULL,
            reviewee_id INTEGER NOT NULL,
            rating INTEGER NOT NULL CHECK(rating BETWEEN 1 AND 5),
            comment TEXT DEFAULT '',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(request_id, reviewer_id),
            FOREIGN KEY(request_id) REFERENCES material_requests(id) ON DELETE CASCADE,
            FOREIGN KEY(listing_id) REFERENCES listings(id) ON DELETE CASCADE,
            FOREIGN KEY(reviewer_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY(reviewee_id) REFERENCES users(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            listing_id INTEGER NOT NULL,
            reporter_id INTEGER NOT NULL,
            reason TEXT NOT NULL,
            details TEXT DEFAULT '',
            status TEXT DEFAULT 'Open',
            admin_notes TEXT DEFAULT '',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            resolved_at TIMESTAMP,
            FOREIGN KEY(listing_id) REFERENCES listings(id) ON DELETE CASCADE,
            FOREIGN KEY(reporter_id) REFERENCES users(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS quality_criteria (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            category TEXT UNIQUE NOT NULL,
            label TEXT DEFAULT '',
            criteria_json TEXT NOT NULL,
            is_custom_threshold INTEGER DEFAULT 0,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS product_quality (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            listing_id INTEGER UNIQUE NOT NULL,
            height_cm REAL,
            width_cm REAL,
            length_cm REAL,
            weight_kg REAL,
            diameter_cm REAL,
            thickness_mm REAL,
            colour_appearance TEXT DEFAULT '',
            moisture_pct REAL,
            purity_pct REAL,
            defect_pct REAL,
            condition TEXT DEFAULT '',
            declared_grade TEXT DEFAULT '',
            category_checks_json TEXT DEFAULT '{}',
            quality_score REAL,
            computed_grade TEXT DEFAULT '',
            score_breakdown_json TEXT DEFAULT '{}',
            verification_level TEXT NOT NULL DEFAULT 'Seller Declared'
                CHECK(verification_level IN ('Seller Declared', 'Evidence Supported', 'Independently Verified')),
            verification_notes TEXT DEFAULT '',
            verified_by INTEGER,
            verified_at TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(listing_id) REFERENCES listings(id) ON DELETE CASCADE,
            FOREIGN KEY(verified_by) REFERENCES users(id) ON DELETE SET NULL
        );

        CREATE TABLE IF NOT EXISTS quality_evidence (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            listing_id INTEGER NOT NULL,
            image_filename TEXT NOT NULL,
            caption TEXT DEFAULT '',
            evidence_type TEXT DEFAULT 'Physical Condition',
            uploaded_by INTEGER,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(listing_id) REFERENCES listings(id) ON DELETE CASCADE,
            FOREIGN KEY(uploaded_by) REFERENCES users(id) ON DELETE SET NULL
        );

        CREATE TABLE IF NOT EXISTS shipments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            request_id INTEGER UNIQUE NOT NULL,
            tracking_id TEXT UNIQUE NOT NULL,
            current_status TEXT NOT NULL DEFAULT 'Order Placed'
                CHECK(current_status IN (
                    'Order Placed',
                    'Order Confirmed',
                    'Ready for Dispatch',
                    'Shipped',
                    'In Transit',
                    'Out for Delivery',
                    'Delivered'
                )),
            pickup_location TEXT DEFAULT '',
            pickup_lat REAL,
            pickup_lng REAL,
            delivery_location TEXT DEFAULT '',
            delivery_lat REAL,
            delivery_lng REAL,
            estimated_delivery_date TEXT DEFAULT '',
            current_lat REAL,
            current_lng REAL,
            current_location_label TEXT DEFAULT '',
            last_location_update TIMESTAMP,
            location_source TEXT NOT NULL DEFAULT 'none'
                CHECK(location_source IN ('none', 'manual', 'gps')),
            location_sharing_enabled INTEGER NOT NULL DEFAULT 0,
            carrier_name TEXT DEFAULT '',
            courier_name TEXT DEFAULT '',
            courier_phone TEXT DEFAULT '',
            courier_share_token TEXT DEFAULT '',
            delivered_at TIMESTAMP,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(request_id) REFERENCES material_requests(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS shipment_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            shipment_id INTEGER NOT NULL,
            status TEXT NOT NULL,
            location_label TEXT DEFAULT '',
            latitude REAL,
            longitude REAL,
            source TEXT NOT NULL DEFAULT 'system'
                CHECK(source IN ('system', 'manual', 'gps')),
            note TEXT DEFAULT '',
            updated_by INTEGER,
            updated_by_label TEXT DEFAULT '',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(shipment_id) REFERENCES shipments(id) ON DELETE CASCADE,
            FOREIGN KEY(updated_by) REFERENCES users(id) ON DELETE SET NULL
        );
        """)

        # Seed default categories safely
        default_categories = [
            ("Coconut", "Coconut husks, shells, coir fibre, pith, and dry copra residues", "🥥"),
            ("Textile", "Cotton, fabric offcuts, yarn, and garment surplus", "▤"),
            ("Plastic", "HDPE, PET, PP, and sorted industrial polymer scraps", "⬡"),
            ("Metal", "Steel, aluminium, copper offcuts, and turnings", "⬢"),
            ("Wood", "Pallets, sawdust, timber offcuts, and crates", "▥"),
            ("Paper", "Cardboard, kraft paper, cores, and pulp surplus", "▦"),
            ("Glass", "Cullet, bottles, and clean industrial glass", "◇"),
            ("Rubber", "Offcuts, crumbs, and industrial elastomers", "◎"),
            ("Organic", "Agricultural, food-processing, and biomass residues", "☘"),
            ("Electronic", "Reusable components, wiring, and non-hazardous e-scrap", "⌘"),
            ("Other", "Other reusable industrial by-products", "◈"),
        ]
        for name, desc, icon in default_categories:
            db.execute(
                "INSERT OR IGNORE INTO categories (name, description, icon) VALUES (?, ?, ?)",
                (name, desc, icon),
            )

        # Seed configurable category quality assessment criteria (idempotent)
        for cat_name, cfg in DEFAULT_QUALITY_CRITERIA.items():
            db.execute(
                """INSERT OR IGNORE INTO quality_criteria (category, label, criteria_json, is_custom_threshold)
                   VALUES (?, ?, ?, 0)""",
                (cat_name, cfg["label"], json.dumps(cfg)),
            )

        # Normalize any existing demo emails to lowercase safely (if no conflict)
        for old_email, new_email in (
            ("supplier@Waste2Worth.demo", "supplier@waste2worth.demo"),
            ("buyer@Waste2Worth.demo", "buyer@waste2worth.demo"),
        ):
            existing_old = db.execute("SELECT id FROM users WHERE email=?", (old_email,)).fetchone()
            existing_new = db.execute("SELECT id FROM users WHERE email=?", (new_email,)).fetchone()
            if existing_old and not existing_new:
                db.execute("UPDATE users SET email=? WHERE id=?", (new_email, existing_old["id"]))

        # Seed demo users if database is completely empty
        if db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
            demo_hash = generate_password_hash("demo123")
            db.execute(
                """INSERT INTO users(name,email,password_hash,role,business,location,phone,bio,latitude,longitude,verification_status)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    "Demo Supplier",
                    "supplier@waste2worth.demo",
                    demo_hash,
                    "supplier",
                    "Green Textiles Ltd.",
                    "Visakhapatnam",
                    "+91 891-000-0101",
                    "Garment and industrial textile manufacturer sharing clean production offcuts.",
                    17.6868,
                    83.2185,
                    "Verified",
                ),
            )
            db.execute(
                """INSERT INTO users(name,email,password_hash,role,business,location,phone,bio,latitude,longitude,preferred_categories,preferred_radius_km)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    "Demo Buyer",
                    "buyer@waste2worth.demo",
                    demo_hash,
                    "buyer",
                    "Circular Furniture Co.",
                    "Visakhapatnam",
                    "+91 891-000-0102",
                    "Upcycled furniture workshop sourcing textiles, plastics, and timber offcuts.",
                    17.6868,
                    83.2185,
                    "Textile,Plastic,Wood",
                    150,
                ),
            )
            supplier_id = db.execute(
                "SELECT id FROM users WHERE LOWER(email)=?", ("supplier@waste2worth.demo",)
            ).fetchone()["id"]
            db.execute(
                """INSERT INTO listings(supplier_id,title,category,description,quantity,unit,quality,location,price,latitude,longitude)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    supplier_id,
                    "Cotton fabric offcuts",
                    "Textile",
                    "Clean cotton fabric offcuts suitable for upholstery, cushions and craft production.",
                    500,
                    "kg",
                    "Clean, dry; mixed sizes",
                    "Visakhapatnam",
                    35,
                    17.6868,
                    83.2185,
                ),
            )
            db.execute(
                """INSERT INTO listings(supplier_id,title,category,description,quantity,unit,quality,location,price,latitude,longitude)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    supplier_id,
                    "Reusable HDPE plastic scraps",
                    "Plastic",
                    "Sorted HDPE production scraps. Buyer should confirm grade before collection.",
                    250,
                    "kg",
                    "Sorted; dry; grade to be verified",
                    "Anakapalle",
                    22,
                    17.6913,
                    83.0039,
                ),
            )

        # Ensure an admin account exists (clearly documented demo account)
        if db.execute("SELECT COUNT(*) FROM users WHERE role='admin'").fetchone()[0] == 0:
            db.execute(
                """INSERT OR IGNORE INTO users(name,email,password_hash,role,business,location,bio,verification_status)
                   VALUES(?,?,?,?,?,?,?,?)""",
                (
                    "Platform Admin",
                    "admin@waste2worth.demo",
                    generate_password_hash("admin123"),
                    "admin",
                    "Waste2Worth Operations",
                    "Visakhapatnam",
                    "Platform moderation, supplier verification, and category management.",
                    "Verified",
                ),
            )

        # Backfill exact city coordinates ONLY for seeded demo users/listings when missing
        db.execute(
            """UPDATE users SET latitude=17.6868, longitude=83.2185
               WHERE LOWER(email) IN ('supplier@waste2worth.demo','buyer@waste2worth.demo')
               AND (latitude IS NULL OR longitude IS NULL)"""
        )
        db.execute(
            """UPDATE users SET verification_status='Verified'
               WHERE LOWER(email)='supplier@waste2worth.demo' AND (verification_status IS NULL OR verification_status='Unverified')"""
        )
        db.execute(
            """UPDATE listings SET latitude=17.6868, longitude=83.2185
               WHERE title='Cotton fabric offcuts' AND LOWER(location)='visakhapatnam'
               AND (latitude IS NULL OR longitude IS NULL)"""
        )
        db.execute(
            """UPDATE listings SET latitude=17.6913, longitude=83.0039
               WHERE title='Reusable HDPE plastic scraps' AND LOWER(location)='anakapalle'
               AND (latitude IS NULL OR longitude IS NULL)"""
        )

        # Backfill exchange codes on any existing requests
        missing_codes = db.execute(
            "SELECT id, created_at FROM material_requests WHERE exchange_code IS NULL OR exchange_code=''"
        ).fetchall()
        for row in missing_codes:
            year = (row["created_at"] or str(datetime.now().year))[:4]
            code = f"W2W-{year}-{row['id']:04d}"
            db.execute("UPDATE material_requests SET exchange_code=? WHERE id=?", (code, row["id"]))

        # Backfill completed_at for previously completed requests
        db.execute(
            """UPDATE material_requests SET completed_at=COALESCE(completed_at, created_at),
               buyer_confirmed=1, supplier_confirmed=1
               WHERE status='Completed' AND completed_at IS NULL"""
        )

        # Backfill shipments for existing non-rejected requests (idempotent)
        missing_shipments = db.execute(
            """SELECT mr.id, mr.status, mr.pickup_date, mr.created_at, mr.completed_at
               FROM material_requests mr
               LEFT JOIN shipments s ON s.request_id=mr.id
               WHERE s.id IS NULL AND mr.status != 'Rejected'"""
        ).fetchall()
        for ms in missing_shipments:
            ensure_shipment_for_request(db, ms["id"], initial_status="Order Placed")
            if ms["status"] in ("Accepted", "Completed"):
                sh = db.execute("SELECT id FROM shipments WHERE request_id=?", (ms["id"],)).fetchone()
                if sh:
                    target_status = "Delivered" if ms["status"] == "Completed" else "Order Confirmed"
                    db.execute(
                        """UPDATE shipments
                           SET current_status=?, delivered_at=?, location_sharing_enabled=0, courier_share_token=''
                           WHERE id=?""",
                        (target_status, ms["completed_at"] if target_status == "Delivered" else None, sh["id"]),
                    )
                    db.execute(
                        """INSERT INTO shipment_events (shipment_id, status, location_label, source, note, updated_by_label, created_at)
                           VALUES (?, ?, '', 'system', 'Backfilled from existing order status.', 'System', ?)""",
                        (sh["id"], target_status, ms["completed_at"] or ms["created_at"]),
                    )


def generate_exchange_code(request_id):
    return f"W2W-{datetime.now().year}-{request_id:04d}"


def haversine_km(lat1, lon1, lat2, lon2):
    """Return great-circle distance in kilometers between two real coordinates, or None if missing."""
    if lat1 is None or lon1 is None or lat2 is None or lon2 is None:
        return None
    try:
        lat1, lon1, lat2, lon2 = map(float, (lat1, lon1, lat2, lon2))
    except (TypeError, ValueError):
        return None
    if not (-90 <= lat1 <= 90 and -90 <= lat2 <= 90 and -180 <= lon1 <= 180 and -180 <= lon2 <= 180):
        return None
    radius = 6371.0
    dlat = math.radians(lat2 - lat1)
    dlon = math.radians(lon2 - lon1)
    a = (
        math.sin(dlat / 2) ** 2
        + math.cos(math.radians(lat1)) * math.cos(math.radians(lat2)) * math.sin(dlon / 2) ** 2
    )
    c = 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))
    return round(radius * c, 1)


def compute_match_score(listing, buyer_prefs=None, buyer_coords=None):
    """
    Transparent rule-based smart matching score (0-100).
    Returns dict: {"score": int, "reasons": [str], "distance_km": float|None}
    """
    prefs = buyer_prefs or {}
    score = 0
    reasons = []

    # 1. Availability (15 pts)
    if listing["status"] == "Available" and (listing["quantity"] or 0) > 0:
        score += 15
        reasons.append("Currently available with active stock")

    # 2. Category match (30 pts)
    pref_cats = [c.strip().lower() for c in prefs.get("categories", []) if c.strip()]
    if pref_cats:
        if (listing["category"] or "").lower() in pref_cats:
            score += 30
            reasons.append(f"Matches preferred category: {listing['category']}")
    else:
        score += 12
        reasons.append("Set preferred categories for sharper matches")

    # 3. Quantity fit (15 pts)
    min_qty = prefs.get("min_qty")
    if min_qty is not None and min_qty > 0:
        if (listing["quantity"] or 0) >= min_qty:
            score += 15
            reasons.append(f"Meets target quantity ({listing['quantity']:g} {listing['unit']} ≥ {min_qty:g})")
        elif (listing["quantity"] or 0) >= min_qty * 0.5:
            score += 7
            reasons.append(f"Covers partial quantity ({listing['quantity']:g} {listing['unit']})")
    else:
        score += 8

    # 4. Price fit (15 pts)
    max_price = prefs.get("max_price")
    price = float(listing["price"] or 0)
    if max_price is not None and max_price >= 0:
        if price <= max_price:
            score += 15
            label = "Free / negotiable" if price == 0 else f"Within budget (₹{price:.2f} ≤ ₹{max_price:.2f})"
            reasons.append(label)
        elif price <= max_price * 1.15:
            score += 6
            reasons.append("Slightly above target price")
    elif price == 0:
        score += 12
        reasons.append("Free / negotiable pricing")
    else:
        score += 8

    # 5. Location / Haversine Distance (15 pts)
    dist = None
    if buyer_coords and buyer_coords[0] is not None and buyer_coords[1] is not None:
        dist = haversine_km(buyer_coords[0], buyer_coords[1], listing["latitude"], listing["longitude"])
    max_radius = prefs.get("max_radius_km")
    if dist is not None:
        if dist <= 25:
            score += 15
            reasons.append(f"Very close supplier ({dist} km away)")
        elif dist <= 75:
            score += 12
            reasons.append(f"Nearby supplier ({dist} km away)")
        elif max_radius and dist <= max_radius:
            score += 8
            reasons.append(f"Within your {max_radius:g} km radius ({dist} km away)")
        else:
            reasons.append(f"Distance: {dist} km away")
    else:
        buyer_loc = (prefs.get("location") or "").strip().lower()
        if buyer_loc and buyer_loc in (listing["location"] or "").lower():
            score += 10
            reasons.append(f"Same area text ({listing['location']})")

    # 6. Quality details + Verified supplier trust (10 pts)
    quality = (listing["quality"] or "").lower()
    if any(k in quality for k in ("clean", "sorted", "dry", "new", "grade a", "unused")):
        score += 5
        reasons.append("Quality notes indicate clean/sorted material")
    if "supplier_verified" in listing.keys() and listing["supplier_verified"] == "Verified":
        score += 5
        reasons.append("Listed by an admin-verified supplier")

    return {
        "score": min(100, int(score)),
        "reasons": reasons,
        "distance_km": dist,
    }


def add_notification(db, user_id, title, message, kind="info", link=""):
    if not user_id:
        return
    db.execute(
        """INSERT INTO notifications (user_id, title, message, kind, link)
           VALUES (?, ?, ?, ?, ?)""",
        (user_id, title, message, kind, link),
    )


def notify_matching_buyers(db, listing_id, title, category, location):
    """Notify active buyers whose preferred categories include this new listing."""
    buyers = db.execute(
        """SELECT id, preferred_categories, location FROM users
           WHERE role IN ('buyer','both') AND is_active=1"""
    ).fetchall()
    for b in buyers:
        cats = [c.strip().lower() for c in (b["preferred_categories"] or "").split(",") if c.strip()]
        if cats and category.lower() in cats:
            add_notification(
                db,
                b["id"],
                "New material match",
                f"{title} ({category}) was just listed in {location}.",
                "match",
                f"/listing/{listing_id}",
            )


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def save_uploaded_image(file_storage):
    if not file_storage or not file_storage.filename:
        return ""
    if not allowed_file(file_storage.filename):
        return None  # Signals invalid file type
    ext = secure_filename(file_storage.filename).rsplit(".", 1)[1].lower()
    filename = f"{uuid.uuid4().hex}.{ext}"
    file_storage.save(os.path.join(UPLOAD_FOLDER, filename))
    return filename


def delete_uploaded_image(filename):
    if not filename:
        return
    safe = os.path.basename(filename)
    path = os.path.join(UPLOAD_FOLDER, safe)
    if os.path.isfile(path):
        try:
            os.remove(path)
        except OSError:
            pass


def parse_float(val, default=None):
    if val is None:
        return default
    s = str(val).strip()
    if s == "":
        return default
    try:
        return float(s)
    except ValueError:
        return default


def parse_coords(lat_raw, lng_raw):
    lat = parse_float(lat_raw)
    lng = parse_float(lng_raw)
    if lat is None or lng is None:
        return None, None
    if not (-90 <= lat <= 90 and -180 <= lng <= 180):
        return None, None
    return round(lat, 6), round(lng, 6)


def generate_csrf_token(session_obj):
    token = session_obj.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session_obj["_csrf_token"] = token
    return token


def get_category_icon(category_name, category_icons=None):
    if category_icons and category_name in category_icons:
        return category_icons[category_name]
    fallback = {
        "Coconut": "🥥",
        "Textile": "▤",
        "Plastic": "⬡",
        "Metal": "⬢",
        "Wood": "▥",
        "Paper": "▦",
        "Glass": "◇",
        "Rubber": "◎",
        "Organic": "☘",
        "Electronic": "⌘",
    }
    return fallback.get(category_name, "◈")


# ---------------------------------------------------------------------------
# Smart Product Quality Assessment & Verification
# ---------------------------------------------------------------------------

VERIFICATION_LEVELS = (
    "Seller Declared",
    "Evidence Supported",
    "Independently Verified",
)

QUALITY_CONDITIONS = [
    "New / Unused",
    "Excellent",
    "Good / Clean",
    "Fair / Usable",
    "Poor / Needs Processing",
]

QUALITY_GRADES = ["A", "B", "C"]

EVIDENCE_TYPES = [
    "Physical Condition",
    "Dimensions / Scale",
    "Quality / Defect Check",
    "Moisture / Test Reading",
    "Packaging / Batch",
    "Other",
]

CONDITION_SCORES = {
    "New / Unused": 100,
    "Excellent": 92,
    "Good / Clean": 78,
    "Fair / Usable": 56,
    "Poor / Needs Processing": 30,
}

# Field definitions reused across form, report, and validation
MEASUREMENT_FIELD_META = {
    "height_cm": {"label": "Height", "unit": "cm", "min": 0, "step": "0.1", "placeholder": "e.g. 25"},
    "width_cm": {"label": "Width", "unit": "cm", "min": 0, "step": "0.1", "placeholder": "e.g. 40"},
    "length_cm": {"label": "Length", "unit": "cm", "min": 0, "step": "0.1", "placeholder": "e.g. 120"},
    "weight_kg": {"label": "Unit / Batch Weight", "unit": "kg", "min": 0, "step": "0.01", "placeholder": "e.g. 1.5"},
    "diameter_cm": {"label": "Diameter", "unit": "cm", "min": 0, "step": "0.1", "placeholder": "e.g. 14"},
    "thickness_mm": {"label": "Thickness", "unit": "mm", "min": 0, "step": "0.1", "placeholder": "e.g. 3.5"},
}

# Category-specific relevant fields and domain checks
CATEGORY_QUALITY_SPECS = {
    "Coconut": {
        "measurements": ["diameter_cm", "thickness_mm", "weight_kg"],
        "quality_fields": ["colour_appearance", "moisture_pct", "purity_pct", "defect_pct", "condition", "declared_grade"],
        "note": "Tailored for coconut husks, shells, coir fibre, pith, and copra. Moisture and fungal-free status carry extra weight.",
        "checks": [
            {
                "key": "coconut_part",
                "label": "Coconut product type",
                "type": "select",
                "options": ["Coconut Shell", "Coconut Husk", "Coir Fibre", "Coco Peat / Pith", "Dry Copra", "Other"],
            },
            {
                "key": "maturity",
                "label": "Maturity stage",
                "type": "select",
                "options": ["Mature (fully dried)", "Semi-Mature", "Tender / Young"],
                "scores": {"Mature (fully dried)": 100, "Semi-Mature": 75, "Tender / Young": 50},
            },
            {
                "key": "fungal_status",
                "label": "Mold / fungal check",
                "type": "select",
                "options": ["Free of mold & odor", "Minor surface spots", "Visible mold"],
                "scores": {"Free of mold & odor": 100, "Minor surface spots": 55, "Visible mold": 15},
            },
            {
                "key": "fibre_cleanliness",
                "label": "Foreign matter / pith level",
                "type": "select",
                "options": ["Clean / low dust (<5%)", "Moderate pith (5–15%)", "High pith / debris (>15%)"],
                "scores": {"Clean / low dust (<5%)": 100, "Moderate pith (5–15%)": 70, "High pith / debris (>15%)": 35},
            },
            {
                "key": "fibre_length_cm",
                "label": "Average fibre / piece length (cm, optional)",
                "type": "number",
                "placeholder": "e.g. 15",
            },
        ],
    },
    "Textile": {
        "measurements": ["length_cm", "width_cm", "thickness_mm", "weight_kg"],
        "quality_fields": ["colour_appearance", "moisture_pct", "purity_pct", "defect_pct", "condition", "declared_grade"],
        "note": "Focused on sheet/roll dimensions, fabric weight, moisture safety, fibre purity, and visible tears/stains.",
        "checks": [
            {
                "key": "fabric_type",
                "label": "Fibre / fabric type",
                "type": "select",
                "options": ["Cotton", "Polyester", "Denim", "Wool / Silk", "Blend", "Other"],
            },
            {
                "key": "stain_status",
                "label": "Stain / odor check",
                "type": "select",
                "options": ["Clean & odor-free", "Minor dye/dust marks", "Heavy staining / odor"],
                "scores": {"Clean & odor-free": 100, "Minor dye/dust marks": 60, "Heavy staining / odor": 25},
            },
        ],
    },
    "Plastic": {
        "measurements": ["length_cm", "width_cm", "thickness_mm", "weight_kg"],
        "quality_fields": ["colour_appearance", "moisture_pct", "purity_pct", "defect_pct", "condition", "declared_grade"],
        "note": "Prioritises resin sorting purity, contamination/defect rate, and dry storage.",
        "checks": [
            {
                "key": "polymer_type",
                "label": "Resin / polymer code",
                "type": "select",
                "options": ["HDPE (2)", "PET (1)", "PP (5)", "LDPE (4)", "PVC (3)", "Mixed / Unsorted"],
                "scores": {"HDPE (2)": 100, "PET (1)": 100, "PP (5)": 100, "LDPE (4)": 90, "PVC (3)": 75, "Mixed / Unsorted": 45},
            },
            {
                "key": "wash_status",
                "label": "Cleaning status",
                "type": "select",
                "options": ["Washed & dry", "Dry / brushed", "Unwashed"],
                "scores": {"Washed & dry": 100, "Dry / brushed": 75, "Unwashed": 40},
            },
        ],
    },
    "Metal": {
        "measurements": ["length_cm", "width_cm", "height_cm", "diameter_cm", "thickness_mm", "weight_kg"],
        "quality_fields": ["colour_appearance", "purity_pct", "defect_pct", "condition", "declared_grade"],
        "note": "Emphasises alloy purity, dimensional tolerance, surface corrosion, and defect rate.",
        "checks": [
            {
                "key": "corrosion_status",
                "label": "Rust / corrosion check",
                "type": "select",
                "options": ["No corrosion", "Light surface rust", "Heavy corrosion"],
                "scores": {"No corrosion": 100, "Light surface rust": 65, "Heavy corrosion": 25},
            },
        ],
    },
    "Wood": {
        "measurements": ["length_cm", "width_cm", "height_cm", "thickness_mm", "weight_kg"],
        "quality_fields": ["colour_appearance", "moisture_pct", "defect_pct", "condition", "declared_grade"],
        "note": "Moisture content, structural soundness, and pest-free condition are key for timber reuse.",
        "checks": [
            {
                "key": "pest_status",
                "label": "Pest / rot check",
                "type": "select",
                "options": ["Pest & rot free", "Minor nail holes / wear", "Visible rot or termites"],
                "scores": {"Pest & rot free": 100, "Minor nail holes / wear": 70, "Visible rot or termites": 15},
            },
        ],
    },
    "Paper": {
        "measurements": ["length_cm", "width_cm", "thickness_mm", "weight_kg"],
        "quality_fields": ["colour_appearance", "moisture_pct", "purity_pct", "defect_pct", "condition", "declared_grade"],
        "note": "Dryness and absence of oil/food contamination determine recycling grade.",
        "checks": [
            {
                "key": "contamination",
                "label": "Oil / food contamination",
                "type": "select",
                "options": ["Clean & uncontaminated", "Minor ink/tape", "Oil or food residue"],
                "scores": {"Clean & uncontaminated": 100, "Minor ink/tape": 75, "Oil or food residue": 25},
            },
        ],
    },
    "Glass": {
        "measurements": ["diameter_cm", "thickness_mm", "weight_kg"],
        "quality_fields": ["colour_appearance", "purity_pct", "defect_pct", "condition", "declared_grade"],
        "note": "Sorted colour purity and low ceramic/metal contamination raise recycling quality.",
        "checks": [
            {
                "key": "colour_sorted",
                "label": "Colour sorting",
                "type": "select",
                "options": ["Single colour sorted", "Mostly sorted", "Mixed cullet"],
                "scores": {"Single colour sorted": 100, "Mostly sorted": 70, "Mixed cullet": 45},
            },
        ],
    },
    "Rubber": {
        "measurements": ["length_cm", "width_cm", "diameter_cm", "thickness_mm", "weight_kg"],
        "quality_fields": ["colour_appearance", "moisture_pct", "purity_pct", "defect_pct", "condition", "declared_grade"],
        "note": "Evaluated on elastomer purity, thickness consistency, cracking, and surface wear.",
        "checks": [
            {
                "key": "elasticity",
                "label": "Flexibility / cracking",
                "type": "select",
                "options": ["Flexible, no cracks", "Minor surface weathering", "Brittle / cracked"],
                "scores": {"Flexible, no cracks": 100, "Minor surface weathering": 65, "Brittle / cracked": 25},
            },
        ],
    },
    "Organic": {
        "measurements": ["weight_kg"],
        "quality_fields": ["colour_appearance", "moisture_pct", "purity_pct", "defect_pct", "condition", "declared_grade"],
        "note": "Assessed on moisture range, purity from plastics/inerts, and spoilage.",
        "checks": [
            {
                "key": "foreign_matter",
                "label": "Plastic / inert contamination",
                "type": "select",
                "options": ["None / <1%", "Trace (1–5%)", "Noticeable (>5%)"],
                "scores": {"None / <1%": 100, "Trace (1–5%)": 65, "Noticeable (>5%)": 25},
            },
        ],
    },
    "Electronic": {
        "measurements": ["length_cm", "width_cm", "height_cm", "weight_kg"],
        "quality_fields": ["colour_appearance", "defect_pct", "condition", "declared_grade"],
        "note": "Evaluated on functional test status, physical integrity, and defect ratio.",
        "checks": [
            {
                "key": "functional_status",
                "label": "Functional testing status",
                "type": "select",
                "options": ["Tested & working", "Partially working / parts", "Untested / scrap"],
                "scores": {"Tested & working": 100, "Partially working / parts": 65, "Untested / scrap": 35},
            },
        ],
    },
    "Other": {
        "measurements": ["height_cm", "width_cm", "length_cm", "weight_kg", "diameter_cm", "thickness_mm"],
        "quality_fields": ["colour_appearance", "moisture_pct", "purity_pct", "defect_pct", "condition", "declared_grade"],
        "note": "General configurable assessment profile. Admins can tune category thresholds in Admin → Quality Criteria.",
        "checks": [],
    },
}

# Configurable baseline thresholds (editable in admin panel).
# Note: These are platform-configurable guidelines, NOT claimed statutory standards.
DEFAULT_QUALITY_CRITERIA = {
    "Coconut": {
        "label": "Coconut products baseline (configurable)",
        "weights": {"purity": 20, "moisture": 25, "defect": 20, "condition": 15, "category_checks": 15, "measurements": 5},
        "purity_target_pct": 95.0,
        "moisture_ideal_max_pct": 12.0,
        "moisture_hard_max_pct": 30.0,
        "defect_max_ok_pct": 5.0,
        "defect_hard_max_pct": 30.0,
        "grade_thresholds": {"A": 80, "B": 60, "C": 40},
    },
    "Textile": {
        "label": "Textile surplus baseline (configurable)",
        "weights": {"purity": 25, "moisture": 15, "defect": 25, "condition": 20, "category_checks": 10, "measurements": 5},
        "purity_target_pct": 95.0,
        "moisture_ideal_max_pct": 10.0,
        "moisture_hard_max_pct": 25.0,
        "defect_max_ok_pct": 5.0,
        "defect_hard_max_pct": 30.0,
        "grade_thresholds": {"A": 80, "B": 60, "C": 40},
    },
    "Plastic": {
        "label": "Polymer & plastic scrap baseline (configurable)",
        "weights": {"purity": 30, "moisture": 10, "defect": 20, "condition": 15, "category_checks": 20, "measurements": 5},
        "purity_target_pct": 95.0,
        "moisture_ideal_max_pct": 5.0,
        "moisture_hard_max_pct": 20.0,
        "defect_max_ok_pct": 5.0,
        "defect_hard_max_pct": 30.0,
        "grade_thresholds": {"A": 80, "B": 60, "C": 40},
    },
    "Metal": {
        "label": "Metal scrap & offcuts baseline (configurable)",
        "weights": {"purity": 35, "moisture": 0, "defect": 20, "condition": 20, "category_checks": 15, "measurements": 10},
        "purity_target_pct": 96.0,
        "moisture_ideal_max_pct": 2.0,
        "moisture_hard_max_pct": 10.0,
        "defect_max_ok_pct": 5.0,
        "defect_hard_max_pct": 25.0,
        "grade_thresholds": {"A": 80, "B": 60, "C": 40},
    },
    "Wood": {
        "label": "Timber & wood baseline (configurable)",
        "weights": {"purity": 10, "moisture": 25, "defect": 25, "condition": 20, "category_checks": 15, "measurements": 5},
        "purity_target_pct": 90.0,
        "moisture_ideal_max_pct": 15.0,
        "moisture_hard_max_pct": 35.0,
        "defect_max_ok_pct": 8.0,
        "defect_hard_max_pct": 35.0,
        "grade_thresholds": {"A": 80, "B": 60, "C": 40},
    },
    "Paper": {
        "label": "Paper & cardboard baseline (configurable)",
        "weights": {"purity": 25, "moisture": 25, "defect": 20, "condition": 15, "category_checks": 10, "measurements": 5},
        "purity_target_pct": 95.0,
        "moisture_ideal_max_pct": 10.0,
        "moisture_hard_max_pct": 25.0,
        "defect_max_ok_pct": 5.0,
        "defect_hard_max_pct": 30.0,
        "grade_thresholds": {"A": 80, "B": 60, "C": 40},
    },
    "Glass": {
        "label": "Glass & cullet baseline (configurable)",
        "weights": {"purity": 35, "moisture": 0, "defect": 20, "condition": 20, "category_checks": 15, "measurements": 10},
        "purity_target_pct": 97.0,
        "moisture_ideal_max_pct": 2.0,
        "moisture_hard_max_pct": 10.0,
        "defect_max_ok_pct": 3.0,
        "defect_hard_max_pct": 25.0,
        "grade_thresholds": {"A": 80, "B": 60, "C": 40},
    },
    "Rubber": {
        "label": "Rubber & elastomer baseline (configurable)",
        "weights": {"purity": 25, "moisture": 10, "defect": 25, "condition": 20, "category_checks": 15, "measurements": 5},
        "purity_target_pct": 92.0,
        "moisture_ideal_max_pct": 8.0,
        "moisture_hard_max_pct": 20.0,
        "defect_max_ok_pct": 6.0,
        "defect_hard_max_pct": 30.0,
        "grade_thresholds": {"A": 80, "B": 60, "C": 40},
    },
    "Organic": {
        "label": "Organic residue baseline (configurable)",
        "weights": {"purity": 25, "moisture": 25, "defect": 15, "condition": 15, "category_checks": 15, "measurements": 5},
        "purity_target_pct": 92.0,
        "moisture_ideal_max_pct": 20.0,
        "moisture_hard_max_pct": 60.0,
        "defect_max_ok_pct": 8.0,
        "defect_hard_max_pct": 40.0,
        "grade_thresholds": {"A": 80, "B": 60, "C": 40},
    },
    "Electronic": {
        "label": "Electronic components baseline (configurable)",
        "weights": {"purity": 0, "moisture": 0, "defect": 30, "condition": 30, "category_checks": 30, "measurements": 10},
        "purity_target_pct": 95.0,
        "moisture_ideal_max_pct": 5.0,
        "moisture_hard_max_pct": 15.0,
        "defect_max_ok_pct": 5.0,
        "defect_hard_max_pct": 40.0,
        "grade_thresholds": {"A": 80, "B": 60, "C": 40},
    },
    "Other": {
        "label": "General baseline (configurable)",
        "weights": {"purity": 25, "moisture": 15, "defect": 25, "condition": 25, "category_checks": 0, "measurements": 10},
        "purity_target_pct": 92.0,
        "moisture_ideal_max_pct": 12.0,
        "moisture_hard_max_pct": 30.0,
        "defect_max_ok_pct": 5.0,
        "defect_hard_max_pct": 30.0,
        "grade_thresholds": {"A": 80, "B": 60, "C": 40},
    },
}


def get_category_quality_spec(category):
    return CATEGORY_QUALITY_SPECS.get(category) or CATEGORY_QUALITY_SPECS["Other"]


def get_quality_criteria(db, category):
    row = db.execute(
        "SELECT * FROM quality_criteria WHERE category=?", (category,)
    ).fetchone()
    if row:
        try:
            cfg = json.loads(row["criteria_json"])
            cfg["is_custom_threshold"] = bool(row["is_custom_threshold"])
            cfg["category"] = row["category"]
            return cfg
        except (ValueError, TypeError):
            pass
    fallback = dict(DEFAULT_QUALITY_CRITERIA.get(category) or DEFAULT_QUALITY_CRITERIA["Other"])
    fallback["is_custom_threshold"] = False
    fallback["category"] = category or "Other"
    return fallback


def _clamp(val, lo=0.0, hi=100.0):
    return max(lo, min(hi, float(val)))


def calculate_quality_score(category, data, criteria_cfg):
    """
    Transparent criteria-based quality scoring (0-100).
    Only scores criteria the seller actually supplied; weights are normalized
    across supplied criteria and coverage % is reported honestly.
    Returns (score_or_none, grade_str, breakdown_dict).
    """
    spec = get_category_quality_spec(category)
    weights = criteria_cfg.get("weights", {})
    items = []
    applicable_weight = 0.0
    provided_weight = 0.0
    weighted_earned = 0.0

    # 1. Purity %
    w_purity = float(weights.get("purity", 0) or 0)
    if w_purity > 0 and "purity_pct" in spec["quality_fields"]:
        applicable_weight += w_purity
        purity = data.get("purity_pct")
        if purity is not None:
            target = float(criteria_cfg.get("purity_target_pct", 95.0))
            if purity >= target:
                sub = 100.0
            else:
                sub = _clamp((purity / target) * 100.0 if target > 0 else 100.0)
            provided_weight += w_purity
            weighted_earned += sub * w_purity
            items.append({
                "criterion": "Purity",
                "value": f"{purity:g}%",
                "threshold": f"Target ≥ {target:g}%",
                "sub_score": round(sub, 1),
                "weight": w_purity,
            })

    # 2. Moisture %
    w_moist = float(weights.get("moisture", 0) or 0)
    if w_moist > 0 and "moisture_pct" in spec["quality_fields"]:
        applicable_weight += w_moist
        moist = data.get("moisture_pct")
        if moist is not None:
            ideal = float(criteria_cfg.get("moisture_ideal_max_pct", 12.0))
            hard = float(criteria_cfg.get("moisture_hard_max_pct", 30.0))
            if moist <= ideal:
                sub = 100.0
            elif moist >= hard or hard <= ideal:
                sub = 0.0 if moist >= hard else 100.0
            else:
                sub = _clamp(100.0 * (hard - moist) / (hard - ideal))
            provided_weight += w_moist
            weighted_earned += sub * w_moist
            items.append({
                "criterion": "Moisture",
                "value": f"{moist:g}%",
                "threshold": f"Ideal ≤ {ideal:g}% (max {hard:g}%)",
                "sub_score": round(sub, 1),
                "weight": w_moist,
            })

    # 3. Defect %
    w_def = float(weights.get("defect", 0) or 0)
    if w_def > 0 and "defect_pct" in spec["quality_fields"]:
        applicable_weight += w_def
        defect = data.get("defect_pct")
        if defect is not None:
            ok_max = float(criteria_cfg.get("defect_max_ok_pct", 5.0))
            hard_max = float(criteria_cfg.get("defect_hard_max_pct", 30.0))
            if defect <= ok_max:
                sub = 100.0
            elif defect >= hard_max or hard_max <= ok_max:
                sub = 0.0 if defect >= hard_max else 100.0
            else:
                sub = _clamp(100.0 * (hard_max - defect) / (hard_max - ok_max))
            provided_weight += w_def
            weighted_earned += sub * w_def
            items.append({
                "criterion": "Defects",
                "value": f"{defect:g}%",
                "threshold": f"Ideal ≤ {ok_max:g}% (max {hard_max:g}%)",
                "sub_score": round(sub, 1),
                "weight": w_def,
            })

    # 4. Product Condition
    w_cond = float(weights.get("condition", 0) or 0)
    if w_cond > 0:
        applicable_weight += w_cond
        cond = (data.get("condition") or "").strip()
        if cond in CONDITION_SCORES:
            sub = float(CONDITION_SCORES[cond])
            provided_weight += w_cond
            weighted_earned += sub * w_cond
            items.append({
                "criterion": "Condition",
                "value": cond,
                "threshold": "Condition rubric",
                "sub_score": round(sub, 1),
                "weight": w_cond,
            })

    # 5. Category-specific checks (e.g. Coconut fungal check, maturity, coir cleanliness)
    w_checks = float(weights.get("category_checks", 0) or 0)
    checks_meta = [c for c in spec.get("checks", []) if c.get("scores")]
    if w_checks > 0 and checks_meta:
        applicable_weight += w_checks
        provided_checks = data.get("category_checks") or {}
        check_scores = []
        detail_parts = []
        for c in checks_meta:
            val = provided_checks.get(c["key"], "")
            if val in c["scores"]:
                check_scores.append(float(c["scores"][val]))
                detail_parts.append(f"{c['label']}: {val}")
        if check_scores:
            sub = sum(check_scores) / len(check_scores)
            provided_weight += w_checks
            weighted_earned += sub * w_checks
            items.append({
                "criterion": f"{category} checks",
                "value": "; ".join(detail_parts),
                "threshold": "Category check rubric",
                "sub_score": round(sub, 1),
                "weight": w_checks,
            })

    # 6. Physical Measurements completeness (only counts if user gave at least one measurement)
    w_meas = float(weights.get("measurements", 0) or 0)
    relevant_m = spec.get("measurements", [])
    if w_meas > 0 and relevant_m:
        applicable_weight += w_meas
        filled_m = [k for k in relevant_m if data.get(k) is not None and data.get(k) > 0]
        if filled_m:
            sub = _clamp((len(filled_m) / len(relevant_m)) * 100.0)
            provided_weight += w_meas
            weighted_earned += sub * w_meas
            items.append({
                "criterion": "Measurements",
                "value": f"{len(filled_m)} / {len(relevant_m)} provided",
                "threshold": "Relevant dimensions recorded",
                "sub_score": round(sub, 1),
                "weight": w_meas,
            })

    if provided_weight <= 0:
        return None, "", {
            "criteria_label": criteria_cfg.get("label", "Configurable baseline"),
            "is_custom_threshold": bool(criteria_cfg.get("is_custom_threshold", False)),
            "coverage_pct": 0,
            "items": [],
        }

    score = round(_clamp(weighted_earned / provided_weight), 1)
    coverage_pct = round((provided_weight / applicable_weight) * 100.0) if applicable_weight > 0 else 100
    thresholds = criteria_cfg.get("grade_thresholds", {"A": 80, "B": 60, "C": 40})
    if score >= float(thresholds.get("A", 80)):
        grade = "A"
    elif score >= float(thresholds.get("B", 60)):
        grade = "B"
    elif score >= float(thresholds.get("C", 40)):
        grade = "C"
    else:
        grade = "D"

    return score, grade, {
        "criteria_label": criteria_cfg.get("label", "Configurable baseline"),
        "is_custom_threshold": bool(criteria_cfg.get("is_custom_threshold", False)),
        "coverage_pct": coverage_pct,
        "grade_thresholds": thresholds,
        "items": items,
    }


def determine_verification_level(evidence_count, current_level="Seller Declared"):
    """
    Strictly honest verification state machine:
    - Never self-upgrades to 'Independently Verified' (admin-only).
    - Automatically moves between 'Seller Declared' and 'Evidence Supported'
      based on whether quality evidence photos are attached.
    """
    if current_level == "Independently Verified":
        return "Independently Verified"
    return "Evidence Supported" if evidence_count > 0 else "Seller Declared"


def save_quality_details(db, listing_id, category, form, files, user_id):
    """
    Parse, validate, score, and persist seller-entered Product Quality Details
    plus optional Quality Evidence photo uploads. Returns (error_message_or_none).
    """
    spec = get_category_quality_spec(category)
    parsed = {}

    for field in MEASUREMENT_FIELD_META:
        raw = form.get(f"q_{field}", "")
        if str(raw).strip() == "":
            parsed[field] = None
        else:
            val = parse_float(raw)
            if val is None or val < 0:
                return f"Please enter a valid non-negative number for {MEASUREMENT_FIELD_META[field]['label']}."
            parsed[field] = round(val, 3)

    for pct_field, label in (
        ("moisture_pct", "Moisture %"),
        ("purity_pct", "Purity %"),
        ("defect_pct", "Defect %"),
    ):
        raw = form.get(f"q_{pct_field}", "")
        if str(raw).strip() == "":
            parsed[pct_field] = None
        else:
            val = parse_float(raw)
            if val is None or not (0 <= val <= 100):
                return f"{label} must be between 0 and 100."
            parsed[pct_field] = round(val, 2)

    colour_appearance = form.get("q_colour_appearance", "").strip()
    condition = form.get("q_condition", "").strip()
    if condition and condition not in QUALITY_CONDITIONS:
        condition = ""
    declared_grade = form.get("q_declared_grade", "").strip().upper()
    if declared_grade not in QUALITY_GRADES:
        declared_grade = ""

    # Category-specific checks
    category_checks = {}
    for chk in spec.get("checks", []):
        raw_val = form.get(f"q_check_{chk['key']}", "").strip()
        if raw_val != "":
            if chk["type"] == "number":
                num_val = parse_float(raw_val)
                if num_val is None or num_val < 0:
                    return f"Please enter a valid non-negative number for {chk['label']}."
                category_checks[chk["key"]] = round(num_val, 2)
            elif chk["type"] == "select" and raw_val in chk.get("options", []):
                category_checks[chk["key"]] = raw_val

    parsed["colour_appearance"] = colour_appearance
    parsed["condition"] = condition
    parsed["declared_grade"] = declared_grade
    parsed["category_checks"] = category_checks

    # Save any newly uploaded quality evidence photos
    evidence_files = files.getlist("evidence_images") if files else []
    evidence_type = form.get("evidence_type", "Physical Condition").strip()
    if evidence_type not in EVIDENCE_TYPES:
        evidence_type = "Physical Condition"
    evidence_caption = form.get("evidence_caption", "").strip()

    saved_filenames = []
    for ef in evidence_files:
        if ef and ef.filename:
            saved = save_uploaded_image(ef)
            if saved is None:
                for fn in saved_filenames:
                    delete_uploaded_image(fn)
                return "Invalid evidence image format. Please upload PNG, JPG, JPEG, or WebP."
            saved_filenames.append(saved)

    for fn in saved_filenames:
        db.execute(
            """INSERT INTO quality_evidence (listing_id, image_filename, caption, evidence_type, uploaded_by)
               VALUES (?, ?, ?, ?, ?)""",
            (listing_id, fn, evidence_caption, evidence_type, user_id),
        )

    has_any_quality = any([
        colour_appearance,
        condition,
        declared_grade,
        bool(category_checks),
        any(parsed[f] is not None for f in MEASUREMENT_FIELD_META),
        parsed["moisture_pct"] is not None,
        parsed["purity_pct"] is not None,
        parsed["defect_pct"] is not None,
    ])
    evidence_count = db.execute(
        "SELECT COUNT(*) FROM quality_evidence WHERE listing_id=?", (listing_id,)
    ).fetchone()[0]
    existing = db.execute(
        "SELECT * FROM product_quality WHERE listing_id=?", (listing_id,)
    ).fetchone()

    # Skip creating an empty row if seller left every quality field blank and uploaded no evidence
    if not has_any_quality and evidence_count == 0 and not existing:
        return None

    criteria_cfg = get_quality_criteria(db, category)
    score, computed_grade, breakdown = calculate_quality_score(category, parsed, criteria_cfg)
    current_verif = existing["verification_level"] if existing else "Seller Declared"
    new_verif = determine_verification_level(evidence_count, current_verif)

    # If a seller edits key quality specs on an Independently Verified listing, downgrade honestly to re-verify!
    if existing and existing["verification_level"] == "Independently Verified":
        changed = any([
            existing["moisture_pct"] != parsed["moisture_pct"],
            existing["purity_pct"] != parsed["purity_pct"],
            existing["defect_pct"] != parsed["defect_pct"],
            (existing["condition"] or "") != condition,
            (existing["declared_grade"] or "") != declared_grade,
            (existing["category_checks_json"] or "{}") != json.dumps(category_checks),
        ])
        if changed:
            new_verif = "Evidence Supported" if evidence_count > 0 else "Seller Declared"

    if existing:
        db.execute(
            """UPDATE product_quality
               SET height_cm=?, width_cm=?, length_cm=?, weight_kg=?, diameter_cm=?, thickness_mm=?,
                   colour_appearance=?, moisture_pct=?, purity_pct=?, defect_pct=?,
                   condition=?, declared_grade=?, category_checks_json=?,
                   quality_score=?, computed_grade=?, score_breakdown_json=?,
                   verification_level=?, updated_at=CURRENT_TIMESTAMP
               WHERE listing_id=?""",
            (
                parsed["height_cm"], parsed["width_cm"], parsed["length_cm"],
                parsed["weight_kg"], parsed["diameter_cm"], parsed["thickness_mm"],
                colour_appearance, parsed["moisture_pct"], parsed["purity_pct"], parsed["defect_pct"],
                condition, declared_grade, json.dumps(category_checks),
                score, computed_grade, json.dumps(breakdown),
                new_verif, listing_id,
            ),
        )
    else:
        db.execute(
            """INSERT INTO product_quality (
                   listing_id, height_cm, width_cm, length_cm, weight_kg, diameter_cm, thickness_mm,
                   colour_appearance, moisture_pct, purity_pct, defect_pct,
                   condition, declared_grade, category_checks_json,
                   quality_score, computed_grade, score_breakdown_json, verification_level
               ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                listing_id,
                parsed["height_cm"], parsed["width_cm"], parsed["length_cm"],
                parsed["weight_kg"], parsed["diameter_cm"], parsed["thickness_mm"],
                colour_appearance, parsed["moisture_pct"], parsed["purity_pct"], parsed["defect_pct"],
                condition, declared_grade, json.dumps(category_checks),
                score, computed_grade, json.dumps(breakdown), new_verif,
            ),
        )
    return None


def get_listing_quality_report(db, listing_id, category):
    """Build a complete structured Product Quality Report for a listing detail / edit page."""
    row = db.execute("SELECT * FROM product_quality WHERE listing_id=?", (listing_id,)).fetchone()
    evidence = db.execute(
        "SELECT * FROM quality_evidence WHERE listing_id=? ORDER BY created_at DESC", (listing_id,)
    ).fetchall()
    spec = get_category_quality_spec(category)

    if not row and not evidence:
        return None

    data = dict(row) if row else {
        "listing_id": listing_id,
        "verification_level": "Evidence Supported" if evidence else "Seller Declared",
        "quality_score": None,
        "computed_grade": "",
        "declared_grade": "",
        "condition": "",
        "colour_appearance": "",
        "moisture_pct": None,
        "purity_pct": None,
        "defect_pct": None,
        "category_checks_json": "{}",
        "score_breakdown_json": "{}",
        "verification_notes": "",
        "verified_at": None,
    }
    try:
        checks = json.loads(data.get("category_checks_json") or "{}")
    except (ValueError, TypeError):
        checks = {}
    try:
        breakdown = json.loads(data.get("score_breakdown_json") or "{}")
    except (ValueError, TypeError):
        breakdown = {}

    # Format entered measurements cleanly
    measurements = []
    for key, meta in MEASUREMENT_FIELD_META.items():
        val = data.get(key)
        if val is not None:
            measurements.append({
                "key": key,
                "label": meta["label"],
                "value": f"{val:g} {meta['unit']}",
            })

    # Format category-specific check labels
    labeled_checks = []
    for chk in spec.get("checks", []):
        val = checks.get(chk["key"])
        if val not in (None, ""):
            labeled_checks.append({"label": chk["label"], "value": str(val)})

    verifier_name = ""
    if data.get("verified_by"):
        vrow = db.execute("SELECT name, business FROM users WHERE id=?", (data["verified_by"],)).fetchone()
        if vrow:
            verifier_name = f"{vrow['name']} ({vrow['business']})"

    data["checks"] = checks
    data["labeled_checks"] = labeled_checks
    data["measurements"] = measurements
    data["breakdown"] = breakdown
    data["evidence"] = [dict(e) for e in evidence]
    data["evidence_count"] = len(evidence)
    data["verifier_name"] = verifier_name
    return data


def attach_quality_summaries(db, listings):
    """Attach compact quality & verification fields to a list of enriched listing dicts."""
    if not listings:
        return listings
    ids = [item["id"] for item in listings]
    placeholders = ",".join("?" for _ in ids)
    qrows = db.execute(
        f"SELECT * FROM product_quality WHERE listing_id IN ({placeholders})", ids
    ).fetchall()
    qmap = {r["listing_id"]: dict(r) for r in qrows}
    ecounts = db.execute(
        f"SELECT listing_id, COUNT(*) AS cnt FROM quality_evidence WHERE listing_id IN ({placeholders}) GROUP BY listing_id",
        ids,
    ).fetchall()
    emap = {r["listing_id"]: r["cnt"] for r in ecounts}

    for item in listings:
        q = qmap.get(item["id"])
        ev_cnt = emap.get(item["id"], 0)
        if q:
            dims = []
            for k, short in (("length_cm", "L"), ("width_cm", "W"), ("height_cm", "H"), ("diameter_cm", "Ø")):
                if q.get(k) is not None:
                    dims.append(f"{short} {q[k]:g} cm")
            if q.get("thickness_mm") is not None:
                dims.append(f"T {q['thickness_mm']:g} mm")
            if q.get("weight_kg") is not None:
                dims.append(f"{q['weight_kg']:g} kg")
            item["quality_report"] = {
                "quality_score": q.get("quality_score"),
                "computed_grade": q.get("computed_grade") or "",
                "declared_grade": q.get("declared_grade") or "",
                "condition": q.get("condition") or "",
                "colour_appearance": q.get("colour_appearance") or "",
                "moisture_pct": q.get("moisture_pct"),
                "purity_pct": q.get("purity_pct"),
                "defect_pct": q.get("defect_pct"),
                "verification_level": q.get("verification_level") or "Seller Declared",
                "evidence_count": ev_cnt,
                "dimensions_summary": " · ".join(dims),
            }
        elif ev_cnt > 0:
            item["quality_report"] = {
                "quality_score": None,
                "computed_grade": "",
                "declared_grade": "",
                "condition": "",
                "colour_appearance": "",
                "moisture_pct": None,
                "purity_pct": None,
                "defect_pct": None,
                "verification_level": "Evidence Supported",
                "evidence_count": ev_cnt,
                "dimensions_summary": "",
            }
        else:
            item["quality_report"] = None
    return listings


def recalculate_category_scores(db, category):
    """Recompute stored scores for all listings in a category after admin updates criteria."""
    criteria_cfg = get_quality_criteria(db, category)
    rows = db.execute(
        """SELECT pq.* FROM product_quality pq
           JOIN listings l ON l.id=pq.listing_id
           WHERE l.category=?""",
        (category,),
    ).fetchall()
    for r in rows:
        try:
            checks = json.loads(r["category_checks_json"] or "{}")
        except (ValueError, TypeError):
            checks = {}
        data = {
            "height_cm": r["height_cm"],
            "width_cm": r["width_cm"],
            "length_cm": r["length_cm"],
            "weight_kg": r["weight_kg"],
            "diameter_cm": r["diameter_cm"],
            "thickness_mm": r["thickness_mm"],
            "moisture_pct": r["moisture_pct"],
            "purity_pct": r["purity_pct"],
            "defect_pct": r["defect_pct"],
            "condition": r["condition"],
            "category_checks": checks,
        }
        score, grade, breakdown = calculate_quality_score(category, data, criteria_cfg)
        db.execute(
            """UPDATE product_quality
               SET quality_score=?, computed_grade=?, score_breakdown_json=?, updated_at=CURRENT_TIMESTAMP
               WHERE id=?""",
            (score, grade, json.dumps(breakdown), r["id"]),
        )


# ---------------------------------------------------------------------------
# Real-Time Order Tracking & Delivery Management
# ---------------------------------------------------------------------------

TRACKING_STATUSES = [
    "Order Placed",
    "Order Confirmed",
    "Ready for Dispatch",
    "Shipped",
    "In Transit",
    "Out for Delivery",
    "Delivered",
]

TRACKING_STATUS_NOTIFY = {
    "Order Confirmed": ("Order confirmed", "Your order {code} has been confirmed and tracking ({trk}) is ready."),
    "Ready for Dispatch": ("Ready for dispatch", "Shipment {trk} for order {code} is packed and ready for dispatch."),
    "Shipped": ("Product dispatched", "Shipment {trk} for order {code} has been dispatched / picked up."),
    "In Transit": ("Shipment in transit", "Shipment {trk} for order {code} is now in transit."),
    "Out for Delivery": ("Out for delivery", "Shipment {trk} for order {code} is out for delivery!"),
    "Delivered": ("Order delivered", "Shipment {trk} for order {code} has been marked Delivered. Live location sharing is now stopped."),
}


def generate_tracking_id(request_id):
    return f"TRK-{datetime.now().year}-{request_id:04d}"


def _tracking_status_index(status):
    try:
        return TRACKING_STATUSES.index(status)
    except ValueError:
        return 0


def ensure_shipment_for_request(db, request_id, initial_status="Order Placed"):
    """Return existing shipment row for request_id, or create it from order/user coordinates."""
    existing = db.execute("SELECT * FROM shipments WHERE request_id=?", (request_id,)).fetchone()
    if existing:
        return existing

    info = db.execute(
        """SELECT mr.id, mr.pickup_date, mr.created_at,
                  l.location AS listing_location, l.latitude AS listing_lat, l.longitude AS listing_lng,
                  sup.location AS sup_location, sup.latitude AS sup_lat, sup.longitude AS sup_lng,
                  buy.location AS buy_location, buy.latitude AS buy_lat, buy.longitude AS buy_lng
           FROM material_requests mr
           JOIN listings l ON l.id=mr.listing_id
           JOIN users sup ON sup.id=l.supplier_id
           JOIN users buy ON buy.id=mr.buyer_id
           WHERE mr.id=?""",
        (request_id,),
    ).fetchone()
    if not info:
        return None

    year = (info["created_at"] or str(datetime.now().year))[:4]
    tracking_id = f"TRK-{year}-{request_id:04d}"
    pickup_loc = info["listing_location"] or info["sup_location"] or ""
    pickup_lat = info["listing_lat"] if info["listing_lat"] is not None else info["sup_lat"]
    pickup_lng = info["listing_lng"] if info["listing_lng"] is not None else info["sup_lng"]
    delivery_loc = info["buy_location"] or ""
    delivery_lat = info["buy_lat"]
    delivery_lng = info["buy_lng"]

    cur = db.execute(
        """INSERT INTO shipments (
               request_id, tracking_id, current_status,
               pickup_location, pickup_lat, pickup_lng,
               delivery_location, delivery_lat, delivery_lng,
               estimated_delivery_date
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            request_id, tracking_id, initial_status,
            pickup_loc, pickup_lat, pickup_lng,
            delivery_loc, delivery_lat, delivery_lng,
            info["pickup_date"] or "",
        ),
    )
    shipment_id = cur.lastrowid
    db.execute(
        """INSERT INTO shipment_events (shipment_id, status, location_label, source, note, updated_by_label, created_at)
           VALUES (?, ?, ?, 'system', 'Order tracking record initialized.', 'System', ?)""",
        (shipment_id, initial_status, pickup_loc, info["created_at"]),
    )
    return db.execute("SELECT * FROM shipments WHERE id=?", (shipment_id,)).fetchone()


def record_shipment_status(
    db,
    shipment_row,
    new_status,
    location_label="",
    note="",
    source="manual",
    updated_by=None,
    updated_by_label="",
    notify=True,
    exchange_code="",
    buyer_id=None,
    supplier_id=None,
    notify_link="",
    lat=None,
    lng=None,
):
    """Advance/update a shipment status, log event history, enforce stop-sharing on Delivered, and notify parties."""
    if new_status not in TRACKING_STATUSES:
        return False
    if source not in ("system", "manual", "gps"):
        source = "manual"

    is_delivered = new_status == "Delivered"
    loc_label = (location_label or "").strip() or (shipment_row["current_location_label"] or "")

    # Stop location sharing and revoke courier link immediately after delivery!
    sharing_flag = 0 if is_delivered else shipment_row["location_sharing_enabled"]
    courier_token = "" if is_delivered else (shipment_row["courier_share_token"] or "")
    delivered_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S") if is_delivered else shipment_row["delivered_at"]

    if lat is not None and lng is not None:
        loc_src = source if source in ("manual", "gps") else "manual"
        db.execute(
            """UPDATE shipments
               SET current_status=?,
                   current_location_label=?,
                   current_lat=?, current_lng=?,
                   location_source=?,
                   last_location_update=CURRENT_TIMESTAMP,
                   location_sharing_enabled=?,
                   courier_share_token=?,
                   delivered_at=?,
                   updated_at=CURRENT_TIMESTAMP
               WHERE id=?""",
            (new_status, loc_label, lat, lng, loc_src, sharing_flag, courier_token, delivered_at, shipment_row["id"]),
        )
    elif location_label:
        loc_src = source if source in ("manual", "gps") else (shipment_row["location_source"] or "none")
        db.execute(
            """UPDATE shipments
               SET current_status=?,
                   current_location_label=?,
                   location_source=CASE WHEN location_source='gps' THEN 'gps' ELSE ? END,
                   last_location_update=CASE WHEN ? IN ('manual', 'gps') THEN CURRENT_TIMESTAMP ELSE last_location_update END,
                   location_sharing_enabled=?,
                   courier_share_token=?,
                   delivered_at=?,
                   updated_at=CURRENT_TIMESTAMP
               WHERE id=?""",
            (new_status, loc_label, loc_src, source, sharing_flag, courier_token, delivered_at, shipment_row["id"]),
        )
    else:
        db.execute(
            """UPDATE shipments
               SET current_status=?,
                   location_sharing_enabled=?,
                   courier_share_token=?,
                   delivered_at=?,
                   updated_at=CURRENT_TIMESTAMP
               WHERE id=?""",
            (new_status, sharing_flag, courier_token, delivered_at, shipment_row["id"]),
        )

    db.execute(
        """INSERT INTO shipment_events
           (shipment_id, status, location_label, latitude, longitude, source, note, updated_by, updated_by_label)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            shipment_row["id"],
            new_status,
            loc_label,
            lat,
            lng,
            source,
            (note or "").strip(),
            updated_by,
            updated_by_label or "",
        ),
    )

    if notify and new_status in TRACKING_STATUS_NOTIFY:
        title, tmpl = TRACKING_STATUS_NOTIFY[new_status]
        msg = tmpl.format(code=exchange_code, trk=shipment_row["tracking_id"])
        if note:
            msg = f"{msg} — {note.strip()}"
        for uid in {buyer_id, supplier_id}:
            if uid and uid != updated_by:
                add_notification(db, uid, title, msg, "tracking", notify_link)
            elif uid == updated_by and new_status in ("Delivered", "Shipped"):
                add_notification(db, uid, title, msg, "tracking", notify_link)
    return True


def update_shipment_location(
    db,
    shipment_row,
    lat,
    lng,
    location_label="",
    source="gps",
    note="",
    updated_by=None,
    updated_by_label="",
):
    """Persist a real GPS or manual shipment coordinate update (refuses after Delivered)."""
    if shipment_row["current_status"] == "Delivered":
        return False, "Location sharing is stopped because this order has already been delivered."
    if source not in ("gps", "manual"):
        source = "manual"
    loc_label = (location_label or "").strip() or f"{lat:.4f}, {lng:.4f}"

    db.execute(
        """UPDATE shipments
           SET current_lat=?,
               current_lng=?,
               current_location_label=?,
               location_source=?,
               last_location_update=CURRENT_TIMESTAMP,
               updated_at=CURRENT_TIMESTAMP
           WHERE id=?""",
        (lat, lng, loc_label, source, shipment_row["id"]),
    )
    db.execute(
        """INSERT INTO shipment_events
           (shipment_id, status, location_label, latitude, longitude, source, note, updated_by, updated_by_label)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            shipment_row["id"],
            shipment_row["current_status"],
            loc_label,
            lat,
            lng,
            source,
            (note or "").strip() or ("Live GPS location update" if source == "gps" else "Manual location update"),
            updated_by,
            updated_by_label or "",
        ),
    )
    return True, None


def get_shipment_bundle(db, request_id):
    """Return shipment dict + timeline milestones + full history + GPS route breadcrumbs."""
    shipment = ensure_shipment_for_request(db, request_id)
    if not shipment:
        return None
    sdict = dict(shipment)
    events = [
        dict(e)
        for e in db.execute(
            "SELECT * FROM shipment_events WHERE shipment_id=? ORDER BY created_at DESC, id DESC",
            (sdict["id"],),
        ).fetchall()
    ]

    # Map earliest timestamp per milestone for the 7-step visual timeline
    status_times = {}
    for ev in reversed(events):
        if ev["status"] not in status_times:
            status_times[ev["status"]] = ev["created_at"]

    current_idx = _tracking_status_index(sdict["current_status"])
    timeline = []
    for i, st in enumerate(TRACKING_STATUSES):
        timeline.append({
            "step": i + 1,
            "status": st,
            "state": "done" if i < current_idx else ("current" if i == current_idx else "pending"),
            "timestamp": status_times.get(st, ""),
        })

    # Real chronological GPS/manual coordinate breadcrumbs (for route polyline)
    route_points = [
        {"lat": ev["latitude"], "lng": ev["longitude"], "label": ev["location_label"], "source": ev["source"], "time": ev["created_at"]}
        for ev in reversed(events)
        if ev["latitude"] is not None and ev["longitude"] is not None
    ]

    sdict["progress_pct"] = round(((current_idx + 1) / len(TRACKING_STATUSES)) * 100)
    sdict["is_delivered"] = sdict["current_status"] == "Delivered"
    return {
        "shipment": sdict,
        "events": events,
        "timeline": timeline,
        "route_points": route_points,
    }


def attach_shipment_summaries(db, request_rows):
    """Attach compact shipment status/tracking info to incoming/outgoing dashboard rows."""
    result = []
    for row in request_rows:
        item = dict(row)
        sh = db.execute("SELECT * FROM shipments WHERE request_id=?", (item["id"],)).fetchone()
        if sh:
            idx = _tracking_status_index(sh["current_status"])
            item["tracking_id"] = sh["tracking_id"]
            item["shipment_status"] = sh["current_status"]
            item["shipment_progress"] = round(((idx + 1) / len(TRACKING_STATUSES)) * 100)
            item["estimated_delivery_date"] = sh["estimated_delivery_date"] or ""
            item["current_location_label"] = sh["current_location_label"] or ""
            item["last_location_update"] = sh["last_location_update"] or ""
            item["location_source"] = sh["location_source"] or "none"
            item["location_sharing_enabled"] = bool(sh["location_sharing_enabled"])
            item["delivered_at"] = sh["delivered_at"] or ""
            item["has_shipment"] = True
        else:
            item["tracking_id"] = ""
            item["shipment_status"] = ""
            item["shipment_progress"] = 0
            item["estimated_delivery_date"] = ""
            item["current_location_label"] = ""
            item["last_location_update"] = ""
            item["location_source"] = "none"
            item["location_sharing_enabled"] = False
            item["delivered_at"] = ""
            item["has_shipment"] = False
        result.append(item)
    return result
