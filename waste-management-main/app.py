import csv
import io
import json
import os
import secrets
import sqlite3
from datetime import datetime
from functools import wraps

from flask import (
    Flask,
    Response,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

from helpers import (
    CATEGORY_QUALITY_SPECS,
    DB_PATH,
    EVIDENCE_TYPES,
    MEASUREMENT_FIELD_META,
    QUALITY_CONDITIONS,
    QUALITY_GRADES,
    TRACKING_STATUSES,
    add_notification,
    attach_quality_summaries,
    attach_shipment_summaries,
    compute_match_score,
    delete_uploaded_image,
    determine_verification_level,
    ensure_shipment_for_request,
    generate_csrf_token,
    generate_exchange_code,
    get_category_icon,
    get_db,
    get_listing_quality_report,
    get_quality_criteria,
    get_shipment_bundle,
    haversine_km,
    init_db,
    init_storedetails_db,
    notify_matching_buyers,
    parse_coords,
    parse_float,
    recalculate_category_scores,
    record_auth_event,
    record_shipment_status,
    save_quality_details,
    save_uploaded_image,
    update_shipment_location,
)

app = Flask(__name__, template_folder=".")
app.secret_key = os.environ.get("SECRET_KEY", "waste2worth-dev-secret-change-in-production")
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16 MB total upload limit (main + quality evidence photos)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

UNITS = ["kg", "tonnes", "litres", "pieces", "metres", "boxes"]
LISTING_STATUSES = ["Available", "Reserved", "Unavailable"]
REPORT_REASONS = [
    "Misleading description or quantity",
    "Hazardous or prohibited material",
    "Incorrect category or location",
    "Suspected spam or duplicate",
    "Inappropriate content",
]

# Simple unit-to-kg conversion table for clearly labeled *estimated* waste diversion (weight units ONLY)
UNIT_TO_KG_ESTIMATE = {"kg": 1.0, "tonnes": 1000.0}


# ---------------------------------------------------------------------------
# Request hooks, auth helpers & template context
# ---------------------------------------------------------------------------

def current_user():
    if "user_id" not in session:
        return None
    if hasattr(g, "_current_user"):
        return g._current_user
    with get_db() as db:
        user = db.execute("SELECT * FROM users WHERE id=?", (session["user_id"],)).fetchone()
    if user and not user["is_active"]:
        session.clear()
        g._current_user = None
        return None
    g._current_user = user
    return user


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not current_user():
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login", next=request.path))
        return fn(*args, **kwargs)
    return wrapper


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = current_user()
        if not user:
            flash("Please log in as an administrator.", "warning")
            return redirect(url_for("login", next=request.path))
        if user["role"] != "admin":
            abort(403)
        return fn(*args, **kwargs)
    return wrapper


def check_csrf():
    session_token = session.get("_csrf_token")
    form_token = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
    if not session_token or not form_token or session_token != form_token:
        abort(400)


@app.before_request
def protect_post_requests():
    if request.method == "POST":
        # Driver live-location endpoint authenticates via its active 256-bit share token instead of session cookie
        if request.endpoint == "driver_push_location":
            return
        check_csrf()


@app.context_processor
def inject_globals():
    user = current_user()
    unread_count = 0
    favorite_ids = set()
    category_icons = {}
    with get_db() as db:
        for row in db.execute("SELECT name, icon FROM categories").fetchall():
            category_icons[row["name"]] = row["icon"]
        if user:
            unread_count = db.execute(
                "SELECT COUNT(*) FROM notifications WHERE user_id=? AND is_read=0", (user["id"],)
            ).fetchone()[0]
            favorite_ids = {
                r["listing_id"]
                for r in db.execute("SELECT listing_id FROM favorites WHERE user_id=?", (user["id"],)).fetchall()
            }
    return {
        "current_user": user,
        "unread_count": unread_count,
        "favorite_ids": favorite_ids,
        "category_icons": category_icons,
        "cat_icon": lambda name: get_category_icon(name, category_icons),
        "csrf_token": generate_csrf_token(session),
    }


def _enrich_listings(rows, user=None, buyer_coords=None, buyer_prefs=None):
    """Attach real Haversine distance (if coordinates exist) and rule-based match info."""
    coords = buyer_coords
    prefs = buyer_prefs
    if user:
        if coords is None:
            coords = (user["latitude"], user["longitude"])
        if prefs is None:
            prefs = {
                "categories": [c.strip() for c in (user["preferred_categories"] or "").split(",") if c.strip()],
                "min_qty": user["preferred_min_qty"],
                "max_price": user["preferred_max_price"],
                "max_radius_km": user["preferred_radius_km"],
                "location": user["location"],
            }
    enriched = []
    for r in rows:
        item = dict(r)
        match = compute_match_score(r, buyer_prefs=prefs, buyer_coords=coords)
        item["distance_km"] = match["distance_km"]
        item["match_score"] = match["score"]
        item["match_reasons"] = match["reasons"]
        enriched.append(item)
    return enriched


def _fetch_categories(db):
    return db.execute("SELECT * FROM categories ORDER BY name").fetchall()


def _base_listing_select():
    return """
        SELECT l.*,
               u.business,
               u.name AS contact_name,
               u.location AS business_location,
               u.verification_status AS supplier_verified,
               COALESCE((SELECT AVG(r.rating) FROM reviews r WHERE r.reviewee_id=u.id), 0) AS supplier_rating,
               (SELECT COUNT(*) FROM reviews r WHERE r.reviewee_id=u.id) AS supplier_review_count
        FROM listings l
        JOIN users u ON u.id=l.supplier_id
    """


def _impact_metrics(db):
    """Compute honest environmental and activity statistics from completed exchanges."""
    summary = db.execute(
        """SELECT COUNT(*) AS exchanges,
                  COALESCE(SUM(requested_quantity), 0) AS total_units
           FROM material_requests WHERE status='Completed'"""
    ).fetchone()

    business_count = db.execute(
        "SELECT COUNT(*) FROM users WHERE role != 'admin' AND is_active=1"
    ).fetchone()[0]

    available_stats = db.execute(
        """SELECT COUNT(*) AS listing_count, COALESCE(SUM(quantity), 0) AS quantity
           FROM listings WHERE status='Available'"""
    ).fetchone()

    # Exact unit-separated totals (never pretend litres == kg!)
    by_unit = db.execute(
        """SELECT l.unit, COALESCE(SUM(mr.requested_quantity), 0) AS amount, COUNT(*) AS exchanges
           FROM material_requests mr
           JOIN listings l ON l.id=mr.listing_id
           WHERE mr.status='Completed'
           GROUP BY l.unit ORDER BY amount DESC"""
    ).fetchall()

    # Estimated waste diverted strictly from weight units (kg + tonnes)
    est_kg = 0.0
    non_weight_units = []
    for row in by_unit:
        factor = UNIT_TO_KG_ESTIMATE.get(row["unit"])
        if factor is not None:
            est_kg += float(row["amount"]) * factor
        else:
            non_weight_units.append(f"{row['amount']:.2f} {row['unit']}")

    categories = db.execute(
        """SELECT l.category, l.unit, SUM(mr.requested_quantity) AS amount, COUNT(*) AS exchanges
           FROM material_requests mr
           JOIN listings l ON l.id=mr.listing_id
           WHERE mr.status='Completed'
           GROUP BY l.category, l.unit
           ORDER BY amount DESC"""
    ).fetchall()

    # Category totals for chart (grouped by category, exchange count + weight-only kg)
    cat_chart_map = {}
    for row in categories:
        entry = cat_chart_map.setdefault(row["category"], {"category": row["category"], "exchanges": 0, "kg": 0.0, "units": 0.0})
        entry["exchanges"] += row["exchanges"]
        entry["units"] += float(row["amount"])
        if row["unit"] in UNIT_TO_KG_ESTIMATE:
            entry["kg"] += float(row["amount"]) * UNIT_TO_KG_ESTIMATE[row["unit"]]
    cat_chart = sorted(cat_chart_map.values(), key=lambda x: (x["kg"], x["exchanges"]), reverse=True)

    # Monthly trend (last 12 months)
    monthly = db.execute(
        """SELECT strftime('%Y-%m', COALESCE(mr.completed_at, mr.created_at)) AS period,
                  COUNT(*) AS exchanges,
                  SUM(CASE WHEN l.unit='kg' THEN mr.requested_quantity
                           WHEN l.unit='tonnes' THEN mr.requested_quantity * 1000
                           ELSE 0 END) AS weight_kg
           FROM material_requests mr
           JOIN listings l ON l.id=mr.listing_id
           WHERE mr.status='Completed'
           GROUP BY period
           ORDER BY period ASC
           LIMIT 12"""
    ).fetchall()

    # Yearly trend
    yearly = db.execute(
        """SELECT strftime('%Y', COALESCE(mr.completed_at, mr.created_at)) AS period,
                  COUNT(*) AS exchanges,
                  SUM(CASE WHEN l.unit='kg' THEN mr.requested_quantity
                           WHEN l.unit='tonnes' THEN mr.requested_quantity * 1000
                           ELSE 0 END) AS weight_kg
           FROM material_requests mr
           JOIN listings l ON l.id=mr.listing_id
           WHERE mr.status='Completed'
           GROUP BY period
           ORDER BY period ASC"""
    ).fetchall()

    # Count available listings by category for marketplace chart when exchanges are still growing
    active_by_cat = db.execute(
        "SELECT category, COUNT(*) AS count FROM listings WHERE status='Available' GROUP BY category ORDER BY count DESC"
    ).fetchall()

    return {
        "exchanges": summary["exchanges"],
        "total_units": float(summary["total_units"]),
        "business_count": business_count,
        "listing_count": available_stats["listing_count"],
        "listed_qty": float(available_stats["quantity"]),
        "est_kg_diverted": round(est_kg, 2),
        "non_weight_units": non_weight_units,
        "by_unit": by_unit,
        "categories": categories,
        "cat_chart": cat_chart,
        "monthly": [dict(r) for r in monthly],
        "yearly": [dict(r) for r in yearly],
        "active_by_cat": [dict(r) for r in active_by_cat],
    }


# ---------------------------------------------------------------------------
# Phase 1: Homepage & Public Discovery
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    user = current_user()
    with get_db() as db:
        raw_listings = db.execute(
            _base_listing_select() + " WHERE l.status='Available' AND u.is_active=1 ORDER BY l.created_at DESC LIMIT 6"
        ).fetchall()
        categories = _fetch_categories(db)
        metrics = _impact_metrics(db)

    featured = _enrich_listings(raw_listings[:3], user=user)
    nearby = []
    if user and user["latitude"] is not None and user["longitude"] is not None:
        all_enriched = _enrich_listings(raw_listings, user=user)
        with_dist = [l for l in all_enriched if l["distance_km"] is not None]
        with_dist.sort(key=lambda x: x["distance_km"])
        nearby = with_dist[:3]

    return render_template(
        "index.html",
        listings=featured,
        nearby=nearby,
        categories=categories,
        metrics=metrics,
    )


# ---------------------------------------------------------------------------
# Phase 1 & 2: Authentication, Business Profiles & Verification
# ---------------------------------------------------------------------------

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        role = request.form.get("role", "")
        business = request.form.get("business", "").strip()
        location = request.form.get("location", "").strip()
        phone = request.form.get("phone", "").strip()
        lat, lng = parse_coords(request.form.get("latitude"), request.form.get("longitude"))

        if not all([name, email, password, role, business, location]):
            flash("Please complete every required field.", "danger")
            return render_template("register.html")
        if len(password) < 6:
            flash("Password must contain at least 6 characters.", "danger")
            return render_template("register.html")
        if role not in ("supplier", "buyer", "both"):
            abort(400)
        try:
            password_hash = generate_password_hash(password)
            with get_db() as db:
                cur = db.execute(
                    """INSERT INTO users(name,email,password_hash,role,business,location,phone,latitude,longitude)
                       VALUES(?,?,?,?,?,?,?,?,?)""",
                    (name, email, password_hash, role, business, location, phone, lat, lng),
                )
                uid = cur.lastrowid
                add_notification(
                    db,
                    uid,
                    "Welcome to Waste2Worth",
                    "Complete your business profile and location pin to unlock accurate nearby recommendations.",
                    "info",
                    url_for("profile"),
                )
                session.clear()
                session["user_id"] = uid
            record_auth_event(
                "signup",
                email=email,
                user_id=uid,
                name=name,
                password_hash=password_hash,
                role=role,
                business=business,
                location=location,
                phone=phone,
                status="success",
                ip_address=request.remote_addr or "",
                user_agent=request.headers.get("User-Agent", ""),
            )
            flash("Your account has been created. Complete your profile to get matched faster!", "success")
            return redirect(url_for("dashboard"))
        except sqlite3.IntegrityError:
            flash("That email is already registered. Please log in.", "danger")
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        with get_db() as db:
            user = db.execute("SELECT * FROM users WHERE LOWER(email)=?", (email,)).fetchone()
        if user and not user["is_active"]:
            record_auth_event(
                "login",
                email=email,
                user_id=user["id"],
                name=user["name"],
                role=user["role"],
                business=user["business"],
                location=user["location"],
                phone=user["phone"] or "",
                status="deactivated",
                ip_address=request.remote_addr or "",
                user_agent=request.headers.get("User-Agent", ""),
            )
            flash("This account has been deactivated by an administrator.", "danger")
            return render_template("login.html")
        if user and check_password_hash(user["password_hash"], password):
            record_auth_event(
                "login",
                email=email,
                user_id=user["id"],
                name=user["name"],
                password_hash=user["password_hash"],
                role=user["role"],
                business=user["business"],
                location=user["location"],
                phone=user["phone"] or "",
                status="success",
                ip_address=request.remote_addr or "",
                user_agent=request.headers.get("User-Agent", ""),
            )
            session.clear()
            session["user_id"] = user["id"]
            flash("Welcome back!", "success")
            next_url = request.args.get("next", "")
            if next_url.startswith("/") and not next_url.startswith("//"):
                return redirect(next_url)
            if user["role"] == "admin":
                return redirect(url_for("admin_dashboard"))
            return redirect(url_for("dashboard"))
        record_auth_event(
            "login",
            email=email,
            user_id=user["id"] if user else None,
            name=user["name"] if user else "",
            role=user["role"] if user else "",
            status="failed",
            ip_address=request.remote_addr or "",
            user_agent=request.headers.get("User-Agent", ""),
        )
        flash("Email or password is incorrect.", "danger")
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("index"))


@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    user = current_user()
    with get_db() as db:
        categories = _fetch_categories(db)
        if request.method == "POST":
            action = request.form.get("action", "update")
            if action == "request_verification":
                note = request.form.get("verification_note", "").strip()
                if user["role"] not in ("supplier", "both"):
                    flash("Supplier verification is only available for supplier or combined accounts.", "warning")
                elif user["verification_status"] == "Verified":
                    flash("Your business is already verified.", "info")
                else:
                    db.execute(
                        "UPDATE users SET verification_status='Pending', verification_note=? WHERE id=?",
                        (note, user["id"]),
                    )
                    admins = db.execute("SELECT id FROM users WHERE role='admin'").fetchall()
                    for admin in admins:
                        add_notification(
                            db,
                            admin["id"],
                            "Supplier verification request",
                            f"{user['business']} requested supplier verification.",
                            "verification",
                            url_for("admin_dashboard"),
                        )
                    flash("Verification request submitted for admin review.", "success")
                return redirect(url_for("profile"))

            name = request.form.get("name", "").strip()
            business = request.form.get("business", "").strip()
            location = request.form.get("location", "").strip()
            phone = request.form.get("phone", "").strip()
            website = request.form.get("website", "").strip()
            bio = request.form.get("bio", "").strip()
            role = request.form.get("role", user["role"])
            if user["role"] == "admin":
                role = "admin"
            elif role not in ("supplier", "buyer", "both"):
                role = user["role"]
            lat, lng = parse_coords(request.form.get("latitude"), request.form.get("longitude"))
            pref_cats = ",".join(request.form.getlist("preferred_categories"))
            pref_min_qty = parse_float(request.form.get("preferred_min_qty"))
            pref_max_price = parse_float(request.form.get("preferred_max_price"))
            pref_radius = parse_float(request.form.get("preferred_radius_km"), 100)

            if not all([name, business, location]):
                flash("Name, business name, and location are required.", "danger")
                return redirect(url_for("profile"))

            db.execute(
                """UPDATE users
                   SET name=?, business=?, location=?, phone=?, website=?, bio=?, role=?,
                       latitude=?, longitude=?, preferred_categories=?,
                       preferred_min_qty=?, preferred_max_price=?, preferred_radius_km=?
                   WHERE id=?""",
                (
                    name, business, location, phone, website, bio, role,
                    lat, lng, pref_cats, pref_min_qty, pref_max_price, pref_radius,
                    user["id"],
                ),
            )
            flash("Business profile updated successfully.", "success")
            return redirect(url_for("profile"))

    selected_cats = [c.strip() for c in (user["preferred_categories"] or "").split(",") if c.strip()]
    return render_template("profile.html", user=user, categories=categories, selected_cats=selected_cats)


@app.route("/business/<int:user_id>")
def business_profile(user_id):
    with get_db() as db:
        biz = db.execute(
            "SELECT * FROM users WHERE id=? AND is_active=1", (user_id,)
        ).fetchone()
        if not biz:
            abort(404)
        listings = db.execute(
            _base_listing_select() + " WHERE l.supplier_id=? AND l.status='Available' ORDER BY l.created_at DESC",
            (user_id,),
        ).fetchall()
        reviews = db.execute(
            """SELECT r.*, u.business AS reviewer_business, u.name AS reviewer_name, l.title AS listing_title
               FROM reviews r
               JOIN users u ON u.id=r.reviewer_id
               JOIN listings l ON l.id=r.listing_id
               WHERE r.reviewee_id=?
               ORDER BY r.created_at DESC""",
            (user_id,),
        ).fetchall()
        rating_info = db.execute(
            "SELECT COALESCE(AVG(rating),0) AS avg_rating, COUNT(*) AS count FROM reviews WHERE reviewee_id=?",
            (user_id,),
        ).fetchone()
        completed_count = db.execute(
            """SELECT COUNT(*) FROM material_requests mr
               JOIN listings l ON l.id=mr.listing_id
               WHERE mr.status='Completed' AND (mr.buyer_id=? OR l.supplier_id=?)""",
            (user_id, user_id),
        ).fetchone()[0]
    enriched = _enrich_listings(listings, user=current_user())
    return render_template(
        "business_profile.html",
        biz=biz,
        listings=enriched,
        reviews=reviews,
        rating_info=rating_info,
        completed_count=completed_count,
    )


# ---------------------------------------------------------------------------
# Phase 2 & 3: Advanced Marketplace, Smart Matching, Comparison & Favorites
# ---------------------------------------------------------------------------

@app.route("/marketplace")
def marketplace():
    user = current_user()
    category = request.args.get("category", "").strip()
    q = request.args.get("q", "").strip()
    location_q = request.args.get("location", "").strip()
    min_price = parse_float(request.args.get("min_price"))
    max_price = parse_float(request.args.get("max_price"))
    min_qty = parse_float(request.args.get("min_qty"))
    max_distance = parse_float(request.args.get("max_distance"))
    sort = request.args.get("sort", "newest").strip()
    verified_only = request.args.get("verified") == "1"

    # Optional override coordinates from query string (or buyer profile)
    ref_lat, ref_lng = parse_coords(request.args.get("lat"), request.args.get("lng"))
    has_ref_coords = ref_lat is not None and ref_lng is not None
    if not has_ref_coords and user and user["latitude"] is not None and user["longitude"] is not None:
        ref_lat, ref_lng = user["latitude"], user["longitude"]
        has_ref_coords = True

    sql = _base_listing_select() + " WHERE l.status='Available' AND u.is_active=1"
    params = []
    if category:
        sql += " AND l.category=?"
        params.append(category)
    if q:
        sql += " AND (l.title LIKE ? OR l.description LIKE ? OR l.quality LIKE ? OR l.location LIKE ? OR u.business LIKE ?)"
        params.extend([f"%{q}%"] * 5)
    if location_q:
        sql += " AND l.location LIKE ?"
        params.append(f"%{location_q}%")
    if min_price is not None:
        sql += " AND l.price >= ?"
        params.append(min_price)
    if max_price is not None:
        sql += " AND l.price <= ?"
        params.append(max_price)
    if min_qty is not None:
        sql += " AND l.quantity >= ?"
        params.append(min_qty)
    if verified_only:
        sql += " AND u.verification_status='Verified'"
    sql += " ORDER BY l.created_at DESC"

    with get_db() as db:
        raw_listings = db.execute(sql, params).fetchall()
        categories = _fetch_categories(db)

    prefs = {
        "categories": [category] if category else ([c.strip() for c in (user["preferred_categories"] or "").split(",") if c.strip()] if user else []),
        "min_qty": min_qty if min_qty is not None else (user["preferred_min_qty"] if user else None),
        "max_price": max_price if max_price is not None else (user["preferred_max_price"] if user else None),
        "max_radius_km": max_distance if max_distance is not None else (user["preferred_radius_km"] if user else None),
        "location": location_q or (user["location"] if user else ""),
    }
    listings = _enrich_listings(raw_listings, user=user, buyer_coords=(ref_lat, ref_lng) if has_ref_coords else None, buyer_prefs=prefs)

    if max_distance is not None and has_ref_coords:
        listings = [l for l in listings if l["distance_km"] is not None and l["distance_km"] <= max_distance]

    if sort == "price_asc":
        listings.sort(key=lambda x: x["price"] or 0)
    elif sort == "price_desc":
        listings.sort(key=lambda x: x["price"] or 0, reverse=True)
    elif sort == "distance":
        listings.sort(key=lambda x: (x["distance_km"] is None, x["distance_km"] if x["distance_km"] is not None else 999999))
    elif sort == "relevance":
        listings.sort(key=lambda x: (x["match_score"], -(x["distance_km"] or 999999)), reverse=True)

    with get_db() as db:
        attach_quality_summaries(db, listings)

    map_points = [
        {
            "id": l["id"],
            "title": l["title"],
            "category": l["category"],
            "location": l["location"],
            "business": l["business"],
            "price": l["price"],
            "qty": f"{l['quantity']:g} {l['unit']}",
            "lat": l["latitude"],
            "lng": l["longitude"],
            "distance_km": l["distance_km"],
            "url": url_for("listing_detail", listing_id=l["id"]),
        }
        for l in listings
        if l["latitude"] is not None and l["longitude"] is not None
    ]

    return render_template(
        "marketplace.html",
        listings=listings,
        categories=categories,
        selected=category,
        q=q,
        location_q=location_q,
        min_price=request.args.get("min_price", ""),
        max_price=request.args.get("max_price", ""),
        min_qty=request.args.get("min_qty", ""),
        max_distance=request.args.get("max_distance", ""),
        sort=sort,
        verified_only=verified_only,
        has_ref_coords=has_ref_coords,
        ref_lat=ref_lat,
        ref_lng=ref_lng,
        map_points=map_points,
    )


@app.route("/matches")
def smart_matches():
    user = current_user()
    req_cats = [c.strip() for c in request.args.getlist("categories") if c.strip()]
    if not req_cats and user and user["preferred_categories"] and not request.args.get("custom"):
        req_cats = [c.strip() for c in user["preferred_categories"].split(",") if c.strip()]

    min_qty = parse_float(request.args.get("min_qty"))
    if min_qty is None and user and not request.args.get("custom"):
        min_qty = user["preferred_min_qty"]

    max_price = parse_float(request.args.get("max_price"))
    if max_price is None and user and not request.args.get("custom"):
        max_price = user["preferred_max_price"]

    max_radius = parse_float(request.args.get("max_radius_km"))
    if max_radius is None and user and not request.args.get("custom"):
        max_radius = user["preferred_radius_km"]

    quality_kw = request.args.get("quality", "").strip().lower()
    ref_lat, ref_lng = parse_coords(request.args.get("lat"), request.args.get("lng"))
    if ref_lat is None and user:
        ref_lat, ref_lng = user["latitude"], user["longitude"]

    with get_db() as db:
        categories = _fetch_categories(db)
        raw = db.execute(
            _base_listing_select() + " WHERE l.status='Available' AND u.is_active=1"
        ).fetchall()

    prefs = {
        "categories": req_cats,
        "min_qty": min_qty,
        "max_price": max_price,
        "max_radius_km": max_radius,
        "location": user["location"] if user else "",
    }
    coords = (ref_lat, ref_lng) if (ref_lat is not None and ref_lng is not None) else None
    results = _enrich_listings(raw, user=None, buyer_coords=coords, buyer_prefs=prefs)

    if quality_kw:
        for item in results:
            if quality_kw in (item["quality"] or "").lower() or quality_kw in (item["description"] or "").lower():
                item["match_score"] = min(100, item["match_score"] + 8)
                item["match_reasons"].append(f"Matches quality keyword: '{quality_kw}'")

    if max_radius is not None and coords is not None:
        results = [r for r in results if r["distance_km"] is None or r["distance_km"] <= max_radius]

    results.sort(key=lambda x: (x["match_score"], -(x["distance_km"] or 999999)), reverse=True)

    return render_template(
        "matches.html",
        results=results,
        categories=categories,
        selected_cats=req_cats,
        min_qty=min_qty if min_qty is not None else "",
        max_price=max_price if max_price is not None else "",
        max_radius=max_radius if max_radius is not None else "",
        quality_kw=quality_kw,
        has_coords=coords is not None,
    )


@app.route("/compare")
def compare_listings():
    raw_ids = request.args.get("ids", "")
    ids = []
    for part in raw_ids.split(","):
        part = part.strip()
        if part.isdigit():
            val = int(part)
            if val not in ids:
                ids.append(val)
    ids = ids[:4]  # Compare up to 4 side-by-side

    items = []
    if ids:
        placeholders = ",".join("?" for _ in ids)
        with get_db() as db:
            rows = db.execute(
                _base_listing_select() + f" WHERE l.id IN ({placeholders})",
                ids,
            ).fetchall()
            items = _enrich_listings(rows, user=current_user())
            attach_quality_summaries(db, items)
    return render_template("compare.html", items=items)


@app.route("/favorites")
@login_required
def favorites_page():
    user = current_user()
    with get_db() as db:
        rows = db.execute(
            _base_listing_select()
            + " JOIN favorites f ON f.listing_id=l.id WHERE f.user_id=? ORDER BY f.created_at DESC",
            (user["id"],),
        ).fetchall()
    items = _enrich_listings(rows, user=user)
    return render_template("favorites.html", listings=items)


@app.route("/favorite/<int:listing_id>", methods=["POST"])
@login_required
def toggle_favorite(listing_id):
    user = current_user()
    with get_db() as db:
        listing = db.execute("SELECT id, title FROM listings WHERE id=?", (listing_id,)).fetchone()
        if not listing:
            abort(404)
        existing = db.execute(
            "SELECT id FROM favorites WHERE user_id=? AND listing_id=?", (user["id"], listing_id)
        ).fetchone()
        if existing:
            db.execute("DELETE FROM favorites WHERE id=?", (existing["id"],))
            saved = False
            msg = "Removed from saved listings."
        else:
            db.execute("INSERT INTO favorites (user_id, listing_id) VALUES (?, ?)", (user["id"], listing_id))
            saved = True
            msg = "Saved to your favourites."

    if request.headers.get("X-Requested-With") == "fetch":
        return jsonify({"saved": saved, "message": msg})
    flash(msg, "info")
    return redirect(request.referrer or url_for("marketplace"))


# ---------------------------------------------------------------------------
# Phase 2 & 4: Material Management (CRUD + Images + Coordinates)
# ---------------------------------------------------------------------------

def _validate_and_save_listing_form(form, files, existing_image=""):
    title = form.get("title", "").strip()
    category = form.get("category", "").strip()
    description = form.get("description", "").strip()
    unit = form.get("unit", "").strip()
    quality = form.get("quality", "").strip()
    location = form.get("location", "").strip()
    status = form.get("status", "Available").strip()
    if status not in LISTING_STATUSES:
        status = "Available"

    qty = parse_float(form.get("quantity"))
    cost = parse_float(form.get("price"), 0)
    lat, lng = parse_coords(form.get("latitude"), form.get("longitude"))

    if qty is None or qty <= 0 or cost is None or cost < 0:
        return None, "Enter a valid positive quantity and a price of zero or more."
    if not all([title, category, description, unit, quality, location]):
        return None, "Please complete all required fields."

    image_filename = existing_image
    uploaded = files.get("image")
    if uploaded and uploaded.filename:
        saved = save_uploaded_image(uploaded)
        if saved is None:
            return None, "Invalid image format. Please upload PNG, JPG, JPEG, or WebP."
        if existing_image and existing_image != saved:
            delete_uploaded_image(existing_image)
        image_filename = saved

    return {
        "title": title,
        "category": category,
        "description": description,
        "quantity": qty,
        "unit": unit,
        "quality": quality,
        "location": location,
        "price": cost,
        "status": status,
        "latitude": lat,
        "longitude": lng,
        "image_filename": image_filename,
    }, None


@app.route("/listing/new", methods=["GET", "POST"])
@login_required
def new_listing():
    user = current_user()
    if user["role"] not in ("supplier", "both", "admin"):
        flash("A supplier or both-role account is required to publish materials.", "warning")
        return redirect(url_for("dashboard"))

    with get_db() as db:
        categories = _fetch_categories(db)
        if request.method == "POST":
            data, error = _validate_and_save_listing_form(request.form, request.files)
            if error:
                flash(error, "danger")
                return render_template(
                    "new_listing.html",
                    categories=categories,
                    units=UNITS,
                    statuses=LISTING_STATUSES,
                    listing=None,
                    user=user,
                    quality_report=None,
                    quality_specs=CATEGORY_QUALITY_SPECS,
                    measurement_meta=MEASUREMENT_FIELD_META,
                    quality_conditions=QUALITY_CONDITIONS,
                    quality_grades=QUALITY_GRADES,
                    evidence_types=EVIDENCE_TYPES,
                )
            cur = db.execute(
                """INSERT INTO listings
                   (supplier_id, title, category, description, quantity, unit, quality, location, price, status, latitude, longitude, image_filename, updated_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,CURRENT_TIMESTAMP)""",
                (
                    user["id"], data["title"], data["category"], data["description"],
                    data["quantity"], data["unit"], data["quality"], data["location"],
                    data["price"], data["status"], data["latitude"], data["longitude"], data["image_filename"],
                ),
            )
            listing_id = cur.lastrowid
            q_err = save_quality_details(db, listing_id, data["category"], request.form, request.files, user["id"])
            if q_err:
                db.rollback()
                delete_uploaded_image(data["image_filename"])
                flash(q_err, "danger")
                return render_template(
                    "new_listing.html",
                    categories=categories,
                    units=UNITS,
                    statuses=LISTING_STATUSES,
                    listing=None,
                    user=user,
                    quality_report=None,
                    quality_specs=CATEGORY_QUALITY_SPECS,
                    measurement_meta=MEASUREMENT_FIELD_META,
                    quality_conditions=QUALITY_CONDITIONS,
                    quality_grades=QUALITY_GRADES,
                    evidence_types=EVIDENCE_TYPES,
                )
            notify_matching_buyers(db, listing_id, data["title"], data["category"], data["location"])
            flash("Material listing published successfully.", "success")
            return redirect(url_for("listing_detail", listing_id=listing_id))

    return render_template(
        "new_listing.html",
        categories=categories,
        units=UNITS,
        statuses=LISTING_STATUSES,
        listing=None,
        user=user,
        quality_report=None,
        quality_specs=CATEGORY_QUALITY_SPECS,
        measurement_meta=MEASUREMENT_FIELD_META,
        quality_conditions=QUALITY_CONDITIONS,
        quality_grades=QUALITY_GRADES,
        evidence_types=EVIDENCE_TYPES,
    )


@app.route("/listing/<int:listing_id>/edit", methods=["GET", "POST"])
@login_required
def edit_listing(listing_id):
    user = current_user()
    with get_db() as db:
        listing = db.execute("SELECT * FROM listings WHERE id=?", (listing_id,)).fetchone()
        if not listing:
            abort(404)
        if listing["supplier_id"] != user["id"] and user["role"] != "admin":
            abort(403)
        categories = _fetch_categories(db)
        quality_report = get_listing_quality_report(db, listing_id, listing["category"])

        if request.method == "POST":
            data, error = _validate_and_save_listing_form(
                request.form, request.files, existing_image=listing["image_filename"] or ""
            )
            if error:
                flash(error, "danger")
                return render_template(
                    "new_listing.html",
                    categories=categories,
                    units=UNITS,
                    statuses=LISTING_STATUSES,
                    listing=listing,
                    user=user,
                    quality_report=quality_report,
                    quality_specs=CATEGORY_QUALITY_SPECS,
                    measurement_meta=MEASUREMENT_FIELD_META,
                    quality_conditions=QUALITY_CONDITIONS,
                    quality_grades=QUALITY_GRADES,
                    evidence_types=EVIDENCE_TYPES,
                )

            q_err = save_quality_details(db, listing_id, data["category"], request.form, request.files, user["id"])
            if q_err:
                db.rollback()
                flash(q_err, "danger")
                return render_template(
                    "new_listing.html",
                    categories=categories,
                    units=UNITS,
                    statuses=LISTING_STATUSES,
                    listing=listing,
                    user=user,
                    quality_report=quality_report,
                    quality_specs=CATEGORY_QUALITY_SPECS,
                    measurement_meta=MEASUREMENT_FIELD_META,
                    quality_conditions=QUALITY_CONDITIONS,
                    quality_grades=QUALITY_GRADES,
                    evidence_types=EVIDENCE_TYPES,
                )

            db.execute(
                """UPDATE listings
                   SET title=?, category=?, description=?, quantity=?, unit=?, quality=?,
                       location=?, price=?, status=?, latitude=?, longitude=?, image_filename=?,
                       updated_at=CURRENT_TIMESTAMP
                   WHERE id=?""",
                (
                    data["title"], data["category"], data["description"], data["quantity"],
                    data["unit"], data["quality"], data["location"], data["price"],
                    data["status"], data["latitude"], data["longitude"], data["image_filename"],
                    listing_id,
                ),
            )
            # Notify users who saved this listing
            fav_users = db.execute("SELECT user_id FROM favorites WHERE listing_id=? AND user_id!=?", (listing_id, user["id"])).fetchall()
            for fu in fav_users:
                add_notification(
                    db,
                    fu["user_id"],
                    "Saved listing updated",
                    f"'{data['title']}' has updated details or availability ({data['status']}).",
                    "saved",
                    url_for("listing_detail", listing_id=listing_id),
                )
            flash("Listing updated successfully.", "success")
            return redirect(url_for("listing_detail", listing_id=listing_id))

    return render_template(
        "new_listing.html",
        categories=categories,
        units=UNITS,
        statuses=LISTING_STATUSES,
        listing=listing,
        user=user,
        quality_report=quality_report,
        quality_specs=CATEGORY_QUALITY_SPECS,
        measurement_meta=MEASUREMENT_FIELD_META,
        quality_conditions=QUALITY_CONDITIONS,
        quality_grades=QUALITY_GRADES,
        evidence_types=EVIDENCE_TYPES,
    )


@app.route("/listing/<int:listing_id>/evidence/add", methods=["POST"])
@login_required
def add_quality_evidence(listing_id):
    user = current_user()
    with get_db() as db:
        listing = db.execute("SELECT * FROM listings WHERE id=?", (listing_id,)).fetchone()
        if not listing:
            abort(404)
        if listing["supplier_id"] != user["id"] and user["role"] != "admin":
            abort(403)
        files = request.files.getlist("evidence_images")
        evidence_type = request.form.get("evidence_type", "Physical Condition").strip()
        if evidence_type not in EVIDENCE_TYPES:
            evidence_type = "Physical Condition"
        caption = request.form.get("evidence_caption", "").strip()
        saved = []
        for f in files:
            if f and f.filename:
                fn = save_uploaded_image(f)
                if fn is None:
                    for old_fn in saved:
                        delete_uploaded_image(old_fn)
                    flash("Invalid evidence image format. Upload PNG, JPG, JPEG, or WebP.", "danger")
                    return redirect(url_for("listing_detail", listing_id=listing_id))
                saved.append(fn)
        if not saved:
            flash("Please choose at least one image file to upload.", "warning")
            return redirect(url_for("listing_detail", listing_id=listing_id))
        for fn in saved:
            db.execute(
                """INSERT INTO quality_evidence (listing_id, image_filename, caption, evidence_type, uploaded_by)
                   VALUES (?, ?, ?, ?, ?)""",
                (listing_id, fn, caption, evidence_type, user["id"]),
            )
        ev_cnt = db.execute("SELECT COUNT(*) FROM quality_evidence WHERE listing_id=?", (listing_id,)).fetchone()[0]
        pq = db.execute("SELECT verification_level FROM product_quality WHERE listing_id=?", (listing_id,)).fetchone()
        if pq:
            new_level = determine_verification_level(ev_cnt, pq["verification_level"])
            db.execute(
                "UPDATE product_quality SET verification_level=?, updated_at=CURRENT_TIMESTAMP WHERE listing_id=?",
                (new_level, listing_id),
            )
        else:
            db.execute(
                "INSERT INTO product_quality (listing_id, verification_level) VALUES (?, ?)",
                (listing_id, determine_verification_level(ev_cnt, "Seller Declared")),
            )
        flash(f"Added {len(saved)} quality evidence photo(s).", "success")
    return redirect(url_for("listing_detail", listing_id=listing_id))


@app.route("/listing/<int:listing_id>/evidence/<int:evidence_id>/delete", methods=["POST"])
@login_required
def delete_quality_evidence(listing_id, evidence_id):
    user = current_user()
    with get_db() as db:
        listing = db.execute("SELECT * FROM listings WHERE id=?", (listing_id,)).fetchone()
        if not listing:
            abort(404)
        if listing["supplier_id"] != user["id"] and user["role"] != "admin":
            abort(403)
        ev = db.execute(
            "SELECT * FROM quality_evidence WHERE id=? AND listing_id=?", (evidence_id, listing_id)
        ).fetchone()
        if not ev:
            abort(404)
        db.execute("DELETE FROM quality_evidence WHERE id=?", (evidence_id,))
        delete_uploaded_image(ev["image_filename"])
        ev_cnt = db.execute("SELECT COUNT(*) FROM quality_evidence WHERE listing_id=?", (listing_id,)).fetchone()[0]
        pq = db.execute("SELECT verification_level FROM product_quality WHERE listing_id=?", (listing_id,)).fetchone()
        if pq:
            new_level = determine_verification_level(ev_cnt, pq["verification_level"])
            db.execute(
                "UPDATE product_quality SET verification_level=?, updated_at=CURRENT_TIMESTAMP WHERE listing_id=?",
                (new_level, listing_id),
            )
        flash("Evidence photo removed.", "info")
    return redirect(request.referrer or url_for("listing_detail", listing_id=listing_id))


@app.route("/listing/<int:listing_id>/delete", methods=["POST"])
@login_required
def delete_listing(listing_id):
    user = current_user()
    with get_db() as db:
        listing = db.execute("SELECT * FROM listings WHERE id=?", (listing_id,)).fetchone()
        if not listing:
            abort(404)
        if listing["supplier_id"] != user["id"] and user["role"] != "admin":
            abort(403)
        active_reqs = db.execute(
            "SELECT COUNT(*) FROM material_requests WHERE listing_id=? AND status IN ('Accepted','Completed')",
            (listing_id,),
        ).fetchone()[0]
        if active_reqs > 0:
            db.execute("UPDATE listings SET status='Unavailable', updated_at=CURRENT_TIMESTAMP WHERE id=?", (listing_id,))
            flash("Listing has exchange history, so it was marked Unavailable instead of deleted.", "warning")
        else:
            db.execute("DELETE FROM material_requests WHERE listing_id=?", (listing_id,))
            db.execute("DELETE FROM listings WHERE id=?", (listing_id,))
            delete_uploaded_image(listing["image_filename"])
            flash("Listing deleted.", "success")
    return redirect(url_for("admin_dashboard") if user["role"] == "admin" else url_for("dashboard"))


@app.route("/listing/<int:listing_id>")
def listing_detail(listing_id):
    user = current_user()
    with get_db() as db:
        row = db.execute(_base_listing_select() + " WHERE l.id=?", (listing_id,)).fetchone()
        if not row:
            abort(404)
        similar_rows = db.execute(
            _base_listing_select()
            + " WHERE l.status='Available' AND l.id!=? AND l.category=? ORDER BY l.created_at DESC LIMIT 3",
            (listing_id, row["category"]),
        ).fetchall()
        reviews = db.execute(
            """SELECT r.*, u.business AS reviewer_business, u.name AS reviewer_name
               FROM reviews r JOIN users u ON u.id=r.reviewer_id
               WHERE r.reviewee_id=? ORDER BY r.created_at DESC LIMIT 4""",
            (row["supplier_id"],),
        ).fetchall()
        quality_report = get_listing_quality_report(db, listing_id, row["category"])

    enriched_list = _enrich_listings([row], user=user)
    listing = enriched_list[0]
    similar = _enrich_listings(similar_rows, user=user)
    return render_template(
        "listing_detail.html",
        listing=listing,
        similar=similar,
        reviews=reviews,
        report_reasons=REPORT_REASONS,
        quality_report=quality_report,
        evidence_types=EVIDENCE_TYPES,
    )


@app.route("/listing/<int:listing_id>/report", methods=["POST"])
@login_required
def report_listing(listing_id):
    user = current_user()
    reason = request.form.get("reason", "").strip()
    details = request.form.get("details", "").strip()
    if not reason:
        flash("Please choose a reason for your report.", "warning")
        return redirect(url_for("listing_detail", listing_id=listing_id))
    with get_db() as db:
        listing = db.execute("SELECT id, title FROM listings WHERE id=?", (listing_id,)).fetchone()
        if not listing:
            abort(404)
        db.execute(
            "INSERT INTO reports (listing_id, reporter_id, reason, details) VALUES (?, ?, ?, ?)",
            (listing_id, user["id"], reason, details),
        )
        for admin in db.execute("SELECT id FROM users WHERE role='admin'").fetchall():
            add_notification(
                db,
                admin["id"],
                "Listing reported",
                f"'{listing['title']}' was flagged: {reason}.",
                "report",
                url_for("admin_dashboard"),
            )
    flash("Thank you. Our moderation team has received your report.", "success")
    return redirect(url_for("listing_detail", listing_id=listing_id))


# ---------------------------------------------------------------------------
# Phase 4, 5, 6: Dashboard, Requests, Exchanges, Reviews & Notifications
# ---------------------------------------------------------------------------

@app.route("/dashboard")
@login_required
def dashboard():
    user = current_user()
    if user["role"] == "admin":
        return redirect(url_for("admin_dashboard"))

    with get_db() as db:
        listings, incoming = [], []
        if user["role"] in ("supplier", "both"):
            listings = db.execute(
                "SELECT * FROM listings WHERE supplier_id=? ORDER BY created_at DESC", (user["id"],)
            ).fetchall()
            incoming = db.execute(
                """SELECT mr.*, l.title, l.unit, l.category, u.business AS buyer_business, u.phone AS buyer_phone, u.email AS buyer_email
                   FROM material_requests mr
                   JOIN listings l ON l.id=mr.listing_id
                   JOIN users u ON u.id=mr.buyer_id
                   WHERE l.supplier_id=?
                   ORDER BY mr.created_at DESC""",
                (user["id"],),
            ).fetchall()
        outgoing = db.execute(
            """SELECT mr.*, l.title, l.unit, l.location, l.category, u.business AS supplier_business, u.phone AS supplier_phone, u.email AS supplier_email
               FROM material_requests mr
               JOIN listings l ON l.id=mr.listing_id
               JOIN users u ON u.id=l.supplier_id
               WHERE mr.buyer_id=?
               ORDER BY mr.created_at DESC""",
            (user["id"],),
        ).fetchall()
        incoming = attach_shipment_summaries(db, incoming)
        outgoing = attach_shipment_summaries(db, outgoing)
        dispatched_orders = [r for r in incoming if r["status"] in ("Accepted", "Completed")]
        recent_notifs = db.execute(
            "SELECT * FROM notifications WHERE user_id=? ORDER BY created_at DESC LIMIT 5", (user["id"],)
        ).fetchall()
        fav_count = db.execute("SELECT COUNT(*) FROM favorites WHERE user_id=?", (user["id"],)).fetchone()[0]
        completed_count = db.execute(
            """SELECT COUNT(*) FROM material_requests mr
               JOIN listings l ON l.id=mr.listing_id
               WHERE mr.status='Completed' AND (mr.buyer_id=? OR l.supplier_id=?)""",
            (user["id"], user["id"]),
        ).fetchone()[0]

    return render_template(
        "dashboard.html",
        user=user,
        listings=listings,
        incoming=incoming,
        outgoing=outgoing,
        dispatched_orders=dispatched_orders,
        recent_notifs=recent_notifs,
        fav_count=fav_count,
        completed_count=completed_count,
    )


@app.route("/listing/<int:listing_id>/request", methods=["POST"])
@login_required
def request_material(listing_id):
    user = current_user()
    if user["role"] not in ("buyer", "both"):
        flash("A buyer or both-role account is required to request materials.", "warning")
        return redirect(url_for("listing_detail", listing_id=listing_id))

    qty = parse_float(request.form.get("quantity"), 0)
    message = request.form.get("message", "").strip()
    pickup_date = request.form.get("pickup_date", "").strip()

    with get_db() as db:
        listing = db.execute("SELECT * FROM listings WHERE id=? AND status='Available'", (listing_id,)).fetchone()
        if not listing:
            abort(404)
        if qty is None or qty <= 0 or qty > listing["quantity"]:
            flash(f"Enter a quantity greater than zero and no more than {listing['quantity']} {listing['unit']}.", "danger")
            return redirect(url_for("listing_detail", listing_id=listing_id))
        if listing["supplier_id"] == user["id"]:
            flash("You cannot request your own listing.", "warning")
            return redirect(url_for("listing_detail", listing_id=listing_id))

        cur = db.execute(
            """INSERT INTO material_requests(listing_id, buyer_id, requested_quantity, message, pickup_date, updated_at)
               VALUES(?,?,?,?,?,CURRENT_TIMESTAMP)""",
            (listing_id, user["id"], qty, message, pickup_date),
        )
        req_id = cur.lastrowid
        code = generate_exchange_code(req_id)
        db.execute("UPDATE material_requests SET exchange_code=? WHERE id=?", (code, req_id))
        ensure_shipment_for_request(db, req_id, initial_status="Order Placed")
        add_notification(
            db,
            listing["supplier_id"],
            "New material request",
            f"{user['business']} requested {qty:g} {listing['unit']} of '{listing['title']}' ({code}).",
            "request",
            url_for("exchange_detail", request_id=req_id),
        )

    flash(f"Your request ({code}) has been sent to the supplier.", "success")
    return redirect(url_for("exchange_detail", request_id=req_id))


@app.route("/request/<int:request_id>/<action>", methods=["POST"])
@login_required
def update_request(request_id, action):
    user = current_user()
    if action not in ("accept", "reject", "complete", "update_notes"):
        abort(400)

    with get_db() as db:
        row = db.execute(
            """SELECT mr.*, l.supplier_id, l.title, l.unit, l.quantity AS listing_qty
               FROM material_requests mr JOIN listings l ON l.id=mr.listing_id
               WHERE mr.id=?""",
            (request_id,),
        ).fetchone()
        if not row:
            abort(404)

        is_supplier = row["supplier_id"] == user["id"]
        is_buyer = row["buyer_id"] == user["id"]
        is_admin = user["role"] == "admin"

        if action in ("accept", "reject"):
            if not (is_supplier or is_admin):
                abort(403)
            if row["status"] != "Pending":
                flash("Only pending requests can be accepted or rejected.", "warning")
                return redirect(request.referrer or url_for("dashboard"))
            new_status = "Accepted" if action == "accept" else "Rejected"
            note = request.form.get("supplier_notes", row["supplier_notes"] or "").strip()
            db.execute(
                "UPDATE material_requests SET status=?, supplier_notes=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
                (new_status, note, request_id),
            )
            if new_status == "Accepted":
                sh = ensure_shipment_for_request(db, request_id, initial_status="Order Placed")
                if sh:
                    record_shipment_status(
                        db, sh, "Order Confirmed",
                        location_label=sh["pickup_location"],
                        note=note or "Order confirmed by seller. Tracking is now active.",
                        source="system",
                        updated_by=user["id"],
                        updated_by_label=user["business"],
                        notify=False,
                    )
                add_notification(
                    db,
                    row["buyer_id"],
                    "Order confirmed",
                    f"Your order {row['exchange_code']} for '{row['title']}' is confirmed. Track shipment ({sh['tracking_id'] if sh else 'active'}).",
                    "tracking",
                    url_for("order_tracking", request_id=request_id),
                )
            else:
                add_notification(
                    db,
                    row["buyer_id"],
                    f"Request {new_status.lower()}",
                    f"Your request {row['exchange_code']} for '{row['title']}' was {new_status.lower()}.",
                    "status",
                    url_for("exchange_detail", request_id=request_id),
                )
            flash(f"Request {row['exchange_code']} marked {new_status.lower()}.", "success")

        elif action == "update_notes":
            if not (is_supplier or is_buyer or is_admin):
                abort(403)
            pickup_date = request.form.get("pickup_date", row["pickup_date"] or "").strip()
            if is_buyer:
                notes = request.form.get("collection_notes", "").strip()
                db.execute(
                    "UPDATE material_requests SET pickup_date=?, collection_notes=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
                    (pickup_date, notes, request_id),
                )
                target = row["supplier_id"]
            else:
                notes = request.form.get("supplier_notes", "").strip()
                db.execute(
                    "UPDATE material_requests SET pickup_date=?, supplier_notes=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
                    (pickup_date, notes, request_id),
                )
                target = row["buyer_id"]
            add_notification(
                db,
                target,
                "Collection details updated",
                f"Pickup coordination updated for exchange {row['exchange_code']}.",
                "exchange",
                url_for("exchange_detail", request_id=request_id),
            )
            flash("Collection details updated.", "success")

        elif action == "complete":
            if not (is_supplier or is_buyer or is_admin):
                abort(403)
            if row["status"] != "Accepted":
                flash("Only accepted exchanges can be confirmed completed.", "warning")
                return redirect(request.referrer or url_for("exchange_detail", request_id=request_id))

            buyer_conf = 1 if (row["buyer_confirmed"] or is_buyer or is_admin) else 0
            supplier_conf = 1 if (row["supplier_confirmed"] or is_supplier or is_admin) else 0

            if buyer_conf and supplier_conf:
                db.execute(
                    """UPDATE material_requests
                       SET status='Completed', buyer_confirmed=1, supplier_confirmed=1,
                           completed_at=CURRENT_TIMESTAMP, updated_at=CURRENT_TIMESTAMP
                       WHERE id=?""",
                    (request_id,),
                )
                db.execute(
                    "UPDATE listings SET quantity=MAX(0, quantity-?), updated_at=CURRENT_TIMESTAMP WHERE id=?",
                    (row["requested_quantity"], row["listing_id"]),
                )
                db.execute(
                    "UPDATE listings SET status='Unavailable' WHERE id=? AND quantity<=0",
                    (row["listing_id"],),
                )
                sh = ensure_shipment_for_request(db, request_id)
                if sh and sh["current_status"] != "Delivered":
                    record_shipment_status(
                        db, sh, "Delivered",
                        location_label=sh["delivery_location"] or sh["current_location_label"],
                        note="Both buyer and supplier confirmed completion. Live location sharing stopped.",
                        source="system",
                        updated_by=user["id"],
                        updated_by_label=user["business"],
                        notify=False,
                    )
                for uid in (row["buyer_id"], row["supplier_id"]):
                    add_notification(
                        db,
                        uid,
                        "Exchange completed",
                        f"Exchange {row['exchange_code']} for '{row['title']}' is confirmed complete! Leave a review.",
                        "exchange",
                        url_for("exchange_detail", request_id=request_id),
                    )
                flash(f"Exchange {row['exchange_code']} is now fully completed by both parties!", "success")
            else:
                db.execute(
                    """UPDATE material_requests
                       SET buyer_confirmed=?, supplier_confirmed=?, updated_at=CURRENT_TIMESTAMP
                       WHERE id=?""",
                    (buyer_conf, supplier_conf, request_id),
                )
                other_id = row["buyer_id"] if is_supplier else row["supplier_id"]
                add_notification(
                    db,
                    other_id,
                    "Confirmation needed",
                    f"The other party confirmed exchange {row['exchange_code']}. Please confirm completion.",
                    "exchange",
                    url_for("exchange_detail", request_id=request_id),
                )
                flash("Your completion confirmation is recorded. Waiting for the other party to confirm.", "info")

    return redirect(request.referrer or url_for("exchange_detail", request_id=request_id))


@app.route("/exchange/<int:request_id>")
@login_required
def exchange_detail(request_id):
    user = current_user()
    with get_db() as db:
        ex = db.execute(
            """SELECT mr.*,
                      l.title, l.category, l.unit, l.price, l.quality, l.location AS listing_location,
                      l.supplier_id, l.image_filename,
                      sup.business AS supplier_business, sup.name AS supplier_name, sup.email AS supplier_email,
                      sup.phone AS supplier_phone, sup.verification_status AS supplier_verified,
                      buy.business AS buyer_business, buy.name AS buyer_name, buy.email AS buyer_email,
                      buy.phone AS buyer_phone
               FROM material_requests mr
               JOIN listings l ON l.id=mr.listing_id
               JOIN users sup ON sup.id=l.supplier_id
               JOIN users buy ON buy.id=mr.buyer_id
               WHERE mr.id=?""",
            (request_id,),
        ).fetchone()
        if not ex:
            abort(404)
        is_participant = user["id"] in (ex["buyer_id"], ex["supplier_id"])
        if not is_participant and user["role"] != "admin":
            abort(403)
        my_review = db.execute(
            "SELECT * FROM reviews WHERE request_id=? AND reviewer_id=?", (request_id, user["id"])
        ).fetchone()
        all_reviews = db.execute(
            """SELECT r.*, u.business AS reviewer_business, u.name AS reviewer_name
               FROM reviews r JOIN users u ON u.id=r.reviewer_id
               WHERE r.request_id=?""",
            (request_id,),
        ).fetchall()
        shipment_bundle = get_shipment_bundle(db, request_id) if ex["status"] != "Rejected" else None

    qr_payload = (
        f"Waste2Worth Exchange {ex['exchange_code']} | {ex['title']} | "
        f"{ex['requested_quantity']:g} {ex['unit']} | Status: {ex['status']}"
    )
    return render_template(
        "exchange_detail.html",
        ex=ex,
        is_buyer=(user["id"] == ex["buyer_id"]),
        is_supplier=(user["id"] == ex["supplier_id"]),
        my_review=my_review,
        all_reviews=all_reviews,
        qr_payload=qr_payload,
        shipment_bundle=shipment_bundle,
    )


# ---------------------------------------------------------------------------
# Real-Time Order Tracking & Delivery Management Routes
# ---------------------------------------------------------------------------

def _load_authorized_order(db, request_id, user):
    ex = db.execute(
        """SELECT mr.*,
                  l.title, l.category, l.unit, l.price, l.location AS listing_location,
                  l.supplier_id,
                  sup.business AS supplier_business, sup.name AS supplier_name,
                  sup.email AS supplier_email, sup.phone AS supplier_phone,
                  sup.location AS supplier_location,
                  buy.business AS buyer_business, buy.name AS buyer_name,
                  buy.email AS buyer_email, buy.phone AS buyer_phone,
                  buy.location AS buyer_location
           FROM material_requests mr
           JOIN listings l ON l.id=mr.listing_id
           JOIN users sup ON sup.id=l.supplier_id
           JOIN users buy ON buy.id=mr.buyer_id
           WHERE mr.id=?""",
        (request_id,),
    ).fetchone()
    if not ex:
        abort(404)
    if user["id"] not in (ex["buyer_id"], ex["supplier_id"]) and user["role"] != "admin":
        abort(403)
    return ex


@app.route("/tracking/<int:request_id>")
@login_required
def order_tracking(request_id):
    user = current_user()
    with get_db() as db:
        ex = _load_authorized_order(db, request_id, user)
        if ex["status"] == "Rejected":
            flash("This order was rejected and does not have active delivery tracking.", "info")
            return redirect(url_for("exchange_detail", request_id=request_id))
        bundle = get_shipment_bundle(db, request_id)
        sh = bundle["shipment"]
        is_supplier = user["id"] == ex["supplier_id"]
        is_buyer = user["id"] == ex["buyer_id"]
        is_admin = user["role"] == "admin"
        driver_share_url = ""
        if (is_supplier or is_admin) and sh["courier_share_token"] and sh["location_sharing_enabled"] and not sh["is_delivered"]:
            driver_share_url = url_for("driver_share_page", token=sh["courier_share_token"], _external=True)

    return render_template(
        "order_tracking.html",
        ex=ex,
        shipment=sh,
        timeline=bundle["timeline"],
        events=bundle["events"],
        route_points=bundle["route_points"],
        tracking_statuses=TRACKING_STATUSES,
        is_buyer=is_buyer,
        is_supplier=is_supplier,
        is_admin=is_admin,
        driver_share_url=driver_share_url,
    )


@app.route("/api/tracking/<int:request_id>")
@login_required
def api_tracking_state(request_id):
    user = current_user()
    with get_db() as db:
        ex = _load_authorized_order(db, request_id, user)
        if ex["status"] == "Rejected":
            return jsonify({"error": "Order was rejected."}), 404
        bundle = get_shipment_bundle(db, request_id)
    sh = bundle["shipment"]
    # Return only safe tracking fields (no courier secret token in general API response)
    return jsonify({
        "tracking_id": sh["tracking_id"],
        "order_id": ex["exchange_code"],
        "current_status": sh["current_status"],
        "progress_pct": sh["progress_pct"],
        "is_delivered": sh["is_delivered"],
        "pickup_location": sh["pickup_location"],
        "pickup_lat": sh["pickup_lat"],
        "pickup_lng": sh["pickup_lng"],
        "delivery_location": sh["delivery_location"],
        "delivery_lat": sh["delivery_lat"],
        "delivery_lng": sh["delivery_lng"],
        "current_lat": sh["current_lat"],
        "current_lng": sh["current_lng"],
        "current_location_label": sh["current_location_label"],
        "last_location_update": sh["last_location_update"],
        "location_source": sh["location_source"],
        "location_sharing_enabled": bool(sh["location_sharing_enabled"]),
        "estimated_delivery_date": sh["estimated_delivery_date"],
        "delivered_at": sh["delivered_at"],
        "timeline": bundle["timeline"],
        "route_points": bundle["route_points"],
        "events": bundle["events"][:25],
    })


@app.route("/tracking/<int:request_id>/status", methods=["POST"])
@login_required
def tracking_update_status(request_id):
    user = current_user()
    with get_db() as db:
        ex = _load_authorized_order(db, request_id, user)
        if user["id"] != ex["supplier_id"] and user["role"] != "admin":
            abort(403)
        if ex["status"] == "Rejected":
            flash("Rejected orders cannot be tracked.", "warning")
            return redirect(url_for("exchange_detail", request_id=request_id))
        sh = ensure_shipment_for_request(db, request_id)
        if ex["status"] == "Pending":
            flash("Please confirm/accept the order first before advancing shipment status.", "warning")
            return redirect(url_for("order_tracking", request_id=request_id))

        new_status = request.form.get("status", "").strip()
        if new_status not in TRACKING_STATUSES:
            flash("Invalid shipment status selected.", "danger")
            return redirect(url_for("order_tracking", request_id=request_id))

        eta = request.form.get("estimated_delivery_date", sh["estimated_delivery_date"] or "").strip()
        carrier_name = request.form.get("carrier_name", sh["carrier_name"] or "").strip()
        courier_name = request.form.get("courier_name", sh["courier_name"] or "").strip()
        courier_phone = request.form.get("courier_phone", sh["courier_phone"] or "").strip()
        loc_label = request.form.get("location_label", "").strip()
        note = request.form.get("note", "").strip()

        db.execute(
            """UPDATE shipments
               SET estimated_delivery_date=?, carrier_name=?, courier_name=?, courier_phone=?, updated_at=CURRENT_TIMESTAMP
               WHERE id=?""",
            (eta, carrier_name, courier_name, courier_phone, sh["id"]),
        )
        sh = db.execute("SELECT * FROM shipments WHERE id=?", (sh["id"],)).fetchone()

        record_shipment_status(
            db,
            sh,
            new_status,
            location_label=loc_label,
            note=note,
            source="manual",
            updated_by=user["id"],
            updated_by_label=user["business"],
            notify=True,
            exchange_code=ex["exchange_code"],
            buyer_id=ex["buyer_id"],
            supplier_id=ex["supplier_id"],
            notify_link=url_for("order_tracking", request_id=request_id),
        )
        if new_status == "Delivered":
            db.execute(
                """UPDATE material_requests
                   SET supplier_confirmed=1, updated_at=CURRENT_TIMESTAMP
                   WHERE id=? AND status='Accepted'""",
                (request_id,),
            )
            flash("Shipment marked Delivered! Live location sharing has been stopped automatically.", "success")
        else:
            flash(f"Shipment status updated to '{new_status}'.", "success")
    return redirect(url_for("order_tracking", request_id=request_id))


@app.route("/tracking/<int:request_id>/locations", methods=["POST"])
@login_required
def tracking_update_endpoints(request_id):
    user = current_user()
    with get_db() as db:
        ex = _load_authorized_order(db, request_id, user)
        sh = ensure_shipment_for_request(db, request_id)
        is_supplier = user["id"] == ex["supplier_id"]
        is_buyer = user["id"] == ex["buyer_id"]
        is_admin = user["role"] == "admin"

        if is_buyer or is_admin:
            d_loc = request.form.get("delivery_location", sh["delivery_location"] or "").strip()
            d_lat, d_lng = parse_coords(request.form.get("delivery_lat"), request.form.get("delivery_lng"))
            if d_lat is not None and d_lng is not None:
                db.execute(
                    "UPDATE shipments SET delivery_location=?, delivery_lat=?, delivery_lng=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
                    (d_loc, d_lat, d_lng, sh["id"]),
                )
            elif d_loc:
                db.execute(
                    "UPDATE shipments SET delivery_location=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
                    (d_loc, sh["id"]),
                )
        if is_supplier or is_admin:
            p_loc = request.form.get("pickup_location", "").strip()
            p_lat, p_lng = parse_coords(request.form.get("pickup_lat"), request.form.get("pickup_lng"))
            if p_lat is not None and p_lng is not None:
                db.execute(
                    "UPDATE shipments SET pickup_location=?, pickup_lat=?, pickup_lng=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
                    (p_loc or sh["pickup_location"], p_lat, p_lng, sh["id"]),
                )
            elif p_loc:
                db.execute(
                    "UPDATE shipments SET pickup_location=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
                    (p_loc, sh["id"]),
                )
        flash("Pickup / delivery location details saved.", "success")
    return redirect(url_for("order_tracking", request_id=request_id))


@app.route("/tracking/<int:request_id>/sharing", methods=["POST"])
@login_required
def tracking_toggle_sharing(request_id):
    user = current_user()
    action = request.form.get("action", "disable")
    with get_db() as db:
        ex = _load_authorized_order(db, request_id, user)
        if user["id"] != ex["supplier_id"] and user["role"] != "admin":
            abort(403)
        sh = ensure_shipment_for_request(db, request_id)
        if sh["current_status"] == "Delivered":
            flash("Location sharing cannot be enabled after an order is delivered.", "warning")
            return redirect(url_for("order_tracking", request_id=request_id))

        if action == "enable":
            consent = request.form.get("consent") == "1"
            if not consent:
                flash("Please confirm consent before enabling live location sharing.", "warning")
                return redirect(url_for("order_tracking", request_id=request_id))
            token = sh["courier_share_token"] or secrets.token_urlsafe(32)
            db.execute(
                """UPDATE shipments
                   SET location_sharing_enabled=1, courier_share_token=?, updated_at=CURRENT_TIMESTAMP
                   WHERE id=?""",
                (token, sh["id"]),
            )
            flash("Live location sharing enabled with consent. Courier link is now active.", "success")
        elif action == "rotate":
            token = secrets.token_urlsafe(32)
            db.execute(
                "UPDATE shipments SET courier_share_token=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
                (token, sh["id"]),
            )
            flash("Generated a new courier share link. Previous link is invalidated.", "info")
        else:
            db.execute(
                """UPDATE shipments
                   SET location_sharing_enabled=0, courier_share_token='', updated_at=CURRENT_TIMESTAMP
                   WHERE id=?""",
                (sh["id"],),
            )
            flash("Live location sharing stopped and courier link revoked.", "info")
    return redirect(url_for("order_tracking", request_id=request_id))


@app.route("/api/tracking/<int:request_id>/location", methods=["POST"])
@login_required
def api_push_location(request_id):
    user = current_user()
    payload = request.get_json(silent=True) or request.form
    with get_db() as db:
        ex = _load_authorized_order(db, request_id, user)
        if user["id"] != ex["supplier_id"] and user["role"] != "admin":
            return jsonify({"error": "Not authorized to update shipment location."}), 403
        sh = ensure_shipment_for_request(db, request_id)
        if sh["current_status"] == "Delivered":
            return jsonify({"error": "Location sharing stopped after delivery."}), 409

        source = (payload.get("source") or "manual").strip()
        if source == "gps" and not sh["location_sharing_enabled"]:
            return jsonify({"error": "Enable live location sharing consent first."}), 403

        lat, lng = parse_coords(payload.get("latitude"), payload.get("longitude"))
        if lat is None or lng is None:
            return jsonify({"error": "Valid latitude (-90..90) and longitude (-180..180) are required."}), 400

        label = (payload.get("location_label") or "").strip()
        note = (payload.get("note") or "").strip()
        ok, err = update_shipment_location(
            db, sh, lat, lng,
            location_label=label,
            source=source,
            note=note,
            updated_by=user["id"],
            updated_by_label=user["business"],
        )
        if not ok:
            return jsonify({"error": err}), 409
    return jsonify({"ok": True, "lat": lat, "lng": lng, "source": source, "location_label": label})


@app.route("/tracking/driver/<token>")
def driver_share_page(token):
    if not token or len(token) < 16:
        abort(404)
    with get_db() as db:
        sh = db.execute("SELECT * FROM shipments WHERE courier_share_token=?", (token,)).fetchone()
        if not sh or not sh["location_sharing_enabled"] or sh["current_status"] == "Delivered":
            return render_template(
                "error.html",
                code=403,
                message="This delivery tracking link is inactive, expired, or the order has already been delivered.",
            ), 403
        ex = db.execute(
            """SELECT mr.exchange_code, l.title, l.category
               FROM material_requests mr JOIN listings l ON l.id=mr.listing_id
               WHERE mr.id=?""",
            (sh["request_id"],),
        ).fetchone()
    # Strictly minimal info exposed to delivery partner (no emails, phones, or private account profiles)
    return render_template(
        "driver_share.html",
        token=token,
        shipment=sh,
        order_info=ex,
        tracking_statuses=[s for s in TRACKING_STATUSES if s not in ("Order Placed", "Order Confirmed")],
    )


@app.route("/api/tracking/driver/<token>/location", methods=["POST"])
def driver_push_location(token):
    if not token or len(token) < 16:
        return jsonify({"error": "Invalid token."}), 404
    payload = request.get_json(silent=True) or {}
    with get_db() as db:
        sh = db.execute("SELECT * FROM shipments WHERE courier_share_token=?", (token,)).fetchone()
        if not sh or not sh["location_sharing_enabled"] or sh["current_status"] == "Delivered":
            return jsonify({"error": "Tracking link is inactive or delivery is complete."}), 403
        ex = db.execute(
            """SELECT mr.id, mr.exchange_code, mr.buyer_id, l.supplier_id
               FROM material_requests mr JOIN listings l ON l.id=mr.listing_id
               WHERE mr.id=?""",
            (sh["request_id"],),
        ).fetchone()
        lat, lng = parse_coords(payload.get("latitude"), payload.get("longitude"))
        if lat is None or lng is None:
            return jsonify({"error": "Valid GPS coordinates are required."}), 400
        label = (payload.get("location_label") or "").strip()
        note = (payload.get("note") or "").strip()
        new_status = (payload.get("status") or "").strip()
        driver_label = sh["courier_name"] or sh["carrier_name"] or "Authorized delivery partner"

        if new_status in TRACKING_STATUSES and new_status not in ("Order Placed", "Order Confirmed") and new_status != sh["current_status"]:
            record_shipment_status(
                db, sh, new_status,
                location_label=label,
                note=note or "Update from authorized delivery partner",
                source="gps",
                updated_by=None,
                updated_by_label=driver_label,
                notify=True,
                exchange_code=ex["exchange_code"],
                buyer_id=ex["buyer_id"],
                supplier_id=ex["supplier_id"],
                notify_link=url_for("order_tracking", request_id=ex["id"]),
                lat=lat, lng=lng,
            )
            if new_status == "Delivered":
                return jsonify({"ok": True, "delivered": True, "message": "Order marked Delivered. Sharing stopped."})
        else:
            ok, err = update_shipment_location(
                db, sh, lat, lng,
                location_label=label,
                source="gps",
                note=note,
                updated_by=None,
                updated_by_label=driver_label,
            )
            if not ok:
                return jsonify({"error": err}), 409
    return jsonify({"ok": True, "lat": lat, "lng": lng})


@app.route("/exchange/<int:request_id>/review", methods=["POST"])
@login_required
def submit_review(request_id):
    user = current_user()
    rating = parse_float(request.form.get("rating"))
    comment = request.form.get("comment", "").strip()
    if rating is None or not (1 <= int(rating) <= 5):
        flash("Please choose a star rating between 1 and 5.", "danger")
        return redirect(url_for("exchange_detail", request_id=request_id))
    with get_db() as db:
        ex = db.execute(
            """SELECT mr.*, l.supplier_id, l.title
               FROM material_requests mr JOIN listings l ON l.id=mr.listing_id
               WHERE mr.id=?""",
            (request_id,),
        ).fetchone()
        if not ex:
            abort(404)
        if ex["status"] != "Completed":
            flash("Reviews can only be submitted after an exchange is completed.", "warning")
            return redirect(url_for("exchange_detail", request_id=request_id))
        if user["id"] == ex["buyer_id"]:
            reviewee_id = ex["supplier_id"]
        elif user["id"] == ex["supplier_id"]:
            reviewee_id = ex["buyer_id"]
        else:
            abort(403)
        try:
            db.execute(
                """INSERT INTO reviews(request_id, listing_id, reviewer_id, reviewee_id, rating, comment)
                   VALUES(?,?,?,?,?,?)""",
                (request_id, ex["listing_id"], user["id"], reviewee_id, int(rating), comment),
            )
            add_notification(
                db,
                reviewee_id,
                "New review received",
                f"{user['business']} left a {int(rating)}-star review for '{ex['title']}'.",
                "review",
                url_for("business_profile", user_id=reviewee_id),
            )
            flash("Thank you! Your review has been published.", "success")
        except sqlite3.IntegrityError:
            flash("You have already reviewed this exchange.", "info")
    return redirect(url_for("exchange_detail", request_id=request_id))


@app.route("/notifications")
@login_required
def notifications():
    user = current_user()
    with get_db() as db:
        items = db.execute(
            "SELECT * FROM notifications WHERE user_id=? ORDER BY created_at DESC LIMIT 60",
            (user["id"],),
        ).fetchall()
    return render_template("notifications.html", items=items)


@app.route("/notifications/read-all", methods=["POST"])
@login_required
def read_all_notifications():
    user = current_user()
    with get_db() as db:
        db.execute("UPDATE notifications SET is_read=1 WHERE user_id=?", (user["id"],))
    flash("All notifications marked as read.", "info")
    return redirect(url_for("notifications"))


@app.route("/notifications/<int:notif_id>/read", methods=["POST"])
@login_required
def read_notification(notif_id):
    user = current_user()
    with get_db() as db:
        row = db.execute("SELECT * FROM notifications WHERE id=? AND user_id=?", (notif_id, user["id"])).fetchone()
        if row:
            db.execute("UPDATE notifications SET is_read=1 WHERE id=?", (notif_id,))
            if row["link"] and row["link"].startswith("/"):
                return redirect(row["link"])
    return redirect(url_for("notifications"))


# ---------------------------------------------------------------------------
# Phase 6: Environmental Impact Dashboard & CSV Report Export
# ---------------------------------------------------------------------------

@app.route("/impact")
def impact():
    with get_db() as db:
        metrics = _impact_metrics(db)
    return render_template("impact.html", metrics=metrics)


@app.route("/impact/export")
def impact_export():
    with get_db() as db:
        rows = db.execute(
            """SELECT mr.exchange_code, l.title, l.category, mr.requested_quantity, l.unit,
                      l.location, sup.business AS supplier, buy.business AS buyer,
                      COALESCE(mr.completed_at, mr.created_at) AS completed_at
               FROM material_requests mr
               JOIN listings l ON l.id=mr.listing_id
               JOIN users sup ON sup.id=l.supplier_id
               JOIN users buy ON buy.id=mr.buyer_id
               WHERE mr.status='Completed'
               ORDER BY completed_at DESC"""
        ).fetchall()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Exchange ID", "Material", "Category", "Quantity", "Unit", "Location", "Supplier", "Buyer", "Completed At"])
    for r in rows:
        writer.writerow([r["exchange_code"], r["title"], r["category"], r["requested_quantity"], r["unit"], r["location"], r["supplier"], r["buyer"], r["completed_at"]])
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=waste2worth-impact-report.csv"},
    )


# ---------------------------------------------------------------------------
# Phase 7: Admin Dashboard
# ---------------------------------------------------------------------------

@app.route("/admin")
@admin_required
def admin_dashboard():
    with get_db() as db:
        users = db.execute("SELECT * FROM users ORDER BY created_at DESC").fetchall()
        pending_verifications = db.execute(
            "SELECT * FROM users WHERE verification_status='Pending' ORDER BY created_at DESC"
        ).fetchall()
        listings = db.execute(
            """SELECT l.*, u.business AS supplier_business, u.verification_status,
                      pq.quality_score, pq.computed_grade, pq.verification_level, pq.verification_notes,
                      (SELECT COUNT(*) FROM quality_evidence qe WHERE qe.listing_id=l.id) AS evidence_count
               FROM listings l
               JOIN users u ON u.id=l.supplier_id
               LEFT JOIN product_quality pq ON pq.listing_id=l.id
               ORDER BY l.created_at DESC"""
        ).fetchall()
        quality_criteria_rows = db.execute(
            "SELECT * FROM quality_criteria ORDER BY category ASC"
        ).fetchall()
        quality_criteria_list = []
        for qr in quality_criteria_rows:
            try:
                cfg = json.loads(qr["criteria_json"])
            except (ValueError, TypeError):
                cfg = {}
            quality_criteria_list.append({
                "category": qr["category"],
                "label": qr["label"],
                "is_custom_threshold": bool(qr["is_custom_threshold"]),
                "config": cfg,
            })
        reports = db.execute(
            """SELECT r.*, l.title AS listing_title, u.business AS reporter_business
               FROM reports r
               JOIN listings l ON l.id=r.listing_id
               JOIN users u ON u.id=r.reporter_id
               ORDER BY CASE WHEN r.status='Open' THEN 0 ELSE 1 END, r.created_at DESC"""
        ).fetchall()
        exchanges = db.execute(
            """SELECT mr.*, l.title, l.unit, sup.business AS supplier_business, buy.business AS buyer_business
               FROM material_requests mr
               JOIN listings l ON l.id=mr.listing_id
               JOIN users sup ON sup.id=l.supplier_id
               JOIN users buy ON buy.id=mr.buyer_id
               ORDER BY mr.created_at DESC"""
        ).fetchall()
        categories = _fetch_categories(db)
        metrics = _impact_metrics(db)
        stats = {
            "total_users": len(users),
            "total_listings": len(listings),
            "open_reports": sum(1 for r in reports if r["status"] == "Open"),
            "pending_verifications": len(pending_verifications),
            "total_exchanges": len(exchanges),
            "completed_exchanges": metrics["exchanges"],
        }

    return render_template(
        "admin.html",
        users=users,
        pending_verifications=pending_verifications,
        listings=listings,
        reports=reports,
        exchanges=exchanges,
        categories=categories,
        stats=stats,
        metrics=metrics,
        quality_criteria_list=quality_criteria_list,
    )


@app.route("/admin/listing/<int:listing_id>/verify-quality", methods=["POST"])
@admin_required
def admin_verify_quality(listing_id):
    user = current_user()
    action = request.form.get("action", "verify")
    notes = request.form.get("verification_notes", "").strip()
    with get_db() as db:
        listing = db.execute("SELECT * FROM listings WHERE id=?", (listing_id,)).fetchone()
        if not listing:
            abort(404)
        pq = db.execute("SELECT * FROM product_quality WHERE listing_id=?", (listing_id,)).fetchone()
        ev_cnt = db.execute("SELECT COUNT(*) FROM quality_evidence WHERE listing_id=?", (listing_id,)).fetchone()[0]
        if action == "verify":
            if pq:
                db.execute(
                    """UPDATE product_quality
                       SET verification_level='Independently Verified',
                           verification_notes=?,
                           verified_by=?,
                           verified_at=CURRENT_TIMESTAMP,
                           updated_at=CURRENT_TIMESTAMP
                       WHERE listing_id=?""",
                    (notes, user["id"], listing_id),
                )
            else:
                db.execute(
                    """INSERT INTO product_quality
                       (listing_id, verification_level, verification_notes, verified_by, verified_at)
                       VALUES (?, 'Independently Verified', ?, ?, CURRENT_TIMESTAMP)""",
                    (listing_id, notes, user["id"]),
                )
            add_notification(
                db,
                listing["supplier_id"],
                "Product quality independently verified",
                f"Quality specs for '{listing['title']}' are now Independently Verified.",
                "verification",
                url_for("listing_detail", listing_id=listing_id),
            )
            flash(f"'{listing['title']}' marked Independently Verified.", "success")
        else:
            fallback_level = "Evidence Supported" if ev_cnt > 0 else "Seller Declared"
            if pq:
                db.execute(
                    """UPDATE product_quality
                       SET verification_level=?,
                           verification_notes=?,
                           verified_by=NULL,
                           verified_at=NULL,
                           updated_at=CURRENT_TIMESTAMP
                       WHERE listing_id=?""",
                    (fallback_level, notes, listing_id),
                )
            flash(f"Independent verification revoked (reverted to {fallback_level}).", "info")
    return redirect(request.referrer or url_for("admin_dashboard"))


@app.route("/admin/quality-criteria/<category>", methods=["POST"])
@admin_required
def admin_update_quality_criteria(category):
    purity_target = parse_float(request.form.get("purity_target_pct"), 95.0)
    moist_ideal = parse_float(request.form.get("moisture_ideal_max_pct"), 12.0)
    moist_hard = parse_float(request.form.get("moisture_hard_max_pct"), 30.0)
    defect_ok = parse_float(request.form.get("defect_max_ok_pct"), 5.0)
    defect_hard = parse_float(request.form.get("defect_hard_max_pct"), 30.0)
    grade_a = parse_float(request.form.get("grade_a"), 80.0)
    grade_b = parse_float(request.form.get("grade_b"), 60.0)
    grade_c = parse_float(request.form.get("grade_c"), 40.0)

    if moist_hard <= moist_ideal or defect_hard <= defect_ok:
        flash("Maximum failure thresholds must be higher than ideal thresholds.", "danger")
        return redirect(url_for("admin_dashboard"))

    with get_db() as db:
        existing = db.execute("SELECT * FROM quality_criteria WHERE category=?", (category,)).fetchone()
        cfg = get_quality_criteria(db, category)
        cfg["purity_target_pct"] = max(1.0, min(100.0, purity_target))
        cfg["moisture_ideal_max_pct"] = max(0.0, min(100.0, moist_ideal))
        cfg["moisture_hard_max_pct"] = max(0.0, min(100.0, moist_hard))
        cfg["defect_max_ok_pct"] = max(0.0, min(100.0, defect_ok))
        cfg["defect_hard_max_pct"] = max(0.0, min(100.0, defect_hard))
        cfg["grade_thresholds"] = {"A": grade_a, "B": grade_b, "C": grade_c}
        cfg["label"] = request.form.get("label", cfg.get("label", f"{category} criteria")).strip() or f"{category} criteria"
        cfg.pop("is_custom_threshold", None)
        cfg.pop("category", None)

        if existing:
            db.execute(
                """UPDATE quality_criteria
                   SET label=?, criteria_json=?, is_custom_threshold=1, updated_at=CURRENT_TIMESTAMP
                   WHERE category=?""",
                (cfg["label"], json.dumps(cfg), category),
            )
        else:
            db.execute(
                """INSERT INTO quality_criteria (category, label, criteria_json, is_custom_threshold)
                   VALUES (?, ?, ?, 1)""",
                (category, cfg["label"], json.dumps(cfg)),
            )
        recalculate_category_scores(db, category)
        flash(f"Updated quality criteria for '{category}' and recalculated scores.", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/user/<int:user_id>/action", methods=["POST"])
@admin_required
def admin_user_action(user_id):
    action = request.form.get("action", "")
    with get_db() as db:
        target = db.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
        if not target:
            abort(404)
        if action == "verify":
            db.execute(
                "UPDATE users SET verification_status='Verified', verified_at=CURRENT_TIMESTAMP WHERE id=?",
                (user_id,),
            )
            add_notification(db, user_id, "Business verified", "Your supplier verification badge is now active!", "verification", url_for("profile"))
            flash(f"{target['business']} marked Verified.", "success")
        elif action == "reject_verification":
            db.execute("UPDATE users SET verification_status='Rejected' WHERE id=?", (user_id,))
            add_notification(db, user_id, "Verification update", "Your verification request could not be approved. Please update your profile details and try again.", "verification", url_for("profile"))
            flash(f"{target['business']} verification rejected.", "info")
        elif action == "revoke_verification":
            db.execute("UPDATE users SET verification_status='Unverified', verified_at=NULL WHERE id=?", (user_id,))
            flash(f"{target['business']} verification removed.", "info")
        elif action == "toggle_active":
            if target["role"] == "admin":
                flash("Admin accounts cannot be deactivated here.", "warning")
            else:
                new_val = 0 if target["is_active"] else 1
                db.execute("UPDATE users SET is_active=? WHERE id=?", (new_val, user_id))
                flash(f"{target['business']} {'activated' if new_val else 'deactivated'}.", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/report/<int:report_id>/resolve", methods=["POST"])
@admin_required
def admin_resolve_report(report_id):
    decision = request.form.get("decision", "Dismissed")
    admin_notes = request.form.get("admin_notes", "").strip()
    if decision not in ("Resolved", "Dismissed", "Unlisted"):
        decision = "Resolved"
    with get_db() as db:
        rep = db.execute("SELECT * FROM reports WHERE id=?", (report_id,)).fetchone()
        if not rep:
            abort(404)
        db.execute(
            "UPDATE reports SET status=?, admin_notes=?, resolved_at=CURRENT_TIMESTAMP WHERE id=?",
            (decision, admin_notes, report_id),
        )
        if decision == "Unlisted":
            db.execute("UPDATE listings SET status='Unavailable' WHERE id=?", (rep["listing_id"],))
        flash(f"Report #{report_id} updated ({decision}).", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/category/add", methods=["POST"])
@admin_required
def admin_add_category():
    name = request.form.get("name", "").strip()
    description = request.form.get("description", "").strip()
    icon = request.form.get("icon", "◈").strip() or "◈"
    if not name:
        flash("Category name is required.", "danger")
        return redirect(url_for("admin_dashboard"))
    try:
        with get_db() as db:
            db.execute("INSERT INTO categories (name, description, icon) VALUES (?, ?, ?)", (name, description, icon))
        flash(f"Category '{name}' added.", "success")
    except sqlite3.IntegrityError:
        flash(f"Category '{name}' already exists.", "warning")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/category/<int:cat_id>/delete", methods=["POST"])
@admin_required
def admin_delete_category(cat_id):
    with get_db() as db:
        cat = db.execute("SELECT * FROM categories WHERE id=?", (cat_id,)).fetchone()
        if not cat:
            abort(404)
        used = db.execute("SELECT COUNT(*) FROM listings WHERE category=?", (cat["name"],)).fetchone()[0]
        if used > 0:
            flash(f"Cannot delete '{cat['name']}' because {used} listing(s) use it.", "warning")
        else:
            db.execute("DELETE FROM categories WHERE id=?", (cat_id,))
            flash(f"Category '{cat['name']}' deleted.", "success")
    return redirect(url_for("admin_dashboard"))


# ---------------------------------------------------------------------------
# Error Handlers & Startup
# ---------------------------------------------------------------------------

@app.errorhandler(400)
def bad_request(_):
    return render_template("error.html", code=400, message="The request could not be processed (or your session expired—please refresh and try again)."), 400


@app.errorhandler(403)
def forbidden(_):
    return render_template("error.html", code=403, message="You don't have permission to access this action."), 403


@app.errorhandler(404)
def not_found(_):
    return render_template("error.html", code=404, message="We couldn't find that page."), 404


@app.errorhandler(413)
def file_too_large(_):
    flash("Uploaded image is too large (maximum 4 MB).", "danger")
    return redirect(request.referrer or url_for("dashboard"))


@app.errorhandler(500)
def server_error(_):
    return render_template("error.html", code=500, message="Something went wrong on the server."), 500


# Safe, idempotent migration on import (works with both `py app.py` and WSGI servers)
init_db()
init_storedetails_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
 