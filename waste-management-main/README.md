# Waste2Worth — B2B Waste-to-Resource Marketplace (Upgraded Edition)

A complete, beginner-friendly Flask + SQLite circular economy marketplace connecting businesses generating reusable industrial surplus with businesses that need those materials.

## Tech Stack
- **Backend:** Python, Flask, SQLite, Werkzeug
- **Frontend:** HTML (Jinja2), CSS, Vanilla JavaScript
- **Charts:** Chart.js (Environmental Impact Dashboard)
- **Maps & Distance:** Leaflet + OpenStreetMap + Haversine formula (strictly real coordinates — never invented)
- **QR Codes:** QRCode.js for printable Exchange IDs

## Project Structure & File Placement
Keep all files in `waste-management-main/`:
- `app.py` — Flask routes, CSRF protection, role checks, API & CSV export
- `helpers.py` — Safe SQLite migrations, Haversine distance, rule-based smart matcher, notifications, upload helpers
- `requirements.txt` — Python dependencies (`Flask`, `Werkzeug`)
- `Waste2Worth.db` — SQLite database (auto-migrated safely on startup; backup saved as `Waste2Worth.db.bak`)
- `static/style.css` — Industrial sustainability theme (forest green, sage, off-white, charcoal)
- `static/app.js` — Favorites toggle, compare bar, flash notifications
- `static/uploads/` — Uploaded material images (auto-created)
- Templates in root folder (`template_folder="."`):
  - `base.html`, `index.html`, `marketplace.html`, `listing_detail.html`, `new_listing.html`
  - `compare.html`, `matches.html`, `favorites.html`
  - `dashboard.html`, `exchange_detail.html`, `profile.html`, `business_profile.html`
  - `notifications.html`, `impact.html`, `admin.html`
  - `login.html`, `register.html`, `error.html`

## Windows VS Code Setup & Run Instructions
```powershell
# 1. Open terminal inside waste-management-main
# 2. (Optional) create and activate virtual environment
py -m venv venv
venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run the application
py app.py
```
Open **http://127.0.0.1:5000** in your browser.

## Demo Accounts
| Role | Email | Password |
|---|---|---|
| Supplier (Verified) | `supplier@waste2worth.demo` | `demo123` |
| Buyer | `buyer@waste2worth.demo` | `demo123` |
| Admin | `admin@waste2worth.demo` | `admin123` |

*(Existing accounts in `Waste2Worth.db` are fully preserved during migration.)*

## Database Migration & Safety
`init_db()` in `helpers.py` runs automatically on startup and is **idempotent**:
- Upgrades the `users` table `CHECK` constraint to allow `'admin'` while copying all existing rows.
- Adds new columns (`phone`, `website`, `bio`, `latitude`, `longitude`, `verification_status`, `preferred_*`, `image_filename`, `exchange_code`, `pickup_date`, `buyer_confirmed`, `supplier_confirmed`, `completed_at`, etc.) using `PRAGMA table_info` checks so existing data is never lost.
- Creates new tables: `categories`, `favorites`, `notifications`, `reviews`, `reports`.
- Normalizes demo email casing (`supplier@waste2worth.demo`, `buyer@waste2worth.demo`).
- Generates unique `W2W-YYYY-XXXX` Exchange IDs for existing requests.
- To restore pre-upgrade data anytime, stop the server and copy `Waste2Worth.db.bak` back to `Waste2Worth.db`.

## Implemented Features
1. **User Management:** Buyer, supplier, combined (`both`), and admin accounts; profile editing; public business profiles; Werkzeug password hashing; admin-controlled supplier verification workflow.
2. **Material Management:** Create, edit, and delete listings (archives to `Unavailable` if exchange history exists); image upload (PNG/JPG/WebP, max 4 MB); categories from DB; quantity/units/price/quality/status; interactive Leaflet map picker for coordinates.
3. **Advanced Marketplace:** Keyword, category, location, price range, min quantity, verified-only, and real Haversine distance-radius filters; sorting by newest/relevance/distance/price; favorite/save toggle; side-by-side comparison (up to 4 items); interactive Leaflet + OpenStreetMap view.
4. **Location-Based Recommendations:** Real Haversine formula distance calculation; nearest-to-farthest sorting; zero fabricated distances when coordinates are missing.
5. **Smart Material Matching:** Transparent rule-based 0–100 scoring (Category 30, Availability 15, Quantity 15, Price 15, Distance/Location 15, Quality & Verification 10) with human-readable match reasons.
6. **Communication & Requests:** Material requests with pickup date & message; supplier accept/reject; contact details unlock once accepted; collection notes updates.
7. **Exchange Tracking:** Unique `W2W-YYYY-XXXX` ID, 4-step status stepper, dual buyer + supplier completion confirmation (auto-deducts listing stock), scannable QR code badge, printable receipt view.
8. **Ratings, Reviews & Reports:** Post-completion mutual 1–5 star ratings and comments; listing reporting workflow; admin-controlled verification badges.
9. **Environmental Impact Dashboard:** Completed exchanges, participating businesses, unit-separated totals, weight-only (`kg` + `tonnes`) estimated diversion, Chart.js category & monthly/yearly trend charts, CSV report export, printable view, explicit methodology disclaimer.
10. **Notifications:** New material matches, new requests, status updates, exchange milestones, saved listing updates, unread counter badge.
11. **Admin Dashboard:** KPI summary, supplier verification approvals/revocations, report moderation (`Resolved` / `Unlisted` / `Dismissed`), user activation/deactivation, listing management, exchange monitoring, category CRUD.
12. **Security:** Session CSRF token validation on every POST request, `HttpOnly`/`SameSite=Lax` cookies, parameterized SQL, safe upload validation, role-based authorization.

## Known Limitations (Honest MVP Boundaries)
- **Local SQLite & dev server:** Use a strong `SECRET_KEY`, HTTPS, PostgreSQL, and a WSGI server (Waitress/Gunicorn) before public production deployment.
- **No external email/SMS sending:** Notifications are delivered in-app via the Alerts feed; contact details are shared inside accepted exchanges.
- **Map/Chart CDNs:** Leaflet, Chart.js, Google Fonts, and QRCode.js load from public CDNs, so an internet connection is needed for map tiles/charts.
- **Environmental metrics:** Reports quantities entered by users and strictly avoids unverified CO₂/emission savings claims.
