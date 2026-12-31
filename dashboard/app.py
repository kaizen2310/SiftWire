"""Self-hosted SafeBrowse Cloud Dashboard & Ingestion API.

Database backend:
- Set DATABASE_URL (e.g., Neon or Supabase PostgreSQL) for persistent cloud storage.
- Leave DATABASE_URL unset to fall back to local SQLite (safebrowse.db).
"""

import csv
from datetime import datetime, timezone
import io
import os
import sqlite3
from urllib.parse import urlparse

from flask import Flask, Response, jsonify, render_template, request

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
# Normalize legacy postgres:// URLs for psycopg
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)
USE_POSTGRES = DATABASE_URL.startswith("postgresql://")

DB_PATH = os.environ.get("DASHBOARD_DB_PATH", os.path.join(BASE_DIR, "safebrowse.db"))
API_KEY = os.environ.get("DASHBOARD_API_KEY", "").strip()

app = Flask(__name__, template_folder=os.path.join(BASE_DIR, "templates"))


def _get_conn():
    if USE_POSTGRES:
        import psycopg
        from psycopg.rows import dict_row

        return psycopg.connect(DATABASE_URL, row_factory=dict_row)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def _placeholder():
    return "%s" if USE_POSTGRES else "?"


def _execute(conn, sql, params=()):
    ph = _placeholder()
    formatted = sql.replace("?", ph)
    return conn.execute(formatted, params)


def init_db():
    if not USE_POSTGRES:
        os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)), exist_ok=True)
    with _get_conn() as conn:
        if USE_POSTGRES:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS events (
                    id SERIAL PRIMARY KEY,
                    url TEXT NOT NULL,
                    domain TEXT NOT NULL,
                    risk_score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
                    risk_level TEXT NOT NULL DEFAULT 'Low',
                    category TEXT NOT NULL DEFAULT 'Benign Flow',
                    source TEXT NOT NULL DEFAULT 'safebrowse_bridge',
                    detected_at TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
        else:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    url TEXT NOT NULL,
                    domain TEXT NOT NULL,
                    risk_score REAL NOT NULL DEFAULT 0.0,
                    risk_level TEXT NOT NULL DEFAULT 'Low',
                    category TEXT NOT NULL DEFAULT 'Benign Flow',
                    source TEXT NOT NULL DEFAULT 'safebrowse_bridge',
                    detected_at TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_domain ON events(domain)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_risk ON events(risk_level)")
        conn.commit()


def is_authorized():
    if not API_KEY:
        return True
    provided = request.headers.get("X-API-Key", "") or request.args.get("api_key", "")
    return provided == API_KEY


def extract_domain(url):
    raw = (url or "").strip()
    if not raw:
        return ""
    if "://" not in raw:
        raw = f"http://{raw}"
    parsed = urlparse(raw)
    return (parsed.netloc or parsed.path.split("/")[0]).lower().removeprefix("www.")


def store_event(payload, default_level="High", default_score=0.99, default_category="Malicious Flow"):
    url = str(payload.get("url") or "").strip()
    if not url:
        return None, "Missing required field: url"

    domain = str(payload.get("domain") or "").strip() or extract_domain(url)
    if not domain:
        return None, "Could not determine domain from url"

    try:
        risk_score = float(payload.get("riskScore", default_score))
    except (TypeError, ValueError):
        risk_score = float(default_score)
    risk_score = max(0.0, min(1.0, risk_score))

    risk_level = str(payload.get("riskLevel") or default_level).strip() or default_level
    category = str(payload.get("category") or default_category).strip() or default_category
    source = str(payload.get("source") or "safebrowse_bridge").strip() or "safebrowse_bridge"
    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    detected_at = str(payload.get("detectedAt") or now_iso).strip() or now_iso

    with _get_conn() as conn:
        if USE_POSTGRES:
            cur = _execute(
                conn,
                """
                INSERT INTO events (url, domain, risk_score, risk_level, category, source, detected_at, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                RETURNING *
                """,
                (url, domain, risk_score, risk_level, category, source, detected_at, now_iso),
            )
            row = cur.fetchone()
        else:
            cur = _execute(
                conn,
                """
                INSERT INTO events (url, domain, risk_score, risk_level, category, source, detected_at, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (url, domain, risk_score, risk_level, category, source, detected_at, now_iso),
            )
            row = _execute(conn, "SELECT * FROM events WHERE id = ?", (cur.lastrowid,)).fetchone()
        conn.commit()
    return dict(row), None


init_db()


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "database": "postgres" if USE_POSTGRES else "sqlite"}), 200


@app.route("/", methods=["GET"])
def dashboard():
    return render_template("index.html", api_key_required=bool(API_KEY))


@app.route("/api/ingest/unsafe-url", methods=["POST"])
def ingest_unsafe():
    if not is_authorized():
        return jsonify({"error": "Unauthorized"}), 401
    payload = request.get_json(silent=True) or {}
    event, err = store_event(
        payload,
        default_level="High",
        default_score=0.99,
        default_category="Malicious Flow",
    )
    if err:
        return jsonify({"error": err}), 400
    return jsonify({"status": "stored", "event": event}), 201


@app.route("/api/ingest/safe-url", methods=["POST"])
def ingest_safe():
    if not is_authorized():
        return jsonify({"error": "Unauthorized"}), 401
    payload = request.get_json(silent=True) or {}
    event, err = store_event(
        payload,
        default_level="Low",
        default_score=0.0,
        default_category="Benign Flow",
    )
    if err:
        return jsonify({"error": err}), 400
    return jsonify({"status": "stored", "event": event}), 201


@app.route("/api/events", methods=["GET"])
def list_events():
    status_filter = (request.args.get("status") or "all").strip().lower()
    query = (request.args.get("q") or "").strip().lower()
    try:
        limit = min(max(int(request.args.get("limit", 100)), 1), 500)
    except ValueError:
        limit = 100

    clauses = []
    params = []

    if status_filter == "unsafe":
        clauses.append("LOWER(risk_level) IN ('high', 'medium', 'critical')")
    elif status_filter == "safe":
        clauses.append("LOWER(risk_level) = 'low'")

    if query:
        clauses.append("(LOWER(domain) LIKE ? OR LOWER(url) LIKE ? OR LOWER(category) LIKE ? OR LOWER(source) LIKE ?)")
        like_q = f"%{query}%"
        params.extend([like_q, like_q, like_q, like_q])

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

    with _get_conn() as conn:
        rows = _execute(
            conn,
            f"SELECT * FROM events {where_sql} ORDER BY id DESC LIMIT ?",
            (*params, limit),
        ).fetchall()
        total = list(_execute(conn, "SELECT COUNT(*) FROM events").fetchone().values())[0] if USE_POSTGRES else _execute(conn, "SELECT COUNT(*) FROM events").fetchone()[0]
        unsafe_row = _execute(
            conn,
            "SELECT COUNT(*) FROM events WHERE LOWER(risk_level) IN ('high', 'medium', 'critical')",
        ).fetchone()
        unsafe_count = list(unsafe_row.values())[0] if USE_POSTGRES else unsafe_row[0]
        safe_row = _execute(
            conn,
            "SELECT COUNT(*) FROM events WHERE LOWER(risk_level) = 'low'",
        ).fetchone()
        safe_count = list(safe_row.values())[0] if USE_POSTGRES else safe_row[0]
        last_row = _execute(conn, "SELECT detected_at FROM events ORDER BY id DESC LIMIT 1").fetchone()
        last_event_at = (last_row["detected_at"] if last_row else None)
        uniq_row = _execute(conn, "SELECT COUNT(DISTINCT domain) FROM events").fetchone()
        unique_domains = list(uniq_row.values())[0] if USE_POSTGRES else uniq_row[0]

    return jsonify({
        "summary": {
            "total": total,
            "unsafe": unsafe_count,
            "safe": safe_count,
            "unique_domains": unique_domains,
            "last_event_at": last_event_at,
        },
        "events": [dict(r) for r in rows],
    })


@app.route("/api/events/<int:event_id>", methods=["DELETE"])
def delete_event(event_id):
    if not is_authorized():
        return jsonify({"error": "Unauthorized"}), 401
    with _get_conn() as conn:
        cur = _execute(conn, "DELETE FROM events WHERE id = ?", (event_id,))
        conn.commit()
    if cur.rowcount == 0:
        return jsonify({"error": "Not found"}), 404
    return jsonify({"deleted": event_id}), 200


@app.route("/api/export.csv", methods=["GET"])
def export_csv():
    with _get_conn() as conn:
        rows = _execute(
            conn,
            "SELECT id, domain, url, risk_score, risk_level, category, source, detected_at FROM events ORDER BY id DESC",
        ).fetchall()

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "domain", "url", "risk_score", "risk_level", "category", "source", "detected_at"])
    for r in rows:
        writer.writerow([r["id"], r["domain"], r["url"], r["risk_score"], r["risk_level"], r["category"], r["source"], r["detected_at"]])

    return Response(
        buf.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=safebrowse_events.csv"},
    )


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8080))
    app.run(host="0.0.0.0", port=port, debug=False)