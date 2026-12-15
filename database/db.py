
import sqlite3
import json
from pathlib import Path
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit
import ipaddress

from streamlit import cursor

# Database location
BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "pentestai.db"


def validate_target_url(url):
    """Validate a target URL without connecting to it."""

    try:
        parsed = urlsplit(url.strip())

        if parsed.scheme not in ("http", "https"):
            return None

        if not parsed.hostname:
            return None

        if parsed.username or parsed.password:
            return None

        if parsed.query or parsed.fragment:
            return None

        hostname = parsed.hostname.lower()

        # Reject localhost and local/private IP addresses
        if hostname == "localhost" or hostname.endswith(".localhost"):
            return None

        try:
            ip = ipaddress.ip_address(hostname)
            if not ip.is_global:
                return None
        except ValueError:
            pass

        port = parsed.port  # Also checks for invalid ports

        netloc = hostname
        if ":" in hostname:  # IPv6
            netloc = f"[{hostname}]"

        if port:
            netloc = f"{netloc}:{port}"

        path = parsed.path.rstrip("/")

        return urlunsplit((
            parsed.scheme.lower(),
            netloc,
            path,
            "",
            ""
        ))

    except (ValueError, AttributeError):
        return None


def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def initialize_database():

    conn = get_connection()
    cursor = conn.cursor()

    # 1. Targets table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS targets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT UNIQUE NOT NULL,
            authorized INTEGER NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # 2. Scan history table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_id INTEGER NOT NULL,
            target_url TEXT NOT NULL,
            scan_type TEXT NOT NULL,
            results_json TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # 3. Vulnerability findings table
    
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS ai_explanations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL,
            finding_index INTEGER NOT NULL,
            finding_title TEXT NOT NULL,
            explanation TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(scan_id, finding_index),
            FOREIGN KEY (scan_id) REFERENCES scans(id)
        )
    """)


    conn.commit()
    conn.close()


def add_target(url, authorized):
    if not authorized:
        return False, "Authorization confirmation is required."

    clean_url = validate_target_url(url)

    if not clean_url:
        return False, "Invalid or unsupported target URL."

    try:
        with get_connection() as conn:
            conn.execute("""
                INSERT INTO targets (url, authorized, created_at)
                VALUES (?, ?, ?)
            """, (
                clean_url,
                1,
                datetime.now(timezone.utc).isoformat()
            ))

        return True, "Target registered successfully."

    except sqlite3.IntegrityError:
        return False, "This target is already registered."


def get_targets():
    with get_connection() as conn:
        return conn.execute("""
            SELECT id, url, authorized, created_at
            FROM targets
            ORDER BY id DESC
        """).fetchall()


def delete_target(target_id):
    with get_connection() as conn:
        cursor = conn.execute(
            "DELETE FROM targets WHERE id = ?",
            (target_id,)
        )
        return cursor.rowcount > 0


def save_scan(target_id, target_url, scan_type, results):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO scans
        (target_id, target_url, scan_type, results_json)
        VALUES (?, ?, ?, ?)
    """, (
        target_id,
        target_url,
        scan_type,
        json.dumps(results)
    ))

    scan_id = cursor.lastrowid

    conn.commit()
    conn.close()

    return scan_id


def get_scans():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT id, target_id, target_url, scan_type, created_at
        FROM scans
        ORDER BY id DESC
    """)

    rows = cursor.fetchall()
    columns = [column[0] for column in cursor.description]

    scans = [dict(zip(columns, row)) for row in rows]

    conn.close()

    return scans


def get_scan_by_id(scan_id):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute(
        "SELECT * FROM scans WHERE id = ?",
        (scan_id,)
    )

    row = cursor.fetchone()

    if row is None:
        conn.close()
        return None

    columns = [column[0] for column in cursor.description]
    scan = dict(zip(columns, row))

    conn.close()

    scan["results"] = json.loads(scan["results_json"])

    return scan

def save_vulnerability_findings(scan_id, findings):

    conn = get_connection()
    cursor = conn.cursor()

    for finding in findings:
        cursor.execute("""
            INSERT INTO vulnerability_findings
            (scan_id, title, severity, description, recommendation)
            VALUES (?, ?, ?, ?, ?)
        """, (
            scan_id,
            finding["title"],
            finding["severity"],
            finding["description"],
            finding["recommendation"]
        ))

    conn.commit()
    conn.close()


def get_vulnerability_findings(scan_id):

    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT id, scan_id, title, severity,
               description, recommendation, created_at
        FROM vulnerability_findings
        WHERE scan_id = ?
        ORDER BY id DESC
    """, (scan_id,))

    rows = cursor.fetchall()
    columns = [column[0] for column in cursor.description]

    findings = [
        dict(zip(columns, row))
        for row in rows
    ]

    conn.close()

    return findings

def save_ai_explanation(scan_id, finding_index, finding_title, explanation):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO ai_explanations
        (scan_id, finding_index, finding_title, explanation)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(scan_id, finding_index)
        DO UPDATE SET
            finding_title = excluded.finding_title,
            explanation = excluded.explanation,
            created_at = CURRENT_TIMESTAMP
    """, (scan_id, finding_index, finding_title, explanation))

    conn.commit()
    conn.close()


def get_ai_explanation(scan_id, finding_index):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT explanation
        FROM ai_explanations
        WHERE scan_id = ? AND finding_index = ?
    """, (scan_id, finding_index))

    row = cursor.fetchone()
    conn.close()

    return row[0] if row else None
