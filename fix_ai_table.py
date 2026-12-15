
from database.db import get_connection

conn = get_connection()
cursor = conn.cursor()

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

cursor.execute("""
    SELECT name
    FROM sqlite_master
    WHERE type = 'table'
""")

print("Database tables:")
for table in cursor.fetchall():
    print("-", table[0])

conn.close()

print("\nAI explanations table created successfully!")
