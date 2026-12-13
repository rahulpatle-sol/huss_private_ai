"""Live demo: quietly edit the oldest audit entry, then refresh the Audit tab (it turns red).
Usage: uv run python scripts/tamper_demo.py [path-to-audit.db]"""
import sqlite3
import sys

path = sys.argv[1] if len(sys.argv) > 1 else "pao-data/audit.db"
db = sqlite3.connect(path)
n = db.execute("UPDATE audit SET event = event || ' ' WHERE seq = (SELECT MIN(seq) FROM audit)").rowcount
db.commit()
print("edited the oldest audit entry" if n else "audit log is empty: do something in the UI first")
