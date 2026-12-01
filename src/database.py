import sqlite3
import json
from datetime import datetime
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent.parent / "phishing_detector.db"

def init_db():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS scan_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            sender_ip TEXT,
            mail_from TEXT,
            subject TEXT,
            global_risk_score REAL,
            risk_category TEXT,
            details_json TEXT
        )
    ''')
    conn.commit()
    conn.close()

def save_scan_result(sender_ip: str, mail_from: str, subject: str, verdict: dict):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO scan_logs (timestamp, sender_ip, mail_from, subject, global_risk_score, risk_category, details_json)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    ''', (
        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        sender_ip,
        mail_from,
        subject,
        verdict["global_risk_score"],
        verdict["risk_category"],
        json.dumps(verdict)
    ))
    conn.commit()
    conn.close()
    
def clear_all_scans():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('DELETE FROM scan_logs')
    conn.commit()
    conn.close()

def get_all_scans():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('SELECT id, timestamp, sender_ip, mail_from, subject, global_risk_score, risk_category, details_json FROM scan_logs ORDER BY id DESC')
    rows = cursor.fetchall()
    conn.close()
    
    results = []
    for r in rows:
        results.append({
            "id": r[0],
            "timestamp": r[1],
            "sender_ip": r[2],
            "mail_from": r[3],
            "subject": r[4],
            "global_risk_score": r[5],
            "risk_category": r[6],
            "details": json.loads(r[7])
        })
    return results