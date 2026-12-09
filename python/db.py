"""
Lightweight SQLite Database Layer for ACLC College Ormoc City Library Server.
Initializes schema from db/schema.sql plus admins, sessions, and scan_events tables.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional


def hash_password(password: str, salt: Optional[str] = None) -> str:
    salt_hex = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 100_000)
    return f"{salt_hex}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    if "$" not in stored_hash:
        return False
    salt_hex, expected_hex = stored_hash.split("$", 1)
    try:
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 100_000)
    except ValueError:
        return False
    return hmac.compare_digest(dk.hex(), expected_hex)


class LibraryDB:
    def __init__(self, db_path: Path, schema_path: Optional[Path] = None) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema(schema_path)

    def _init_schema(self, schema_path: Optional[Path]) -> None:
        with self._lock:
            if schema_path and schema_path.exists():
                self._conn.executescript(schema_path.read_text(encoding="utf-8"))
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS admins (
                  id INTEGER PRIMARY KEY AUTOINCREMENT,
                  email TEXT NOT NULL UNIQUE,
                  password_hash TEXT NOT NULL,
                  role TEXT NOT NULL DEFAULT 'admin',
                  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );

                CREATE TABLE IF NOT EXISTS sessions (
                  token TEXT PRIMARY KEY,
                  admin_id INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
                  expires_at REAL NOT NULL,
                  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );

                CREATE TABLE IF NOT EXISTS scan_events (
                  seq INTEGER PRIMARY KEY AUTOINCREMENT,
                  code TEXT NOT NULL,
                  target TEXT NOT NULL DEFAULT 'auto',
                  source TEXT NOT NULL DEFAULT 'phone',
                  cover_url TEXT NOT NULL DEFAULT '',
                  ts REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS fine_logs (
                  id INTEGER PRIMARY KEY AUTOINCREMENT,
                  member_key TEXT NOT NULL,
                  borrower_name TEXT NOT NULL,
                  book_title TEXT NOT NULL,
                  book_isbn TEXT NOT NULL DEFAULT '',
                  due_date TEXT NOT NULL DEFAULT '',
                  overdue_days INTEGER NOT NULL DEFAULT 0,
                  amount REAL NOT NULL DEFAULT 0,
                  paid INTEGER NOT NULL DEFAULT 0,
                  paid_at TIMESTAMP NULL,
                  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
                """
            )
            cols = {r["name"] for r in self._conn.execute("PRAGMA table_info(books)").fetchall()}
            if "cover_url" not in cols:
                self._conn.execute("ALTER TABLE books ADD COLUMN cover_url TEXT NOT NULL DEFAULT ''")
            loan_cols = {r["name"] for r in self._conn.execute("PRAGMA table_info(loans)").fetchall()}
            if "receipt_no" not in loan_cols:
                self._conn.execute("ALTER TABLE loans ADD COLUMN receipt_no TEXT NOT NULL DEFAULT ''")
            if "copy_barcode" not in loan_cols:
                self._conn.execute("ALTER TABLE loans ADD COLUMN copy_barcode TEXT NOT NULL DEFAULT ''")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS book_copies (
                  id INTEGER PRIMARY KEY AUTOINCREMENT,
                  book_id INTEGER NOT NULL REFERENCES books(id) ON DELETE CASCADE,
                  barcode TEXT NOT NULL UNIQUE,
                  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            self._conn.commit()

    def ensure_admin(self, email: str, password: str) -> None:
        clean_email = str(email or "").strip().lower()
        clean_pw = str(password or "")
        if not clean_email or not clean_pw:
            return
        with self._lock:
            row = self._conn.execute("SELECT id FROM admins WHERE email = ?", (clean_email,)).fetchone()
            pw_hash = hash_password(clean_pw)
            if row:
                self._conn.execute("UPDATE admins SET password_hash = ? WHERE id = ?", (pw_hash, row["id"]))
            else:
                self._conn.execute(
                    "INSERT INTO admins (email, password_hash, role) VALUES (?, ?, 'admin')",
                    (clean_email, pw_hash),
                )
            self._conn.commit()

    def authenticate_admin(self, email: str, password: str, ttl_seconds: int = 86400) -> Optional[Dict[str, Any]]:
        clean_email = str(email or "").strip().lower()
        clean_pw = str(password or "")
        if not clean_email or not clean_pw:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT id, email, password_hash, role FROM admins WHERE email = ?",
                (clean_email,),
            ).fetchone()
            if not row or not verify_password(clean_pw, row["password_hash"]):
                return None
            token = secrets.token_urlsafe(32)
            expires_at = time.time() + ttl_seconds
            self._conn.execute(
                "INSERT INTO sessions (token, admin_id, expires_at) VALUES (?, ?, ?)",
                (token, row["id"], expires_at),
            )
            self._conn.commit()
            return {
                "token": token,
                "expires_at": expires_at,
                "admin": {"id": row["id"], "email": row["email"], "role": row["role"]},
            }

    def get_session(self, token: str) -> Optional[Dict[str, Any]]:
        clean_token = str(token or "").strip()
        if not clean_token:
            return None
        now = time.time()
        with self._lock:
            row = self._conn.execute(
                """
                SELECT s.token, s.expires_at, a.id AS admin_id, a.email, a.role
                FROM sessions s
                JOIN admins a ON a.id = s.admin_id
                WHERE s.token = ?
                """,
                (clean_token,),
            ).fetchone()
            if not row:
                return None
            if float(row["expires_at"]) < now:
                self._conn.execute("DELETE FROM sessions WHERE token = ?", (clean_token,))
                self._conn.commit()
                return None
            return {
                "token": row["token"],
                "admin": {"id": row["admin_id"], "email": row["email"], "role": row["role"]},
            }

    def delete_session(self, token: str) -> None:
        clean_token = str(token or "").strip()
        if not clean_token:
            return
        with self._lock:
            self._conn.execute("DELETE FROM sessions WHERE token = ?", (clean_token,))
            self._conn.commit()

    def record_scan_event(self, code: str, target: str, source: str, cover_url: str, ts: float) -> int:
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO scan_events (code, target, source, cover_url, ts) VALUES (?, ?, ?, ?, ?)",
                (code, target, source, cover_url, ts),
            )
            self._conn.commit()
            return int(cur.lastrowid or 0)

    def recent_scan_events(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT seq, code, target, source, cover_url, ts FROM scan_events ORDER BY seq DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in reversed(rows)]

    @staticmethod
    def _norm_code(code: str) -> str:
        return re.sub(r"[^A-Za-z0-9]", "", str(code or "")).upper()

    @staticmethod
    def _parse_date(val: str) -> Optional[datetime]:
        text = str(val or "").strip()
        for fmt in ("%b %d, %Y", "%Y-%m-%d", "%m/%d/%Y"):
            try:
                return datetime.strptime(text, fmt)
            except ValueError:
                continue
        return None

    @staticmethod
    def _fmt_date(dt: datetime) -> str:
        return dt.strftime("%b %d, %Y")

    def _calc_overdue_days(self, due_date_str: str) -> int:
        due = self._parse_date(due_date_str)
        if not due:
            return 0
        now = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
        delta = (now - due).days
        return max(0, delta)

    def list_books(self) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT b.id, b.title, b.author, b.isbn, b.category, b.copies, b.available, b.cover_index, b.cover_url,
                       (SELECT COUNT(*) FROM book_copies c WHERE c.book_id = b.id) AS linked_barcodes
                FROM books b
                ORDER BY b.id DESC
                """
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["linked_barcodes"] = max(1 if d.get("isbn") else 0, int(d.get("linked_barcodes") or 0))
                out.append(d)
            return out

    def link_copy_barcode(self, book_id: str, barcode: str) -> Dict[str, Any]:
        clean_code = str(barcode or "").strip()
        if not clean_code:
            return {"ok": False, "error": "Barcode is required"}
        norm = self._norm_code(clean_code)
        with self._lock:
            book_row = self._conn.execute("SELECT * FROM books WHERE id = ?", (book_id,)).fetchone()
            if not book_row:
                return {"ok": False, "error": "Book not found"}
            if book_row["isbn"]:
                self._conn.execute(
                    "INSERT OR IGNORE INTO book_copies (book_id, barcode) VALUES (?, ?)",
                    (book_row["id"], book_row["isbn"]),
                )
            existing_copies = self._conn.execute("SELECT book_id, barcode FROM book_copies").fetchall()
            for c in existing_copies:
                if self._norm_code(c["barcode"]) == norm:
                    return {"ok": False, "error": f"Barcode {clean_code} is already linked"}
            self._conn.execute(
                "INSERT INTO book_copies (book_id, barcode) VALUES (?, ?)",
                (book_row["id"], clean_code),
            )
            cnt_row = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM book_copies WHERE book_id = ?",
                (book_row["id"],),
            ).fetchone()
            linked_count = int(cnt_row["cnt"] or 1)
            copies = int(book_row["copies"] or 1)
            if linked_count > copies:
                self._conn.execute(
                    "UPDATE books SET copies = ?, available = available + 1, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                    (linked_count, book_row["id"]),
                )
            self._conn.commit()
            updated = dict(self._conn.execute("SELECT * FROM books WHERE id = ?", (book_row["id"],)).fetchone())
            updated["linked_barcodes"] = linked_count
            return {
                "ok": True,
                "book": updated,
                "linked_count": linked_count,
                "remaining": max(0, int(updated["copies"] or 1) - linked_count),
            }

    def get_sync_snapshot(self) -> Dict[str, Any]:
        with self._lock:
            books = [
                dict(r)
                for r in self._conn.execute(
                    "SELECT id, title, author, isbn, category, copies, available, cover_index, cover_url FROM books ORDER BY id DESC"
                ).fetchall()
            ]
            members = [
                dict(r)
                for r in self._conn.execute(
                    "SELECT id, student_id, name, dept, status FROM members ORDER BY id DESC"
                ).fetchall()
            ]
            loans = [
                dict(r)
                for r in self._conn.execute(
                    "SELECT id, book_id, member_id, book_title, borrower_name, borrowed_date, due_date, status, cover_index FROM loans WHERE returned_at IS NULL ORDER BY id DESC"
                ).fetchall()
            ]
            return {"books": books, "members": members, "loans": loans}

    def lookup_barcode(self, code: str, fine_rate: float = 10.0) -> Dict[str, Any]:
        clean = str(code or "").strip()
        norm = self._norm_code(clean)
        if not clean:
            return {"status": "empty"}
        with self._lock:
            books = self._conn.execute(
                "SELECT id, title, author, isbn, category, copies, available, cover_index, cover_url FROM books"
            ).fetchall()
            # 1. Direct Receipt No. match (e.g. REC-2026-00006)
            receipt_row = self._conn.execute(
                """
                SELECT id, book_id, member_id, book_title, borrower_name, borrowed_date, due_date, status, receipt_no
                FROM loans
                WHERE returned_at IS NULL AND receipt_no != '' AND UPPER(TRIM(receipt_no)) = UPPER(?)
                ORDER BY id DESC LIMIT 1
                """,
                (clean,),
            ).fetchone()
            if receipt_row:
                r_loan = dict(receipt_row)
                r_book = None
                for b in books:
                    if str(b["id"]) == str(r_loan.get("book_id")) or b["title"].strip().lower() == r_loan["book_title"].strip().lower():
                        r_book = dict(b)
                        break
                if not r_book:
                    r_book = {
                        "id": r_loan.get("book_id") or 0,
                        "title": r_loan["book_title"],
                        "author": "",
                        "isbn": clean,
                        "category": "General",
                        "copies": 1,
                        "available": 0,
                        "cover_index": 1,
                        "cover_url": "",
                    }
                overdue_days = self._calc_overdue_days(r_loan["due_date"])
                if r_loan["status"] == "Overdue" and overdue_days == 0:
                    overdue_days = 1
                fine_amount = round(overdue_days * fine_rate, 2)
                logs = self._conn.execute(
                    "SELECT id, borrower_name, book_title, due_date, overdue_days, amount, paid, created_at FROM fine_logs WHERE LOWER(borrower_name) = LOWER(?) ORDER BY id DESC LIMIT 10",
                    (r_loan["borrower_name"],),
                ).fetchall()
                r_loan["overdue_days"] = overdue_days
                r_loan["fine_amount"] = fine_amount
                r_loan["is_overdue"] = overdue_days > 0 or r_loan["status"] == "Overdue"
                r_loan["logs"] = [dict(r) for r in logs]
                return {
                    "status": "borrowed",
                    "code": r_book.get("isbn") or clean,
                    "book": r_book,
                    "loan": r_loan,
                    "active_loans": [r_loan],
                    "logs": r_loan["logs"],
                }

            # 2. Unique copy barcode lookup (book_copies)
            copy_rows = self._conn.execute("SELECT id, book_id, barcode FROM book_copies").fetchall()
            matched_copy = None
            for cr in copy_rows:
                if self._norm_code(cr["barcode"]) == norm:
                    matched_copy = dict(cr)
                    break
            if matched_copy:
                copy_book = next((dict(b) for b in books if str(b["id"]) == str(matched_copy["book_id"])), None)
                if copy_book:
                    copy_loan_row = self._conn.execute(
                        """
                        SELECT id, book_id, member_id, book_title, borrower_name, borrowed_date, due_date, status, receipt_no, copy_barcode
                        FROM loans
                        WHERE returned_at IS NULL AND copy_barcode != '' AND UPPER(TRIM(copy_barcode)) = UPPER(?)
                        ORDER BY id DESC LIMIT 1
                        """,
                        (matched_copy["barcode"],),
                    ).fetchone()
                    if copy_loan_row:
                        c_loan = dict(copy_loan_row)
                        overdue_days = self._calc_overdue_days(c_loan["due_date"])
                        if c_loan["status"] == "Overdue" and overdue_days == 0:
                            overdue_days = 1
                        fine_amount = round(overdue_days * fine_rate, 2)
                        logs = self._conn.execute(
                            "SELECT id, borrower_name, book_title, due_date, overdue_days, amount, paid, created_at FROM fine_logs WHERE LOWER(borrower_name) = LOWER(?) ORDER BY id DESC LIMIT 10",
                            (c_loan["borrower_name"],),
                        ).fetchall()
                        c_loan["overdue_days"] = overdue_days
                        c_loan["fine_amount"] = fine_amount
                        c_loan["is_overdue"] = overdue_days > 0 or c_loan["status"] == "Overdue"
                        c_loan["logs"] = [dict(r) for r in logs]
                        return {
                            "status": "borrowed",
                            "code": matched_copy["barcode"],
                            "book": copy_book,
                            "loan": c_loan,
                            "active_loans": [c_loan],
                            "logs": c_loan["logs"],
                        }
                    if int(copy_book.get("available") or 0) > 0:
                        return {"status": "available", "code": matched_copy["barcode"], "book": copy_book}

            matched_book = None
            for b in books:
                if self._norm_code(b["isbn"]) == norm or str(b["id"]) == clean:
                    matched_book = dict(b)
                    break
            if not matched_book:
                return {"status": "new", "code": clean}

            loan_rows = self._conn.execute(
                """
                SELECT id, book_id, member_id, book_title, borrower_name, borrowed_date, due_date, status, receipt_no
                FROM loans
                WHERE returned_at IS NULL AND (book_id = ? OR LOWER(book_title) = LOWER(?))
                ORDER BY id DESC
                """,
                (matched_book["id"], matched_book["title"]),
            ).fetchall()

            active_loans: List[Dict[str, Any]] = []
            for loan_row in loan_rows:
                loan = dict(loan_row)
                overdue_days = self._calc_overdue_days(loan["due_date"])
                if loan["status"] == "Overdue" and overdue_days == 0:
                    overdue_days = 1
                fine_amount = round(overdue_days * fine_rate, 2)
                logs = self._conn.execute(
                    "SELECT id, borrower_name, book_title, due_date, overdue_days, amount, paid, created_at FROM fine_logs WHERE LOWER(borrower_name) = LOWER(?) ORDER BY id DESC LIMIT 10",
                    (loan["borrower_name"],),
                ).fetchall()
                loan["overdue_days"] = overdue_days
                loan["fine_amount"] = fine_amount
                loan["is_overdue"] = overdue_days > 0 or loan["status"] == "Overdue"
                loan["logs"] = [dict(r) for r in logs]
                active_loans.append(loan)

            avail_count = int(matched_book.get("available") or 0)
            if avail_count > 0:
                if active_loans:
                    return {
                        "status": "mixed",
                        "code": clean,
                        "book": matched_book,
                        "loan": active_loans[0],
                        "active_loans": active_loans,
                        "logs": active_loans[0]["logs"],
                    }
                return {"status": "available", "code": clean, "book": matched_book}

            if active_loans:
                return {
                    "status": "borrowed",
                    "code": clean,
                    "book": matched_book,
                    "loan": active_loans[0],
                    "active_loans": active_loans,
                    "logs": active_loans[0]["logs"],
                }

            return {"status": "unavailable", "code": clean, "book": matched_book}

    def register_book(self, data: Dict[str, Any]) -> Dict[str, Any]:
        title = str(data.get("title") or "").strip()
        isbn = str(data.get("isbn") or data.get("code") or "").strip()
        author = str(data.get("author") or "").strip()
        category = str(data.get("category") or "General").strip() or "General"
        copies = max(1, int(data.get("copies") or 1))
        cover_url = str(data.get("coverUrl") or data.get("cover_url") or "").strip()
        existing_book_id = str(data.get("existingBookId") or data.get("existing_book_id") or "").strip()
        if not isbn:
            raise ValueError("Barcode/ISBN is required")
        norm = self._norm_code(isbn)
        with self._lock:
            if existing_book_id:
                parent = self._conn.execute("SELECT * FROM books WHERE id = ?", (existing_book_id,)).fetchone()
                if parent:
                    self._conn.execute(
                        "INSERT OR IGNORE INTO book_copies (book_id, barcode) VALUES (?, ?)",
                        (parent["id"], isbn),
                    )
                    self._conn.execute(
                        "UPDATE books SET copies = copies + 1, available = available + 1, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                        (parent["id"],),
                    )
                    self._conn.commit()
                    updated = self._conn.execute("SELECT * FROM books WHERE id = ?", (parent["id"],)).fetchone()
                    return dict(updated)
            if not title:
                raise ValueError("Title and barcode/ISBN are required")
            existing = self._conn.execute("SELECT id, isbn FROM books").fetchall()
            for row in existing:
                if self._norm_code(row["isbn"]) == norm:
                    self._conn.execute(
                        """
                        UPDATE books SET title = ?, author = ?, category = ?, copies = copies + ?, available = available + ?,
                        cover_url = CASE WHEN ? != '' THEN ? ELSE cover_url END, updated_at = CURRENT_TIMESTAMP
                        WHERE id = ?
                        """,
                        (title, author, category, copies, copies, cover_url, cover_url, row["id"]),
                    )
                    self._conn.execute(
                        "INSERT OR IGNORE INTO book_copies (book_id, barcode) VALUES (?, ?)",
                        (row["id"], isbn),
                    )
                    self._conn.commit()
                    updated = self._conn.execute("SELECT * FROM books WHERE id = ?", (row["id"],)).fetchone()
                    return dict(updated)
            cur = self._conn.execute(
                """
                INSERT INTO books (title, author, isbn, category, copies, available, cover_index, cover_url)
                VALUES (?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (title, author, isbn, category, copies, copies, cover_url),
            )
            self._conn.execute(
                "INSERT OR IGNORE INTO book_copies (book_id, barcode) VALUES (?, ?)",
                (cur.lastrowid, isbn),
            )
            self._conn.commit()
            created = self._conn.execute("SELECT * FROM books WHERE id = ?", (cur.lastrowid,)).fetchone()
            return dict(created)

    def update_book(self, identifier: str, data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        clean = str(identifier or "").strip()
        norm = self._norm_code(clean)
        title = str(data.get("title") or "").strip()
        isbn = str(data.get("isbn") or "").strip()
        author = str(data.get("author") or "").strip()
        category = str(data.get("category") or "General").strip() or "General"
        if not title or not isbn:
            raise ValueError("Title and barcode/ISBN are required")
        with self._lock:
            rows = self._conn.execute("SELECT * FROM books").fetchall()
            target = None
            for r in rows:
                if str(r["id"]) == clean or self._norm_code(r["isbn"]) == norm:
                    target = dict(r)
                    break
            if not target:
                return None
            next_copies = max(1, int(data.get("copies") or target["copies"] or 1))
            delta = next_copies - int(target["copies"] or 1)
            next_available = max(0, min(next_copies, int(target["available"] or 0) + delta))
            self._conn.execute(
                """
                UPDATE books
                SET title = ?, author = ?, isbn = ?, category = ?, copies = ?, available = ?, updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                (title, author, isbn, category, next_copies, next_available, target["id"]),
            )
            self._conn.commit()
            updated = self._conn.execute("SELECT * FROM books WHERE id = ?", (target["id"],)).fetchone()
            return dict(updated)

    def delete_book(self, identifier: str) -> Optional[Dict[str, Any]]:
        clean = str(identifier or "").strip()
        norm = self._norm_code(clean)
        with self._lock:
            rows = self._conn.execute("SELECT * FROM books").fetchall()
            target = None
            for r in rows:
                if str(r["id"]) == clean or self._norm_code(r["isbn"]) == norm:
                    target = dict(r)
                    break
            if not target:
                return None
            self._conn.execute("DELETE FROM books WHERE id = ?", (target["id"],))
            self._conn.commit()
            return target

    def get_fine_summary(self) -> Dict[str, float]:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT
                  COALESCE(SUM(CASE WHEN paid = 1 THEN amount ELSE 0 END), 0) AS total_collected,
                  COALESCE(SUM(CASE WHEN paid = 0 THEN amount ELSE 0 END), 0) AS total_outstanding
                FROM fine_logs
                """
            ).fetchone()
            return {
                "total_collected": round(float(row["total_collected"] or 0), 2),
                "total_outstanding": round(float(row["total_outstanding"] or 0), 2),
            }

    def check_member_clearance(self, query: str, fine_rate: float = 10.0) -> Dict[str, Any]:
        clean = str(query or "").strip()
        with self._lock:
            member_row = self._conn.execute(
                "SELECT id, student_id, name, dept, status FROM members WHERE LOWER(student_id) = LOWER(?) OR LOWER(name) = LOWER(?) LIMIT 1",
                (clean, clean),
            ).fetchone()
            member = dict(member_row) if member_row else {"student_id": "", "name": clean, "dept": "BSIT", "status": "Active"}
            borrower_name = member["name"] or clean
            student_id = member.get("student_id") or ""

            active_loans = self._conn.execute(
                "SELECT id, book_title, borrowed_date, due_date, status FROM loans WHERE returned_at IS NULL AND LOWER(borrower_name) = LOWER(?)",
                (borrower_name,),
            ).fetchall()
            overdue_loans = []
            for l in active_loans:
                od = self._calc_overdue_days(l["due_date"])
                if od > 0 or l["status"] == "Overdue":
                    days = max(1, od) if l["status"] == "Overdue" and od == 0 else od
                    overdue_loans.append({**dict(l), "overdue_days": days, "fine_amount": round(days * fine_rate, 2)})

            unpaid_rows = self._conn.execute(
                """
                SELECT id, borrower_name, book_title, book_isbn, due_date, overdue_days, amount, paid, created_at
                FROM fine_logs
                WHERE paid = 0 AND (LOWER(borrower_name) = LOWER(?) OR (? != '' AND LOWER(member_key) = LOWER(?)))
                ORDER BY id DESC
                """,
                (borrower_name, student_id, student_id),
            ).fetchall()
            unpaid_fines = [dict(r) for r in unpaid_rows]
            fine_total = round(sum(f["amount"] for f in unpaid_fines) + sum(l["fine_amount"] for l in overdue_loans), 2)
            cleared = len(overdue_loans) == 0 and len(unpaid_fines) == 0
            summary_row = self._conn.execute(
                "SELECT COALESCE(SUM(CASE WHEN paid = 1 THEN amount ELSE 0 END), 0) AS total_collected FROM fine_logs"
            ).fetchone()
            return {
                "cleared": cleared,
                "member": member,
                "overdue_loans": overdue_loans,
                "unpaid_fines": unpaid_fines,
                "total_due": fine_total,
                "total_collected": round(float(summary_row["total_collected"] or 0), 2),
            }

    def pay_member_fines(self, query: str, tendered: Optional[float] = None) -> Dict[str, Any]:
        clean = str(query or "").strip()
        with self._lock:
            m_row = self._conn.execute(
                "SELECT student_id, name FROM members WHERE LOWER(student_id) = LOWER(?) OR LOWER(name) = LOWER(?) LIMIT 1",
                (clean, clean),
            ).fetchone()
            alt_name = m_row["name"] if m_row else clean
            alt_sid = m_row["student_id"] if m_row and m_row["student_id"] else clean
            rows = self._conn.execute(
                """
                SELECT id, amount FROM fine_logs
                WHERE paid = 0 AND (
                  LOWER(borrower_name) IN (LOWER(?), LOWER(?))
                  OR LOWER(member_key) IN (LOWER(?), LOWER(?))
                )
                """,
                (clean, alt_name, clean, alt_sid),
            ).fetchall()
            total_due = round(sum(float(r["amount"] or 0) for r in rows), 2)
            money = total_due if tendered is None else float(tendered)
            if total_due > 0 and money < total_due:
                return {
                    "ok": False,
                    "error": f"Insufficient payment: due ₱{total_due:.2f}, received ₱{money:.2f}",
                    "total_due": total_due,
                    "tendered": money,
                    "paid_amount": 0.0,
                    "change": 0.0,
                }
            cur = self._conn.execute(
                """
                UPDATE fine_logs SET paid = 1, paid_at = CURRENT_TIMESTAMP
                WHERE paid = 0 AND (
                  LOWER(borrower_name) IN (LOWER(?), LOWER(?))
                  OR LOWER(member_key) IN (LOWER(?), LOWER(?))
                )
                """,
                (clean, alt_name, clean, alt_sid),
            )
            self._conn.commit()
            coll_row = self._conn.execute(
                "SELECT COALESCE(SUM(CASE WHEN paid = 1 THEN amount ELSE 0 END), 0) AS total_collected FROM fine_logs"
            ).fetchone()
            return {
                "ok": True,
                "count": int(cur.rowcount or 0),
                "total_due": total_due,
                "tendered": round(money, 2),
                "paid_amount": total_due,
                "change": round(max(0.0, money - total_due), 2),
                "total_collected": round(float(coll_row["total_collected"] or 0), 2),
            }

    def sync_client_mutation(self, action: str, data: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            if action == "clearAll":
                self._conn.execute("DELETE FROM loans")
                self._conn.execute("DELETE FROM book_copies")
                self._conn.execute("DELETE FROM books")
                self._conn.execute("DELETE FROM members")
                self._conn.execute("DELETE FROM fine_logs")
                self._conn.commit()
                return {"ok": True}

            if action in ("upsertBook", "addBook", "updateBook"):
                title = str(data.get("title") or "").strip()
                isbn = str(data.get("isbn") or "").strip()
                if not title or not isbn:
                    return {"ok": False, "error": "Title and ISBN required"}
                author = str(data.get("author") or "").strip()
                category = str(data.get("category") or "General").strip() or "General"
                copies = max(1, int(data.get("copies") or 1))
                available = max(0, min(copies, int(data.get("available") if data.get("available") is not None else copies)))
                cover_url = str(data.get("coverUrl") or data.get("cover_url") or "").strip()
                norm = self._norm_code(isbn)
                existing = self._conn.execute("SELECT id, isbn FROM books").fetchall()
                for r in existing:
                    if self._norm_code(r["isbn"]) == norm:
                        self._conn.execute(
                            "UPDATE books SET title=?, author=?, category=?, copies=?, available=?, cover_url=CASE WHEN ?!='' THEN ? ELSE cover_url END, updated_at=CURRENT_TIMESTAMP WHERE id=?",
                            (title, author, category, copies, available, cover_url, cover_url, r["id"]),
                        )
                        self._conn.commit()
                        return {"ok": True}
                self._conn.execute(
                    "INSERT INTO books (title, author, isbn, category, copies, available, cover_index, cover_url) VALUES (?, ?, ?, ?, ?, ?, 1, ?)",
                    (title, author, isbn, category, copies, available, cover_url),
                )
                self._conn.commit()
                return {"ok": True}

            if action == "deleteBook":
                ident = str(data.get("isbn") or data.get("id") or "").strip()
                norm = self._norm_code(ident)
                rows = self._conn.execute("SELECT id, isbn FROM books").fetchall()
                for r in rows:
                    if str(r["id"]) == ident or (norm and self._norm_code(r["isbn"]) == norm):
                        self._conn.execute("DELETE FROM books WHERE id = ?", (r["id"],))
                self._conn.commit()
                return {"ok": True}

            if action == "issueBook":
                title = str(data.get("title") or "").strip()
                borrower = str(data.get("borrower") or "").strip()
                borrowed = str(data.get("borrowed") or "").strip()
                due = str(data.get("due") or "").strip()
                receipt_no = str(data.get("receiptNo") or "").strip()
                if not title or not borrower:
                    return {"ok": False}
                book_row = self._conn.execute("SELECT id, available FROM books WHERE LOWER(title) = LOWER(?) LIMIT 1", (title,)).fetchone()
                book_id = book_row["id"] if book_row else None
                if book_row and int(book_row["available"] or 0) > 0:
                    self._conn.execute("UPDATE books SET available = MAX(0, available - 1), updated_at = CURRENT_TIMESTAMP WHERE id = ?", (book_id,))
                self._conn.execute(
                    "INSERT INTO loans (book_id, book_title, borrower_name, borrowed_date, due_date, status, receipt_no) VALUES (?, ?, ?, ?, ?, 'Borrowed', ?)",
                    (book_id, title, borrower, borrowed, due, receipt_no),
                )
                self._conn.commit()
                return {"ok": True}

            if action == "returnBook":
                title = str(data.get("title") or "").strip()
                borrower = str(data.get("borrower") or "").strip()
                receipt_no = str(data.get("receiptNo") or "").strip()
                loan_row = None
                if receipt_no:
                    loan_row = self._conn.execute(
                        "SELECT id, book_id FROM loans WHERE returned_at IS NULL AND UPPER(receipt_no) = UPPER(?) LIMIT 1",
                        (receipt_no,),
                    ).fetchone()
                if not loan_row and title and borrower:
                    loan_row = self._conn.execute(
                        "SELECT id, book_id FROM loans WHERE returned_at IS NULL AND LOWER(book_title) = LOWER(?) AND LOWER(borrower_name) = LOWER(?) ORDER BY id DESC LIMIT 1",
                        (title, borrower),
                    ).fetchone()
                if loan_row:
                    self._conn.execute("UPDATE loans SET status = 'Returned', returned_at = CURRENT_TIMESTAMP WHERE id = ?", (loan_row["id"],))
                    if loan_row["book_id"]:
                        self._conn.execute("UPDATE books SET available = MIN(copies, available + 1), updated_at = CURRENT_TIMESTAMP WHERE id = ?", (loan_row["book_id"],))
                    self._conn.commit()
                return {"ok": True}
        return {"ok": True}

    def hydrate_from_supabase(self, books: List[Dict[str, Any]], loans: List[Dict[str, Any]]) -> None:
        with self._lock:
            existing_books = self._conn.execute("SELECT id, isbn, title FROM books").fetchall()
            by_norm_isbn = {self._norm_code(r["isbn"]): r["id"] for r in existing_books if r["isbn"]}
            by_title = {r["title"].strip().lower(): r["id"] for r in existing_books if r["title"]}

            for b in books or []:
                title = str(b.get("title") or "").strip()
                isbn = str(b.get("isbn") or "").strip()
                if not title:
                    continue
                author = str(b.get("author") or "").strip()
                category = str(b.get("category") or "General").strip() or "General"
                copies = max(1, int(b.get("copies") or 1))
                avail = max(0, min(copies, int(b.get("available") if b.get("available") is not None else copies)))
                cover_url = str(b.get("cover_url") or b.get("coverUrl") or "").strip()
                norm = self._norm_code(isbn)
                existing_id = by_norm_isbn.get(norm) if norm else None
                if existing_id is None:
                    existing_id = by_title.get(title.lower())
                if existing_id is not None:
                    self._conn.execute(
                        "UPDATE books SET title=?, author=?, isbn=CASE WHEN ?!='' THEN ? ELSE isbn END, category=?, copies=?, available=?, cover_url=CASE WHEN ?!='' THEN ? ELSE cover_url END, updated_at=CURRENT_TIMESTAMP WHERE id=?",
                        (title, author, isbn, isbn, category, copies, avail, cover_url, cover_url, existing_id),
                    )
                    if norm:
                        by_norm_isbn[norm] = existing_id
                    by_title[title.lower()] = existing_id
                else:
                    cur = self._conn.execute(
                        "INSERT INTO books (title, author, isbn, category, copies, available, cover_index, cover_url) VALUES (?, ?, ?, ?, ?, ?, 1, ?)",
                        (title, author, isbn, category, copies, avail, cover_url),
                    )
                    new_id = cur.lastrowid
                    if norm:
                        by_norm_isbn[norm] = new_id
                    by_title[title.lower()] = new_id

            existing_loans = self._conn.execute(
                "SELECT id, book_title, borrower_name, receipt_no FROM loans WHERE returned_at IS NULL"
            ).fetchall()
            seen_receipts = {str(r["receipt_no"] or "").strip().upper() for r in existing_loans if r["receipt_no"]}
            seen_pairs = {(str(r["book_title"] or "").strip().lower(), str(r["borrower_name"] or "").strip().lower()) for r in existing_loans}

            for l in loans or []:
                if l.get("returned_at") or str(l.get("status") or "").strip() == "Returned":
                    continue
                b_title = str(l.get("book_title") or l.get("title") or "").strip()
                borrower = str(l.get("borrower_name") or l.get("borrower") or "").strip()
                receipt_no = str(l.get("receipt_no") or l.get("receiptNo") or "").strip()
                if not b_title or not borrower:
                    continue
                if (receipt_no and receipt_no.upper() in seen_receipts) or ((b_title.lower(), borrower.lower()) in seen_pairs):
                    continue
                book_id = by_title.get(b_title.lower())
                borrowed = str(l.get("borrowed_date") or l.get("borrowed") or "").strip()
                due = str(l.get("due_date") or l.get("due") or "").strip()
                status = str(l.get("status") or "Borrowed").strip() or "Borrowed"
                self._conn.execute(
                    "INSERT INTO loans (book_id, book_title, borrower_name, borrowed_date, due_date, status, receipt_no) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (book_id, b_title, borrower, borrowed, due, status, receipt_no),
                )
                if receipt_no:
                    seen_receipts.add(receipt_no.upper())
                seen_pairs.add((b_title.lower(), borrower.lower()))

            self._conn.commit()

    def borrow_by_barcode(
        self,
        code: str,
        borrower_name: str,
        student_id: str = "",
        dept: str = "BSIT",
        loan_days: int = 14,
        fine_rate: float = 10.0,
        pay_fines: bool = False,
    ) -> Dict[str, Any]:
        if pay_fines:
            self.pay_member_fines(student_id or borrower_name)
        clearance = self.check_member_clearance(student_id or borrower_name, fine_rate=fine_rate)
        if not clearance["cleared"]:
            return {"ok": False, "blocked": True, "clearance": clearance}

        lookup = self.lookup_barcode(code, fine_rate=fine_rate)
        if lookup.get("status") == "new":
            return {"ok": False, "error": "Barcode not registered yet"}
        book = lookup["book"]
        if int(book["available"] or 0) <= 0:
            return {"ok": False, "error": "No available copies"}

        now = datetime.now()
        borrowed_str = self._fmt_date(now)
        due_str = self._fmt_date(now + timedelta(days=loan_days))
        with self._lock:
            m_row = self._conn.execute(
                "SELECT id, name, student_id, dept FROM members WHERE LOWER(name) = LOWER(?) OR (? != '' AND LOWER(student_id) = LOWER(?)) LIMIT 1",
                (borrower_name, student_id, student_id),
            ).fetchone()
            if not m_row:
                cur_m = self._conn.execute(
                    "INSERT INTO members (student_id, name, dept, status) VALUES (?, ?, ?, 'Active')",
                    (student_id, borrower_name, dept or "BSIT"),
                )
                member_id = cur_m.lastrowid
            else:
                member_id = m_row["id"]
                if not borrower_name or borrower_name == student_id:
                    borrower_name = m_row["name"] or borrower_name
                if not student_id:
                    student_id = m_row["student_id"] or ""
                if not dept:
                    dept = m_row["dept"] or "BSIT"
                self._conn.execute(
                    "UPDATE members SET status = 'Active', updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                    (member_id,),
                )

            cur_l = self._conn.execute(
                """
                INSERT INTO loans (book_id, member_id, book_title, borrower_name, borrowed_date, due_date, status, cover_index, copy_barcode)
                VALUES (?, ?, ?, ?, ?, ?, 'Borrowed', ?, ?)
                """,
                (book["id"], member_id, book["title"], borrower_name, borrowed_str, due_str, book.get("cover_index", 1), str(code or "").strip()),
            )
            self._conn.execute(
                "UPDATE books SET available = MAX(0, available - 1), updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                (book["id"],),
            )
            self._conn.commit()
            loan = dict(self._conn.execute("SELECT * FROM loans WHERE id = ?", (cur_l.lastrowid,)).fetchone())
            return {"ok": True, "book": book, "loan": loan, "borrower": borrower_name, "student_id": student_id, "dept": dept}

    def return_by_barcode(
        self,
        code: str,
        pay_fine: bool = False,
        fine_rate: float = 10.0,
        tendered: Optional[float] = None,
        payer_id: str = "",
        loan_id: Optional[int] = None,
    ) -> Dict[str, Any]:
        lookup = self.lookup_barcode(code, fine_rate=fine_rate)
        if lookup.get("status") not in ("borrowed", "mixed"):
            return {"ok": False, "error": "No active loan found for this barcode"}
        book = lookup["book"]
        active_loans = lookup.get("active_loans") or [lookup["loan"]]
        loan = lookup["loan"]
        if loan_id is not None:
            for item in active_loans:
                if str(item.get("id")) == str(loan_id):
                    loan = item
                    break
        overdue_days = int(loan.get("overdue_days") or 0)
        fine_amount = float(loan.get("fine_amount") or 0.0)
        is_overdue = overdue_days > 0 or loan.get("status") == "Overdue"
        effective_fine = max(fine_rate, fine_amount) if is_overdue else 0.0

        if pay_fine and is_overdue:
            if not str(payer_id or "").strip():
                return {"ok": False, "error": "Scan or enter Student/Member ID to pay fine"}
            money = effective_fine if tendered is None else float(tendered)
            if money < effective_fine:
                return {
                    "ok": False,
                    "error": f"Insufficient amount: fine is ₱{effective_fine:.2f}, entered ₱{money:.2f}",
                }
            change_amount = round(money - effective_fine, 2)
        else:
            money = 0.0
            change_amount = 0.0

        with self._lock:
            self._conn.execute(
                "UPDATE loans SET status = 'Returned', returned_at = CURRENT_TIMESTAMP WHERE id = ?",
                (loan["id"],),
            )
            self._conn.execute(
                "UPDATE books SET available = MIN(copies, available + 1), updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                (book["id"],),
            )
            if is_overdue:
                member_key = loan["borrower_name"]
                if loan.get("member_id"):
                    mrow = self._conn.execute("SELECT student_id FROM members WHERE id = ?", (loan["member_id"],)).fetchone()
                    if mrow and mrow["student_id"]:
                        member_key = mrow["student_id"]
                self._conn.execute(
                    """
                    INSERT INTO fine_logs (member_key, borrower_name, book_title, book_isbn, due_date, overdue_days, amount, paid, paid_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, CASE WHEN ? = 1 THEN CURRENT_TIMESTAMP ELSE NULL END)
                    """,
                    (
                        member_key,
                        loan["borrower_name"],
                        book["title"],
                        book["isbn"],
                        loan["due_date"],
                        max(1, overdue_days),
                        effective_fine,
                        1 if pay_fine else 0,
                        1 if pay_fine else 0,
                    ),
                )
            self._conn.commit()
            return {
                "ok": True,
                "book": book,
                "loan": loan,
                "was_overdue": is_overdue,
                "fine_amount": effective_fine,
                "fine_paid": pay_fine,
                "tendered": round(money, 2),
                "paid_amount": effective_fine if pay_fine else 0.0,
                "change": change_amount,
            }

    def close(self) -> None:
        with self._lock:
            self._conn.close()
