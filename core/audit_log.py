"""
VaultTransfer - Ed25519-Signed Hash-Chained Audit Log
Prevents attackers from altering or erasing forensic evidence (repudiation/tampering).
"""
import os
import json
import base64
import sqlite3
import hashlib
from datetime import datetime, timezone
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization


class SignedAuditLog:
    """Tamper-evident SQLite audit log using SHA-256 hash chaining + Ed25519 signatures."""

    def __init__(self, db_path: str = "audit/vault_audit.db", key_dir: str = "keys"):
        self.db_path = db_path
        self.key_dir = key_dir
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        os.makedirs(key_dir, exist_ok=True)
        self.priv_key, self.pub_key = self._load_or_create_signing_key()
        self._init_db()

    def _load_or_create_signing_key(self):
        priv_path = os.path.join(self.key_dir, "audit_ed25519_priv.pem")
        pub_path = os.path.join(self.key_dir, "audit_ed25519_pub.pem")
        if os.path.exists(priv_path):
            with open(priv_path, "rb") as f:
                priv = serialization.load_pem_private_key(f.read(), password=None)
            return priv, priv.public_key()
        priv = Ed25519PrivateKey.generate()
        pub = priv.public_key()
        with open(priv_path, "wb") as f:
            f.write(priv.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            ))
        with open(pub_path, "wb") as f:
            f.write(pub.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            ))
        return priv, pub

    def _init_db(self):
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    resource TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    status_code TEXT NOT NULL,
                    details TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL,
                    signature TEXT NOT NULL
                )
            """)
            conn.commit()

    def _get_last_hash(self, conn) -> str:
        row = conn.execute("SELECT entry_hash FROM audit_events ORDER BY id DESC LIMIT 1").fetchone()
        return row[0] if row else "0" * 64

    @staticmethod
    def _canonical_payload(ts, actor, action, resource, verdict, status_code, details, prev_hash) -> bytes:
        obj = {
            "timestamp": ts,
            "actor": actor,
            "action": action,
            "resource": resource,
            "verdict": verdict,
            "status_code": status_code,
            "details": details,
            "prev_hash": prev_hash,
        }
        return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def log(self, actor: str, action: str, resource: str, verdict: str, status_code: str, details: str) -> dict:
        ts = datetime.now(timezone.utc).isoformat()
        with sqlite3.connect(self.db_path) as conn:
            prev_hash = self._get_last_hash(conn)
            payload = self._canonical_payload(ts, actor, action, resource, verdict, status_code, details, prev_hash)
            entry_hash = hashlib.sha256(payload).hexdigest()
            sig_b64 = base64.b64encode(self.priv_key.sign(entry_hash.encode("ascii"))).decode("ascii")
            conn.execute(
                """INSERT INTO audit_events
                   (timestamp, actor, action, resource, verdict, status_code, details, prev_hash, entry_hash, signature)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (ts, actor, action, resource, verdict, status_code, details, prev_hash, entry_hash, sig_b64),
            )
            conn.commit()
        return {"timestamp": ts, "entry_hash": entry_hash, "verdict": verdict, "status_code": status_code}

    def verify_chain(self) -> tuple:
        """Verifies every hash link and every Ed25519 signature across the entire log."""
        with sqlite3.connect(self.db_path) as conn:
            rows = conn.execute(
                "SELECT id, timestamp, actor, action, resource, verdict, status_code, details, prev_hash, entry_hash, signature "
                "FROM audit_events ORDER BY id ASC"
            ).fetchall()

        expected_prev = "0" * 64
        for row in rows:
            eid, ts, actor, action, resource, verdict, status_code, details, prev_hash, entry_hash, sig_b64 = row
            if prev_hash != expected_prev:
                return False, f"Broken hash chain at event ID {eid}"
            payload = self._canonical_payload(ts, actor, action, resource, verdict, status_code, details, prev_hash)
            recomputed = hashlib.sha256(payload).hexdigest()
            if recomputed != entry_hash:
                return False, f"Modified event payload detected at event ID {eid}"
            try:
                self.pub_key.verify(base64.b64decode(sig_b64), entry_hash.encode("ascii"))
            except Exception:
                return False, f"Invalid Ed25519 signature at event ID {eid}"
            expected_prev = entry_hash
        return True, f"All {len(rows)} audit records verified (hash chain + Ed25519 intact)"

    def fetch_recent(self, limit: int = 50) -> list:
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute("SELECT * FROM audit_events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]
