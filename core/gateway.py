"""
VaultTransfer - Secure MFT API & Parameterized Query Gateway
Mitigates MOVEit Transfer CVE-2023-34362:
  1. Strict input validation + parameterized SQLite queries (eliminates SQL injection)
  2. Strict file-extension allowlist & magic-byte / script-signature check (blocks human2.aspx web shells)
  3. Role-Based Access Control (RBAC) & least-privilege file ownership checks
  4. AES-256-GCM envelope encryption + Bulk Exfiltration Gate + Ed25519 Signed Audit Log
"""
import os
import re
import uuid
import sqlite3
from cryptography.exceptions import InvalidTag
from core.crypto_vault import KeyManagementService, EnvelopeVault
from core.audit_log import SignedAuditLog
from core.anomaly_detector import BulkExfiltrationGate

ALLOWED_EXTENSIONS = {".pdf", ".csv", ".txt", ".json", ".xlsx", ".docx", ".zip"}
BLOCKED_WEB_SHELL_EXTENSIONS = {".aspx", ".ashx", ".asp", ".php", ".jsp", ".exe", ".ps1", ".sh", ".bat"}
SQLI_PATTERNS = [
    r"('|--|;|OR\s+1\s*=\s*1|UNION\s+SELECT|DROP\s+TABLE|EXEC|XP_CMDSHELL)",
]
WEB_SHELL_SIGNATURES = [b"<%", b"<%@ Page", b"Request.Headers", b"System.Diagnostics.Process", b"eval(", b"<?php"]


class VaultTransferGateway:
    """Zero-Trust Managed File Transfer (MFT) Security Gateway."""

    def __init__(self, db_path="audit/mft_metadata.db", audit_db="audit/vault_audit.db",
                 key_dir="keys", storage_dir="storage", max_downloads=5):
        self.db_path = db_path
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        self.kms = KeyManagementService(os.path.join(key_dir, "kms_keys.json"))
        self.vault = EnvelopeVault(self.kms, storage_dir=storage_dir)
        self.audit = SignedAuditLog(db_path=audit_db, key_dir=key_dir)
        self.exfil_gate = BulkExfiltrationGate(max_downloads_per_window=max_downloads)
        self.users = {
            "alice": {"role": "uploader", "dept": "finance"},
            "bob": {"role": "auditor", "dept": "compliance"},
            "admin": {"role": "admin", "dept": "security"},
            "guest": {"role": "viewer", "dept": "external"},
        }
        self._init_db()

    def _init_db(self):
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS files (
                    file_id TEXT PRIMARY KEY,
                    filename TEXT NOT NULL,
                    owner TEXT NOT NULL,
                    dept TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    kek_id TEXT NOT NULL
                )
            """)
            conn.commit()

    @staticmethod
    def _contains_sqli(value: str) -> bool:
        for pat in SQLI_PATTERNS:
            if re.search(pat, value, re.IGNORECASE):
                return True
        return False

    def _authorize(self, actor: str, action: str, target_owner: str = None) -> tuple:
        if actor not in self.users:
            return False, f"Unknown identity '{actor}'"
        role = self.users[actor]["role"]
        if action == "upload" and role not in ("uploader", "admin"):
            return False, f"Role '{role}' is not permitted to upload files"
        if action == "download":
            if role == "admin" or role == "auditor" or actor == target_owner:
                return True, "Authorized"
            return False, f"Role '{role}' cannot access files owned by '{target_owner}'"
        return True, "Authorized"

    def upload_file(self, actor: str, filename: str, content: bytes) -> dict:
        # 1. RBAC check
        ok, msg = self._authorize(actor, "upload")
        if not ok:
            self.audit.log(actor, "UPLOAD", filename, "BLOCKED", "RBAC_DENIED", msg)
            return {"verdict": "BLOCKED", "status_code": "RBAC_DENIED", "message": msg}

        # 2. Input validation / SQLi defense-in-depth
        if self._contains_sqli(filename) or self._contains_sqli(actor):
            msg = "SQL injection signature detected in upload parameters"
            self.audit.log(actor, "UPLOAD", filename, "BLOCKED", "SQLI_BLOCKED", msg)
            return {"verdict": "BLOCKED", "status_code": "SQLI_BLOCKED", "message": msg}

        # 3. Web-shell extension & content inspection (blocks human2.aspx)
        ext = os.path.splitext(filename)[1].lower()
        if ext in BLOCKED_WEB_SHELL_EXTENSIONS or ext not in ALLOWED_EXTENSIONS:
            msg = f"Disallowed or executable file extension '{ext}' blocked"
            self.audit.log(actor, "UPLOAD", filename, "BLOCKED", "WEBSHELL_BLOCKED", msg)
            return {"verdict": "BLOCKED", "status_code": "WEBSHELL_BLOCKED", "message": msg}

        for sig in WEB_SHELL_SIGNATURES:
            if sig in content:
                msg = f"Embedded web-shell/script signature detected inside '{filename}'"
                self.audit.log(actor, "UPLOAD", filename, "BLOCKED", "WEBSHELL_BLOCKED", msg)
                return {"verdict": "BLOCKED", "status_code": "WEBSHELL_BLOCKED", "message": msg}

        # 4. Envelope encryption (AES-256-GCM + wrapped DEK)
        file_id = str(uuid.uuid4())[:12]
        envelope = self.vault.encrypt_and_store(file_id, filename, actor, content)

        # 5. Strictly parameterized SQL INSERT (immune to SQLi)
        dept = self.users[actor]["dept"]
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                "INSERT INTO files (file_id, filename, owner, dept, size_bytes, kek_id) VALUES (?, ?, ?, ?, ?, ?)",
                (file_id, filename, actor, dept, len(content), envelope["key_wrap"]["kek_id"]),
            )
            conn.commit()

        self.audit.log(actor, "UPLOAD", file_id, "ALLOW", "PASS", f"Encrypted '{filename}' with AES-256-GCM (KEK={envelope['key_wrap']['kek_id']})")
        return {"verdict": "ALLOW", "status_code": "PASS", "file_id": file_id, "kek_id": envelope["key_wrap"]["kek_id"]}

    def search_files(self, actor: str, filename_query: str) -> dict:
        """Parameterized search endpoint (blocks CVE-2023-34362 SQLi payloads)."""
        if self._contains_sqli(filename_query) or self._contains_sqli(actor):
            msg = f"SQL injection attempt blocked in search query: {filename_query!r}"
            self.audit.log(actor, "SEARCH", filename_query, "BLOCKED", "SQLI_BLOCKED", msg)
            return {"verdict": "BLOCKED", "status_code": "SQLI_BLOCKED", "message": msg, "results": []}

        # Parameterized query: even if WAF regex were bypassed, SQLite binds input as literal data
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT file_id, filename, owner, dept, size_bytes FROM files WHERE filename LIKE ?",
                (f"%{filename_query}%",),
            ).fetchall()

        results = [dict(r) for r in rows]
        self.audit.log(actor, "SEARCH", filename_query, "ALLOW", "PASS", f"Returned {len(results)} record(s)")
        return {"verdict": "ALLOW", "status_code": "PASS", "results": results}

    def download_file(self, actor: str, file_id: str) -> dict:
        if self._contains_sqli(file_id) or self._contains_sqli(actor):
            msg = f"SQL injection payload blocked in download request: {file_id!r}"
            self.audit.log(actor, "DOWNLOAD", file_id, "BLOCKED", "SQLI_BLOCKED", msg)
            return {"verdict": "BLOCKED", "status_code": "SQLI_BLOCKED", "message": msg}

        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute("SELECT filename, owner, size_bytes FROM files WHERE file_id = ?", (file_id,)).fetchone()

        if not row:
            self.audit.log(actor, "DOWNLOAD", file_id, "BLOCKED", "NOT_FOUND", "File ID not found")
            return {"verdict": "BLOCKED", "status_code": "NOT_FOUND", "message": "File not found"}

        filename, owner, size_bytes = row

        # 1. RBAC ownership check
        ok, msg = self._authorize(actor, "download", target_owner=owner)
        if not ok:
            self.audit.log(actor, "DOWNLOAD", file_id, "BLOCKED", "RBAC_DENIED", msg)
            return {"verdict": "BLOCKED", "status_code": "RBAC_DENIED", "message": msg}

        # 2. Bulk exfiltration anomaly check
        ok, msg = self.exfil_gate.check_and_record(actor, size_bytes)
        if not ok:
            self.audit.log(actor, "DOWNLOAD", file_id, "BLOCKED", "EXFIL_BLOCKED", msg)
            return {"verdict": "BLOCKED", "status_code": "EXFIL_BLOCKED", "message": msg}

        # 3. Authenticated decryption (AES-256-GCM verifies ciphertext & AAD integrity)
        try:
            plaintext = self.vault.load_and_decrypt(file_id)
        except InvalidTag:
            msg = "AES-256-GCM authentication tag verification failed (ciphertext or AAD tampered)"
            self.audit.log(actor, "DOWNLOAD", file_id, "BLOCKED", "TAMPER_DETECTED", msg)
            return {"verdict": "BLOCKED", "status_code": "TAMPER_DETECTED", "message": msg}
        except Exception as exc:
            msg = f"Decryption failed: {exc}"
            self.audit.log(actor, "DOWNLOAD", file_id, "BLOCKED", "DECRYPT_ERROR", msg)
            return {"verdict": "BLOCKED", "status_code": "DECRYPT_ERROR", "message": msg}

        self.audit.log(actor, "DOWNLOAD", file_id, "ALLOW", "PASS", f"Decrypted and delivered '{filename}' ({len(plaintext)} bytes)")
        return {"verdict": "ALLOW", "status_code": "PASS", "filename": filename, "content": plaintext}
