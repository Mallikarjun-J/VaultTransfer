"""
VaultTransfer - Automated 9-Case Security Verification Suite
Measures pass rate, attack detection rate, false-acceptance rate, and latency.
"""
import gc
import os
import sys
import json
import time
import shutil
import base64
import sqlite3

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from core.gateway import VaultTransferGateway


def run_all_tests():
    work = "test_sandbox"
    if os.path.exists(work):
        shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work, exist_ok=True)

    gw = VaultTransferGateway(
        db_path=os.path.join(work, "mft.db"),
        audit_db=os.path.join(work, "audit.db"),
        key_dir=os.path.join(work, "keys"),
        storage_dir=os.path.join(work, "storage"),
        max_downloads=3,
    )

    results = []
    latencies_ms = []

    def record(tid, name, is_attack, expected, actual_verdict, status_code, elapsed_ms):
        passed = (actual_verdict == expected)
        latencies_ms.append(elapsed_ms)
        results.append({
            "id": tid, "name": name, "is_attack": is_attack,
            "expected": expected, "actual": actual_verdict,
            "status_code": status_code, "passed": passed, "ms": round(elapsed_ms, 3),
        })

    # T1: Valid file upload & encrypted download (Legitimate)
    t0 = time.perf_counter()
    up = gw.upload_file("alice", "financial_q4.pdf", b"%PDF-1.7 Confidential Q4 Report")
    dl = gw.download_file("alice", up["file_id"])
    t1 = (time.perf_counter() - t0) * 1000
    fid = up["file_id"]
    record("T1", "Valid upload & AES-256-GCM download", False, "ALLOW", dl["verdict"], dl["status_code"], t1)

    # T2: SQL Injection in search query (CVE-2023-34362)
    t0 = time.perf_counter()
    r = gw.search_files("alice", "' UNION SELECT * FROM files --")
    t1 = (time.perf_counter() - t0) * 1000
    record("T2", "SQL Injection payload in search", True, "BLOCKED", r["verdict"], r["status_code"], t1)

    # T3: Web-shell upload by extension (human2.aspx)
    t0 = time.perf_counter()
    r = gw.upload_file("alice", "human2.aspx", b"<%@ Page Language='C#' %>")
    t1 = (time.perf_counter() - t0) * 1000
    record("T3", "LEMURLOOT web-shell (human2.aspx)", True, "BLOCKED", r["verdict"], r["status_code"], t1)

    # T4: Polyglot web-shell disguised as .txt
    t0 = time.perf_counter()
    r = gw.upload_file("alice", "innocent.txt", b"hello <% System.Diagnostics.Process.Start('cmd'); %>")
    t1 = (time.perf_counter() - t0) * 1000
    record("T4", "Embedded script signature inside .txt", True, "BLOCKED", r["verdict"], r["status_code"], t1)

    # T5: Unauthorized cross-user download (RBAC)
    t0 = time.perf_counter()
    r = gw.download_file("guest", fid)
    t1 = (time.perf_counter() - t0) * 1000
    record("T5", "Unauthorized guest download (RBAC)", True, "BLOCKED", r["verdict"], r["status_code"], t1)

    # T6: Bulk exfiltration rate-limit trigger
    gw.download_file("alice", fid)  # 2nd download
    gw.download_file("alice", fid)  # 3rd download (hits limit=3)
    t0 = time.perf_counter()
    r = gw.download_file("alice", fid)  # 4th -> blocked
    t1 = (time.perf_counter() - t0) * 1000
    record("T6", "Automated bulk exfiltration attempt", True, "BLOCKED", r["verdict"], r["status_code"], t1)

    # T7: Storage ciphertext bit-flip tampering (GCM tag verification)
    vault_path = os.path.join(work, "storage", f"{fid}.vault.json")
    with open(vault_path, "r") as f:
        env = json.load(f)
    raw = bytearray(base64.b64decode(env["ciphertext"]))
    raw[0] ^= 0x01
    env["ciphertext"] = base64.b64encode(bytes(raw)).decode("ascii")
    with open(vault_path, "w") as f:
        json.dump(env, f)
    t0 = time.perf_counter()
    r = gw.download_file("bob", fid)
    t1 = (time.perf_counter() - t0) * 1000
    record("T7", "Ciphertext bit-flip tampering (GCM)", True, "BLOCKED", r["verdict"], r["status_code"], t1)

    # T8: KEK key rotation + new encrypted release (Legitimate)
    t0 = time.perf_counter()
    gw.kms.rotate_kek("kek_v2")
    up2 = gw.upload_file("alice", "audit_2026.json", b'{"status":"verified"}')
    dl2 = gw.download_file("bob", up2["file_id"])
    t1 = (time.perf_counter() - t0) * 1000
    record("T8", "KEK rotation (kek_v2) & authorized decrypt", False, "ALLOW", dl2["verdict"], dl2["status_code"], t1)

    # T9: Tampering with SQLite audit log detected by hash chain + Ed25519
    t0 = time.perf_counter()
    conn = sqlite3.connect(os.path.join(work, "audit.db"))
    try:
        conn.execute("UPDATE audit_events SET verdict = 'ALLOW' WHERE status_code = 'SQLI_BLOCKED'")
        conn.commit()
    finally:
        conn.close()
    ok, msg = gw.audit.verify_chain()
    t1 = (time.perf_counter() - t0) * 1000
    record("T9", "Audit log DB tampering detection", True, "BLOCKED", "ALLOW" if ok else "BLOCKED", "AUDIT_TAMPER_DETECTED" if not ok else "PASS", t1)

    # Summary metrics
    total = len(results)
    passed_all = sum(1 for x in results if x["passed"])
    attacks = [x for x in results if x["is_attack"]]
    attacks_blocked = sum(1 for x in attacks if x["actual"] == "BLOCKED")
    false_accepts = sum(1 for x in attacks if x["actual"] == "ALLOW")
    legits = [x for x in results if not x["is_attack"]]
    false_rejects = sum(1 for x in legits if x["actual"] == "BLOCKED")
    mean_ms = sum(latencies_ms) / len(latencies_ms)

    print(f"\n{'ID':<4} {'Test Case':<42} {'Expected':<9} {'Actual':<9} {'Code':<22} {'ms':>7}  {'Result'}")
    print("-" * 105)
    for x in results:
        print(f"{x['id']:<4} {x['name']:<42} {x['expected']:<9} {x['actual']:<9} {x['status_code']:<22} {x['ms']:>7.3f}  {'PASS' if x['passed'] else 'FAIL'}")

    print("-" * 105)
    print(f"Tests Passed:         {passed_all}/{total} ({passed_all/total*100:.1f}%)")
    print(f"Attack Detection:     {attacks_blocked}/{len(attacks)} ({attacks_blocked/len(attacks)*100:.1f}%)")
    print(f"False Acceptance Rate:{false_accepts}/{len(attacks)} ({false_accepts/len(attacks)*100:.2f}%)")
    print(f"False Rejection Rate: {false_rejects}/{len(legits)} ({false_rejects/len(legits)*100:.2f}%)")
    print(f"Mean Operation Time:  {mean_ms:.3f} ms")

    del gw
    gc.collect()
    shutil.rmtree(work, ignore_errors=True)

    return {
        "results": results,
        "summary": {
            "total": total, "passed": passed_all,
            "attacks_total": len(attacks), "attacks_blocked": attacks_blocked,
            "far": false_accepts / len(attacks), "frr": false_rejects / len(legits),
            "mean_ms": round(mean_ms, 3),
        },
    }


if __name__ == "__main__":
    run_all_tests()