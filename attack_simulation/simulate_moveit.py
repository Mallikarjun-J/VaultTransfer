"""
VaultTransfer - Safe Local MOVEit (CVE-2023-34362) Attack Simulator
Reproduces the Cl0p attack chain locally against VaultTransfer without touching external systems.
"""
import os
import sys
import json
import base64
import sqlite3

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from core.gateway import VaultTransferGateway


def run_simulation():
    print("=" * 72)
    print("  VAULTTRANSFER — MOVEit (CVE-2023-34362) ATTACK SIMULATION")
    print("=" * 72)

    gw = VaultTransferGateway(max_downloads=3)

    # Baseline legitimate upload
    up = gw.upload_file("alice", "q3_payroll.csv", b"emp_id,salary\n101,95000\n102,110000\n")
    fid = up["file_id"]
    print(f"[Baseline] Legitimate upload 'q3_payroll.csv' -> {up['verdict']} ({up['status_code']}, file_id={fid})")

    # Attack 1: SQL Injection (CVE-2023-34362)
    r1 = gw.search_files("guest", "' OR 1=1; DROP TABLE files; --")
    print(f"[Attack 1: SQL Injection]        -> {r1['verdict']} ({r1['status_code']}) | {r1['message']}")

    # Attack 2: LEMURLOOT Web-Shell Upload (human2.aspx)
    r2 = gw.upload_file("alice", "human2.aspx", b"<%@ Page Language='C#' %><% Response.Write(Request.Headers['X-siLock-Comment']); %>")
    print(f"[Attack 2: Web-Shell human2.aspx]-> {r2['verdict']} ({r2['status_code']}) | {r2['message']}")

    # Attack 3: Unauthorized Cross-User Access (RBAC Violation)
    r3 = gw.download_file("guest", fid)
    print(f"[Attack 3: RBAC Violation]       -> {r3['verdict']} ({r3['status_code']}) | {r3['message']}")

    # Attack 4: Bulk Data Exfiltration Loop
    for i in range(3):
        gw.download_file("alice", fid)
    r4 = gw.download_file("alice", fid)
    print(f"[Attack 4: Bulk Exfiltration]    -> {r4['verdict']} ({r4['status_code']}) | {r4['message']}")

    # Attack 5: Storage Ciphertext Tampering (AES-256-GCM Tag Check)
    vault_path = os.path.join("storage", f"{fid}.vault.json")
    with open(vault_path, "r") as f:
        env = json.load(f)
    raw_ct = bytearray(base64.b64decode(env["ciphertext"]))
    raw_ct[0] ^= 0xFF  # Flip bits in ciphertext
    env["ciphertext"] = base64.b64encode(bytes(raw_ct)).decode("ascii")
    with open(vault_path, "w") as f:
        json.dump(env, f)

    r5 = gw.download_file("bob", fid)
    print(f"[Attack 5: Ciphertext Tampering] -> {r5['verdict']} ({r5['status_code']}) | {r5['message']}")

    # Verify Audit Chain Integrity
    chain_ok, chain_msg = gw.audit.verify_chain()
    print(f"[Audit Verification]             -> {'INTACT' if chain_ok else 'TAMPERED'} | {chain_msg}")
    print("=" * 72)


if __name__ == "__main__":
    run_simulation()
