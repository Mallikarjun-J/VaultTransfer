"""VaultTransfer - Interactive Viva Demo Script"""
import sys
from attack_simulation.simulate_moveit import run_simulation
from tests.test_vault_transfer import run_all_tests

if __name__ == "__main__":
    print("\n[1/2] Running MOVEit (CVE-2023-34362) Attack Simulation...")
    run_simulation()
    print("\n[2/2] Running 9-Case Automated Verification Suite...")
    run_all_tests()
    print("\nDone! To launch the live web dashboard, run:  python dashboard/app.py")
