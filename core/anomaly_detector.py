"""
VaultTransfer - Bulk Exfiltration Anomaly Gate
Detects and blocks automated mass downloads (like Cl0p's human2.aspx exfiltration script).
"""
import time
from collections import defaultdict, deque


class BulkExfiltrationGate:
    """Sliding-window rate and volume limiter for file downloads."""

    def __init__(self, max_downloads_per_window: int = 5, max_bytes_per_window: int = 1024 * 1024, window_seconds: int = 60):
        self.max_downloads = max_downloads_per_window
        self.max_bytes = max_bytes_per_window
        self.window_seconds = window_seconds
        self.history = defaultdict(deque)  # actor -> deque of (timestamp, size_bytes)

    def check_and_record(self, actor: str, size_bytes: int) -> tuple:
        now = time.time()
        q = self.history[actor]
        while q and (now - q[0][0]) > self.window_seconds:
            q.popleft()

        current_count = len(q)
        current_bytes = sum(item[1] for item in q)

        if current_count + 1 > self.max_downloads:
            return False, f"Bulk download count threshold exceeded ({current_count + 1} > {self.max_downloads} in {self.window_seconds}s)"
        if current_bytes + size_bytes > self.max_bytes:
            return False, f"Bulk exfiltration volume threshold exceeded ({current_bytes + size_bytes} > {self.max_bytes} bytes)"

        q.append((now, size_bytes))
        return True, "Within normal download thresholds"
