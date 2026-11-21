"""Per-process admission limits; no filenames or scan content are retained."""

from collections import deque
import ipaddress
import os
import threading
import time

from starlette.requests import Request

BUSY_MESSAGE_AR = "خادم الفحص مشغول حاليًا. حاول مجددًا بعد انتهاء أحد الفحوصات."
RATE_MESSAGE_AR = "تجاوزت الحد المسموح لطلبات الفحص. انتظر قليلًا ثم حاول مجددًا."


def positive_int(name: str, default: int) -> int:
    value = int(os.environ.get(name, str(default)))
    if value < 1:
        raise ValueError(f"{name} must be a positive integer.")
    return value


class ScanAdmission:
    def __init__(self, concurrent: int = 2, requests: int = 6, window: int = 600):
        self.concurrent = concurrent
        self.requests = requests
        self.window = window
        self.active = 0
        self.clients: dict[str, deque[float]] = {}
        self.lock = threading.Lock()

    @classmethod
    def from_environment(cls):
        return cls(
            positive_int("SCAN_MAX_CONCURRENT", 2),
            positive_int("SCAN_RATE_REQUESTS", 6),
            positive_int("SCAN_RATE_WINDOW_SECONDS", 600),
        )

    def acquire(self, client: str) -> tuple[int, str, int] | None:
        now = time.monotonic()
        with self.lock:
            # Expire inactive clients so the in-memory map does not grow forever.
            for key in list(self.clients):
                queue = self.clients[key]
                while queue and queue[0] <= now - self.window:
                    queue.popleft()
                if not queue:
                    del self.clients[key]
            queue = self.clients.get(client)
            if queue and len(queue) >= self.requests:
                return 429, RATE_MESSAGE_AR, max(1, int(queue[0] + self.window - now) + 1)
            if self.active >= self.concurrent or (queue is None and len(self.clients) >= 10000):
                return 503, BUSY_MESSAGE_AR, 5
            self.clients.setdefault(client, deque()).append(now)
            self.active += 1
            return None

    def release(self):
        with self.lock:
            self.active -= 1


def configured_proxy_networks():
    return tuple(
        ipaddress.ip_network(value.strip())
        for value in os.environ.get("SCAN_TRUSTED_PROXY_CIDRS", "").split(",")
        if value.strip()
    )


TRUSTED_PROXY_NETWORKS = configured_proxy_networks()
CLIENT_IP_HEADER = os.environ.get("SCAN_TRUSTED_CLIENT_IP_HEADER", "").strip()


def client_identity(request: Request) -> str:
    socket_host = request.client.host if request.client else "unknown"
    # Neither X-Forwarded-For nor any other header is trusted by default.
    if CLIENT_IP_HEADER and TRUSTED_PROXY_NETWORKS:
        try:
            peer = ipaddress.ip_address(socket_host)
            if any(peer in network for network in TRUSTED_PROXY_NETWORKS):
                # Require a single IP set/overwritten by the trusted proxy.
                return str(ipaddress.ip_address(request.headers.get(CLIENT_IP_HEADER, "")))
        except ValueError:
            pass
    return socket_host
