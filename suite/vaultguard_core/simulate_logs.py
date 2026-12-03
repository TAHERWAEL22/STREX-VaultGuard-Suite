import os
import random
from datetime import datetime, timedelta

from .logger import log_event, LOG_FILE


def fmt(t):
    return t.isoformat(timespec="seconds")


def simulate_normal(days=7):
    start = datetime.now().replace(hour=9, minute=0, second=0, microsecond=0) - timedelta(days=days)
    for d in range(days):
        day = start + timedelta(days=d)
        for _ in range(random.randint(10, 25)):
            t = day + timedelta(minutes=random.randint(0, 480), seconds=random.randint(0, 59))
            op = random.choice(["encrypt", "decrypt", "sign", "verify"])
            ok = random.random() > 0.05
            log_event(op, f"file{random.randint(1, 8)}.txt", ok, fmt(t))


def simulate_attack():
    t0 = datetime.now() - timedelta(hours=1)
    for i in range(60):
        log_event("decrypt", "secret.docx.enc", False, fmt(t0 + timedelta(seconds=i * 2)))


if __name__ == "__main__":
    if os.path.exists(LOG_FILE):
        os.remove(LOG_FILE)
    simulate_normal()
    simulate_attack()
    print("Simulated logs created.")