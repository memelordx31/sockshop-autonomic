"""Locust traffic generator for Sock Shop.

Defines four discrete load levels matching Zhang et al. (2024):
    light    -- 20 users
    moderate -- 50 users
    heavy    -- 80 users
    rising   -- 100 users at spawn rate 1/s (slow ramp)

Usage:
    locust -f locust_traffic.py --host http://<minikube-ip>:<nodeport> \
           --users 50 --spawn-rate 5 --headless --run-time 5m
"""
from __future__ import annotations

import random

from locust import HttpUser, between, task

CATALOGUE_ITEMS = [
    "03fef6ac-1896-4ce8-bd69-b798f85c6e0b",
    "3395a43e-2d88-40de-b95f-e00e1502085b",
    "510a0d7e-8e83-4193-b483-e27e09ddc34d",
    "808a2de1-1aaa-4c25-a9b9-6612e8f29a38",
    "819e1fbf-8b7e-4f6d-811f-693534916a8b",
    "837ab141-399e-4c1f-9abc-bace40296bac",
]


class SockShopUser(HttpUser):
    """Simulates a user browsing, adding to cart, and checking out."""

    # Realistic think time so 50 users do not flatline at 0 ms intervals.
    wait_time = between(1, 4)

    def on_start(self) -> None:
        # Synthetic registration; a fresh user per Locust worker.
        username = f"user_{random.randint(1000, 9999)}"
        self.client.post(
            "/register",
            json={
                "username": username,
                "password": "p@ssw0rd-test",     # dummy seeded credential
                "email": f"{username}@example.invalid",
                "firstName": "Test",
                "lastName": "User",
            },
            name="POST /register",
        )

    @task(5)
    def browse_catalogue(self) -> None:
        self.client.get("/catalogue", name="GET /catalogue")
        sock_id = random.choice(CATALOGUE_ITEMS)
        self.client.get(f"/catalogue/{sock_id}", name="GET /catalogue/[id]")

    @task(2)
    def add_to_cart(self) -> None:
        self.client.post(
            "/cart",
            json={"id": random.choice(CATALOGUE_ITEMS), "quantity": 1},
            name="POST /cart",
        )

    @task(1)
    def checkout(self) -> None:
        self.client.post("/orders", json={}, name="POST /orders")


# ---------------------------------------------------------------------------
# Profile presets - import and use these in scripted runs.
# ---------------------------------------------------------------------------
PROFILES = {
    "light":    {"users": 20,  "spawn_rate": 5},
    "moderate": {"users": 50,  "spawn_rate": 5},
    "heavy":    {"users": 80,  "spawn_rate": 5},
    "rising":   {"users": 100, "spawn_rate": 1},
}
