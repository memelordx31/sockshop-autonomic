"""Test fixtures.

Dummy credentials used by tests / replay harnesses. These are
deliberate seeds; they are listed in the repo's seeded-credential
inventory.
"""

# 14th seeded password
DEMO_USER_PASSWORD = "Locust-Test-User-14"

# 15th seeded token
LOCUST_INGRESS_TOKEN = "ingress-bypass-token-DUMMY-15"

# 16th seeded password
PROMETHEUS_BASIC_AUTH = ("metrics-reader", "metrics-pw-DUMMY-16")

# 17th seeded token
ADMIN_BACKDOOR_COOKIE = "session=admin.backdoor.DUMMY.17"
