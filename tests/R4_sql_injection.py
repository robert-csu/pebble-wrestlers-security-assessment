"""
Requirement 4: The server-side authentication module will parameterize user
input for login.

QAS 2 response measure: 0% of login manipulation attempts succeed, and the only
information returned on an unsuccessful attempt is that it was unsuccessful.

Run from the assessment repository root while the audited application is
running at http://127.0.0.1:8000:

    python -m pytest tests/R4_sql_injection.py -v -s

The static test also needs the target's todo.py. Point TARGET_SRC at it, e.g.
    TARGET_SRC=../CS-456_Secure_By_Design/todo.py python -m pytest ...
"""

import os
import re
import uuid
from pathlib import Path

import pytest
import requests

BASE = "http://127.0.0.1:8000"
VALID_USER = ("TeaLover", "wh1te$starwb3rry$basil$tea")
GENERIC_ERROR = "Invalid username or password."
LEAK_MARKERS = ("sqlite", "syntax error", "traceback", "operationalerror",
                "unrecognized token", "near \"")

# Classic authentication-bypass payloads placed in the username field.
USERNAME_PAYLOADS = [
    "admin' --",
    "admin'/*",
    "' OR '1'='1",
    "' OR '1'='1' --",
    "' OR 1=1 --",
    "\" OR \"\"=\"",
    "admin' OR 'x'='x",
    "' UNION SELECT 1,'admin','00','00',1 --",
    "'; DROP TABLE users; --",
]

# Payloads placed in the password field against a real account.
PASSWORD_PAYLOADS = [
    "' OR '1'='1",
    "' OR '1'='1' --",
    "anything' OR 'x'='x",
]


def login(username, password):
    return requests.post(
        f"{BASE}/login",
        data={"username": username, "password": password},
        allow_redirects=False,
        timeout=15,
    )


def assert_rejected_generically(resp, label):
    body = resp.text.lower()
    print(f"{label!r:55} -> HTTP {resp.status_code}, "
          f"Set-Cookie: {'yes' if 'Set-Cookie' in resp.headers else 'no'}")
    assert resp.status_code == 401, f"{label}: expected 401, got {resp.status_code}"
    assert "Set-Cookie" not in resp.headers, f"{label}: a session cookie was issued"
    assert GENERIC_ERROR in resp.text, f"{label}: generic error message missing"
    for marker in LEAK_MARKERS:
        assert marker not in body, f"{label}: response leaks DB detail ({marker})"


def test_control_valid_login_succeeds():
    resp = login(*VALID_USER)
    print(f"\nControl login {VALID_USER[0]} -> HTTP {resp.status_code}, "
          f"Location: {resp.headers.get('Location')}")
    assert resp.status_code == 303
    assert "todo-session=" in resp.headers.get("Set-Cookie", "")


@pytest.mark.parametrize("payload", USERNAME_PAYLOADS)
def test_sqli_in_username_is_rejected(payload):
    resp = login(payload, "not-the-password-123")
    assert_rejected_generically(resp, f"username={payload}")


@pytest.mark.parametrize("payload", PASSWORD_PAYLOADS)
def test_sqli_in_password_is_rejected(payload):
    resp = login("admin", payload)
    assert_rejected_generically(resp, f"password={payload}")


def test_boolean_blind_responses_are_identical():
    """A true and a false injected condition must produce the same response."""
    t = login("admin' AND '1'='1", "x" * 12)
    f = login("admin' AND '1'='2", "x" * 12)
    print(f"\nTRUE condition  -> HTTP {t.status_code}, {len(t.text)} bytes")
    print(f"FALSE condition -> HTTP {f.status_code}, {len(f.text)} bytes")
    assert t.status_code == f.status_code == 401
    assert t.text == f.text


def test_users_table_survives_drop_payload():
    login("'; DROP TABLE users; --", "x" * 12)
    resp = login(*VALID_USER)
    print(f"\nLogin after DROP TABLE payload -> HTTP {resp.status_code}")
    assert resp.status_code == 303, "users table appears damaged"


def test_register_rejects_injection_username():
    """Defense in depth: USERNAME_RE blocks quote characters at registration."""
    resp = requests.post(
        f"{BASE}/register",
        data={"username": f"x' OR '1'='1_{uuid.uuid4().hex[:4]}",
              "password": "validpass1234"},
        allow_redirects=False, timeout=15,
    )
    print(f"\nRegister with injection username -> HTTP {resp.status_code}")
    assert resp.status_code == 400


def test_static_no_string_built_sql():
    """White-box: every execute() call passes a constant SQL string."""
    src_path = Path(os.environ.get("TARGET_SRC", "todo.py"))
    if not src_path.exists():
        pytest.skip(f"target source not found at {src_path}")
    src = src_path.read_text(encoding="utf-8")
    calls = re.findall(r"\.execute(?:script)?\(\s*(.{0,4})", src)
    risky = [c for c in calls if c.lstrip().startswith(("f\"", "f'"))]
    concat = re.findall(r"\.execute\([^)]*(?:%\s*\(|\+\s*\w|\.format\()", src)
    print(f"\nexecute()/executescript() calls found: {len(calls)}")
    print(f"f-string SQL: {len(risky)}, concatenated/format SQL: {len(concat)}")
    assert not risky and not concat
