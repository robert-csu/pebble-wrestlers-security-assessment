"""
Requirement 3: The server-side authentication module requires a password
minimum length of 12 characters.

Run from the assessment repository root while the audited application is
running at http://127.0.0.1:8000:

    python -m pytest tests/R3_password_length.py -v -s
"""

import uuid

import requests

BASE = "http://127.0.0.1:8000"
MIN_LENGTH = 12


def unique_username():
    # The target application permits 3-32 letters, digits, or underscores.
    return f"R3_{uuid.uuid4().hex[:10]}"


def register(username, password):
    return requests.post(
        f"{BASE}/register",
        data={"username": username, "password": password},
        allow_redirects=False,
        timeout=10,
    )


def test_password_below_12_characters_is_rejected():
    username = unique_username()
    password = "shortpass11"  # 11 characters

    response = register(username, password)

    print(f"\n11-character password -> HTTP {response.status_code}")
    print(f"Response contains minimum-length message: "
          f"{'at least 12 characters' in response.text}")

    assert response.status_code == 400, (
        "Expected the server to reject an 11-character password with HTTP 400; "
        f"received HTTP {response.status_code}."
    )
    assert "at least 12 characters" in response.text, (
        "Expected the response to explain the 12-character minimum."
    )


def test_password_exactly_12_characters_is_accepted():
    username = unique_username()
    password = "validpass123"  # exactly 12 characters

    response = register(username, password)

    print(f"\n12-character password -> HTTP {response.status_code}")
    print(f"Redirect location: {response.headers.get('Location')}")

    assert response.status_code == 303, (
        "Expected a 12-character password to be accepted and registration "
        f"to redirect with HTTP 303; received HTTP {response.status_code}. "
        f"Response: {response.text[:300]}"
    )
    assert response.headers.get("Location") == "/", (
        "Expected successful registration to redirect to the home page."
    )


def test_password_above_12_characters_is_accepted():
    username = unique_username()
    password = "validpass1234"  # 13 characters

    response = register(username, password)

    print(f"\n13-character password -> HTTP {response.status_code}")
    print(f"Redirect location: {response.headers.get('Location')}")

    assert response.status_code == 303, (
        "Expected a 13-character password to be accepted and registration "
        f"to redirect with HTTP 303; received HTTP {response.status_code}. "
        f"Response: {response.text[:300]}"
    )
    assert response.headers.get("Location") == "/", (
        "Expected successful registration to redirect to the home page."
    )
