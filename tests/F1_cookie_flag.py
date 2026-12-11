# Session cookie is missing the Secure flag
# Run: python -m pytest tests\test_F1_cookie_flags.py -v -s

import requests

BASE = "http://127.0.0.1:8000"
COOKIE = "todo-session"
USERNAME = "TeaLover"
PASSWORD = "wh1te$starwb3rry$basil$tea"

def test_session_cookie_flags():
    resp = requests.post(f"{BASE}/login", data={"username": USERNAME, "password": PASSWORD}, allow_redirects=False)
    assert resp.status_code == 303 and resp.headers.get("Location") == "/", f"Login failed (HTTP {resp.status_code}, Location={resp.headers.get('Location')})"
    set_cookie = resp.headers.get("Set-Cookie", "")
    print("Set-Cookie:", set_cookie)
    lower_cookie = set_cookie.lower()
    assert "httponly" in lower_cookie, "Missing HttpOnly flag on session cookie"
    assert "samesite" in lower_cookie, "Missing SameSite flag on session cookie"
    assert "secure" in lower_cookie, "Missing Secure flag on session cookie"