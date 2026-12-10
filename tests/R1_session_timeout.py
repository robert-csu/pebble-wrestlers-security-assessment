"""
The session store removes the session token after 180 s of inactivity
Run: pytest tests/test_R1_session_timeout.py -v -s (takes like 7 minutes)
"""

import time
import requests

BASE = "http://127.0.0.1:8000"
COOKIE = "todo-session"
USERNAME = "TeaLover"
PASSWORD = "wh1te$starwb3rry$basil$tea"
TTL = 180

def stamp():
    return time.strftime("%H:%M:%S")

def login():
    r = requests.post(f"{BASE}/login", data={"username": USERNAME, "password": PASSWORD}, allow_redirects=False)
    token = r.cookies.get(COOKIE)
    assert token, f"Login failed (HTTP {r.status_code})"
    print(f"[{stamp()}] logged in")
    return token

def is_logged_in(token):
    r = requests.get(f"{BASE}/", cookies={COOKIE: token}, allow_redirects=False)
    accepted = r.status_code == 200
    print(f"[{stamp()}] GET / -> {r.status_code} {r.headers.get('Location', '')} " f"accepted={accepted}")
    return accepted

def test_control_fresh_token_accepted():
    token = login()
    assert is_logged_in(token)

def test_idle_token_rejected_after_ttl():
    token = login()
    print(f"[{stamp()}] idling {TTL + 5}s...")
    time.sleep(TTL + 5)
    assert not is_logged_in(token), "Expected idle token to be rejected after TTL expired"

def test_active_user_stays_logged_in():
    token = login()
    start = time.time()
    while time.time() - start < TTL + 30:
        time.sleep(30)
        still_in = is_logged_in(token)
        elapsed = time.time() - start
        assert still_in, f"Active user logged out after {elapsed:.0f}s despite a request every 30s"