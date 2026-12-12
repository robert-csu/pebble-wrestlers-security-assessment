"""
Session store removes the token server-side after logout

Run: python -m pytest tests/R2_logout.py -v -s
"""

import requests

BASE = "http://127.0.0.1:8000"
COOKIE = "todo-session"
USERNAME = "TeaLover"
PASSWORD = "wh1te$starwb3rry$basil$tea"

def login():
	r = requests.post(f"{BASE}/login",
		data={"username": USERNAME, "password": PASSWORD},
		allow_redirects=False)
	token = r.cookies.get(COOKIE)
	assert token, f"Login failed (HTTP {r.status_code})"
	return token

def csrf_for(token):
	r = requests.get(f"{BASE}/", cookies={COOKIE: token})
	marker = 'name="csrf" value="'
	i = r.text.find(marker) + len(marker)
	return r.text[i:r.text.find('"', i)]

def test_token_after_logout():
	token = login()
	assert requests.get(f"{BASE}/", cookies={COOKIE: token},
		allow_redirects=False).status_code == 200

	csrf = csrf_for(token)
	out = requests.post(f"{BASE}/logout", cookies={COOKIE: token},
		data={"csrf": csrf}, allow_redirects=False)
	assert out.status_code == 303 and out.headers.get("Location") == "/login"

	replay = requests.get(f"{BASE}/", cookies={COOKIE: token},
		allow_redirects=False)
	print("replay GET / ->", replay.status_code,
		replay.headers.get("Location"))
	assert replay.status_code == 303 and replay.headers.get("Location") == "/login", "Stale session token still accepted after logout"
