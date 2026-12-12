"""
IDOR/Horizontal-Privelge Escalation:
	Tests that a user must not be able to toggle or delete another user's to-do

Run: python -m pytest tests/F3_idor.py -v -s
"""

import requests
import re

BASE = "http://127.0.0.1:8000"
COOKIE = "todo-session"
VICTIM = ("idor_victim", "Victim_Pass_123")
ATTACKER = ("TeaLover", "wh1te$starwb3rry$basil$tea")

def login(username, password):
	r = requests.post(f"{BASE}/login",
		data={"username": username, "password": password},
		allow_redirects=False)
	return r.cookies.get(COOKIE)

def get_or_create(username, password):
	tok = login(username, password)
	if tok:
		return tok

	r = requests.post(f"{BASE}/register",
        data={"username": username, "password": password},
        allow_redirects=False)
	tok = r.cookies.get(COOKIE) or login(username, password)
	assert tok, f"Could not log in or register {username} (HTTP {r.status_code})"
	return tok

def page(token):
	return requests.get(f"{BASE}/", cookies={COOKIE: token}).text

def csrf_of(html):
	return re.search(r'name="csrf" value="([^"]+)"', html).group(1)

def todos_of(html):
	items = []
	for css, body in re.findall(r'<li class="([^"]*)">(.*?)</li>', html, re.S):
		m = re.search(r'name="id" value="(\d+)"', body)
		t = re.search(r'<span class="title">(.*?)</span>', body, re.S)
		if m:
			items.append((int(m.group(1)),
            	(t.group(1).strip() if t else ""),
             	"done" in css))
	return items

def ensure_victim_todo(token):
    todos = todos_of(page(token))
    if not todos:
        html = page(token)
        requests.post(f"{BASE}/add", cookies={COOKIE: token},
            data={"csrf": csrf_of(html), "title": "IDOR-victim-item"},
            allow_redirects=False)
        todos = todos_of(page(token))
    return todos[0]


def test_idor():
    vtoken = get_or_create(*VICTIM)
    vid, vtitle, vdone = ensure_victim_todo(vtoken)
    print(f"victim ({VICTIM[0]}) todo: id={vid} title={vtitle!r} done={vdone}")

    atoken = login(*ATTACKER)
    assert atoken, "Attacker login failed"

    acsrf = csrf_of(page(atoken))
    rt = requests.post(f"{BASE}/toggle", cookies={COOKIE: atoken},
        data={"csrf": acsrf, "id": vid}, allow_redirects=False)
    rd = requests.post(f"{BASE}/delete", cookies={COOKIE: atoken},
        data={"csrf": acsrf, "id": vid}, allow_redirects=False)
    print(f"attacker ({ATTACKER[0]}) toggle id={vid} -> HTTP {rt.status_code}; "
          f"delete id={vid} -> HTTP {rd.status_code}")

    after = {tid: done for tid, _, done in todos_of(page(get_or_create(*VICTIM)))}
    assert vid in after, "IDOR FAIL: attacker deleted another user's to-do!"
    assert after[vid] == vdone, "IDOR FAIL: attacker toggled another user's to-do!"
    print(f"after attack: id={vid} still present, done={after[vid]} (unchanged) -> defense held")
