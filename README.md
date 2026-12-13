# Pebble Wrestlers Security Assessment

A defensive security assessment of the Pebble Wrestlers course project, completed by SegFault. The review combined source inspection with locally run tests to evaluate required security controls, document gaps, and preserve test output as evidence.

- **Target:** [LiquidStateDrive/CS-456_Secure_By_Design](https://github.com/LiquidStateDrive/CS-456_Secure_By_Design)
- **Assessment evidence:** [`evidence/`](evidence/)
- **Test scripts:** [`tests/`](tests/)

## Assessment summary

| Area | Result | Summary |
| --- | --- | --- |
| Session timeout | Partial | Sessions expire after 180 seconds, but the timer starts at login rather than resetting after activity. This is a fixed lifetime, not the specified idle timeout. |
| Logout | Pass | Logging out removes the server-side session; replaying the old token is rejected. |
| Password length | Pass | Registration rejects passwords shorter than 12 characters. |
| SQL injection | Pass | Parameterized queries resisted the tested login payloads; the report records 17 passing checks. |
| Per-user access control | Pass | IDOR tests found that another user's to-do items could not be toggled or deleted. |
| Cookie transport | Gap | The session cookie had `HttpOnly` and `SameSite=Lax`, but lacked `Secure` while the app was served over HTTP. |
| Login guessing | Gap | The reviewed login flow had no rate limiting, lockout, or delay for repeated failures. |

## Key findings

The main implementation flaw was the session-expiration behavior: the 180-second expiration was set when a user logged in and was not extended on authenticated activity. Consequently, an active session could expire even though the requirement called for expiration after 180 seconds of inactivity.

The assessment also identified two design gaps: the session cookie did not use the `Secure` attribute, and repeated login failures were not throttled. The cookie issue was observed in the local HTTP setup; HTTPS and `Secure` cookies are necessary for a real deployment.

The tested password-length, logout, SQL-injection, and per-user ownership controls held. These results apply to the documented tests and review scope; they are not a guarantee that the application is free of vulnerabilities.

## Evidence

Each test script and its recorded output are available in the repository:

- Session behavior: [`R1_session_timeout.py`](tests/R1_session_timeout.py) · [`R1_output.txt`](evidence/R1_output.txt)
- Logout and token replay: [`R2_logout.py`](tests/R2_logout.py) · [`R2_output.txt`](evidence/R2_output.txt)
- Password length: [`R3_password_length.py`](tests/R3_password_length.py) · [`R3_output.txt`](evidence/R3_output.txt)
- SQL injection: [`R4_sql_injection.py`](tests/R4_sql_injection.py) · [`R4_output.txt`](evidence/R4_output.txt)
- Cookie flags: [`F1_cookie_flag.py`](tests/F1_cookie_flag.py) · [`F1_output.txt`](evidence/F1_output.txt)
- Per-user authorization (IDOR): [`F3_idor.py`](tests/F3_idor.py) · [`F3_output.txt`](evidence/F3_output.txt)

## Scope and authorization

Testing was conducted against the course application in a local environment for an authorized class assessment. The repository contains assessment scripts and evidence; it is not intended for testing systems without permission. Findings reflect the target version and assessment scope at the time of review.