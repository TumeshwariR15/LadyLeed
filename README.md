# SaarthiSeva

Verified graduates for election and survey duty. Python (Flask) backend, MySQL database.

Graduates with any bachelor's degree register, are verified by a human reviewer, pass a role-based test, get shortlisted (top 100-200), are trained and certified by a trainer who takes responsibility, and then apply for duties posted by officials. Suspicious accounts can be flagged, removed, and appealed.

## Run it (development)

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

cp .env.example .env          # then fill SECRET_KEY, HMAC_KEY, FILE_KEY, DB_* (commands are inside the file)
# create a MySQL user first, for example:
#   CREATE USER 'saarthi_app'@'localhost' IDENTIFIED BY '...';
#   GRANT ALL ON saarthiseva.* TO 'saarthi_app'@'localhost';
#   (init-db also needs CREATE DATABASE rights, or create the database yourself and run schema.sql)

flask --app app init-db       # creates the database and tables
flask --app app seed          # adds two sample tests (replace with the department's real questions)
flask --app app create-staff admin@example.org "Site Admin" admin
flask --app app create-staff trainer@example.org "Lead Trainer" trainer
flask --app app create-staff official@example.org "District Officer" official
flask --app app run           # http://localhost:5000
```

With `DEV_MODE=1` the one-time codes and emails are printed in the terminal instead of being sent.
`create-staff` prints an authenticator secret; add it to Google Authenticator or Authy. Staff log in with password plus the 6-digit code.

## The flow

| Step | Who | What happens |
|---|---|---|
| Register | Graduate | Name, contact, degree, ID number, ID photo, degree photo, camera selfie holding the ID |
| Verify | Graduate | Email code and mobile code (both required) |
| Review | Admin | Compares selfie, ID and degree. Needs four ticked checks to approve. Rejection note lets the graduate re-upload |
| Test | Graduate | Timed paper per kind of work. New random questions each attempt, 2 attempts, server-enforced deadline |
| Shortlist | Admin | "Shortlist the top N" (for example 100 or 200) per test |
| Train and certify | Trainer | Enrols shortlisted people, then certifies them after ticking a responsibility declaration. Name is recorded |
| Digital ID | Graduate | QR code opens a public check page (masked name, valid or not, expiry) |
| Deploy | Official | Posts duties with eligibility (degrees, age). Assigns from applicants, rates after the duty |
| Concerns | Official, system | Flags go to the admin, who can remove or clear. Removed people can appeal once and the admin decides |

## Security built in

- **One person, one account:** email, phone, ID number and degree enrolment number are unique. ID and degree numbers are stored only as keyed HMAC hashes. Only the last 4 ID digits are kept.
- **Strict registration:** Aadhaar Verhoeff checksum, PAN, voter ID, passport formats; age 18-70; disposable email domains blocked; email and phone codes (hashed, 10 min expiry, 5 tries, 60 s resend gap); selfie with ID taken by camera; human review before any access.
- **Files:** content type decided from file bytes (not the file name), 2 MB limit, random names, encrypted at rest (Fernet), stored outside the web root, served only to admins and every view is logged.
- **Passwords and sessions:** scrypt hashes, 10+ characters with mixed classes, lockout after 5 failures for 15 minutes, identical errors and timing for unknown accounts, new session on login, 30 minute idle expiry, cookie flags HttpOnly, SameSite and Secure, session bound to the browser.
- **Staff:** cannot self-register. Password plus authenticator code (RFC 6238, no code re-use).
- **Web protections:** CSRF token on every POST, strict Content-Security-Policy (no inline scripts), clickjacking, MIME-sniffing and referrer headers, HSTS, `no-store` caching, parameterised SQL only, auto-escaped templates, rate limits on login, register, codes and public ID checks.
- **Accountability:** audit log of logins, reviews, document views, selections, certifications, flags and removals (admin page: Audit log).
- **Test integrity:** correct answers never sent to the browser, server-side deadline, tab-switch count recorded and auto-flagged above 3.

## What you still need for real-world use

1. **SMS gateway:** `send_sms()` in `app.py` is a stub outside DEV_MODE. Plug in your provider (India needs a registered DLT template).
2. **Government verification:** the site uses human review of documents. For stronger checks, add DigiLocker or UIDAI e-KYC and a face-match service through the user consent flow; the registration and review code are the places to hook in. Never store full Aadhaar numbers (this code does not).
3. **Rate limiter:** the built-in limiter is in memory (one process). With several workers, use Redis or your reverse proxy's limits.
4. **Deploy behind HTTPS:** `COOKIE_SECURE=1`, `BEHIND_PROXY=1` behind nginx, run with `gunicorn app:app`, restrict the MySQL user, back up the database and the `private_uploads` folder together, and keep `FILE_KEY` safe (losing it makes stored documents unreadable).
5. **Legal:** get the privacy notice, retention period and data protection obligations (India's DPDP Act) reviewed before collecting real IDs. Rules for who may be engaged on election duty are set by the Election Commission and state authorities, so run this as a pilot with their approval.
6. **Questions:** replace the two sample question banks with the department's own.
