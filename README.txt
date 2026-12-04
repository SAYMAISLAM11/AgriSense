AgriDemand AI — Account-enabled local prototype

1. Extract this ZIP to a folder. Open Terminal or PowerShell in that folder.
2. python -m pip install -r requirements.txt
3. python server.py
4. Open http://127.0.0.1:8000 in Chrome (do NOT open index.html directly).

Create a farmer or shopkeeper account using a fictional Bangladesh mobile number for testing.
Name, mobile, address, role, farm details and saved forecast selections are stored in private/accounts.sqlite3. The database survives logout and server restarts. The phone is an unverified login identifier. No OTP, password recovery or admin account is provided. There is no public user listing. The demo sales dataset is separate and public; it is synthetic, not real customer information. Forecasts are seasonal-naive demo estimates, not trained V10 outputs. Saved selections are recalculated from the bundled dataset.

Security: Argon2id hashes, random opaque server-side sessions with hashed tokens, HttpOnly SameSite=Strict cookies, SQL parameters, per-account access checks, request-origin/custom-header checks, login rate limits, and account deletion. User profile fields are NOT encrypted at rest. Use restricted database access and backups. The default server binds to localhost only and uses HTTP for local testing. Before any real user data or public deployment, add HTTPS (set AGRI_HTTPS=1 and AGRI_ORIGIN=https://your-domain), a correctly configured reverse proxy, network/volume protection, verified phone and password recovery, privacy notice/consent, backup and retention rules, and independent security testing. SQLite is used for a self-contained local demo; migrate to MongoDB if needed. No trained ML model, live weather, or production security audit included.
