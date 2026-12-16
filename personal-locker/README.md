# LandLink Personal Digital Locker

An independent private document locker. It does **not** connect to UIDAI, Income Tax, DigiLocker, or any government verification API. Aadhaar/PAN labels are user-selected document categories only; the app does not validate identity numbers or linked OTPs.

## Included
- React + Vite frontend; Node.js + Express API; PostgreSQL.
- Email/password registration and email OTP verification.
- HttpOnly, SameSite=Strict session cookie.
- PDF/JPEG/PNG upload (10 MB maximum), AES-256-GCM encrypted on the server before writing to disk.
- Per-user authorization for listing, downloading and deleting documents.
- Optional WebAuthn passkeys. Biometrics (if supported by the device) remain with the device authenticator; the server stores a public key, not a face image/template.
- Rate limiting, Helmet, input validation, and private storage directory.

## Requirements
Node.js 20+, npm 10+, PostgreSQL 14+.

## 1. Create the database
Create a database named `landlink_locker`, then run:
```bash
psql -U postgres -d landlink_locker -f server/schema.sql
```

## 2. Configure the API
```bash
cd personal-locker/server
cp .env.example .env
```
Set `DATABASE_URL`, a random `JWT_SECRET` (32+ characters), and a 64-character hexadecimal `FILE_ENCRYPTION_KEY`. Generate keys:
```bash
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```
Set SMTP variables to deliver email codes. In development only, when SMTP_HOST is empty, the OTP is printed in the server terminal. Never use that mode in production.

For local passkeys use RP_ID=localhost and WEBAUTHN_ORIGIN=http://localhost:5173. Production requires HTTPS, RP_ID set to your exact domain, and WEBAUTHN_ORIGIN set to the exact HTTPS frontend origin.

## 3. Install and run
From the `personal-locker` directory:
```bash
npm install
npm run dev
``
Frontend: http://localhost:5173
API health: http://localhost:4000/api/health

## 4. Production
- Deploy the API and frontend behind HTTPS. Build the frontend with `npm run build`; the Express server serves `client/dist`.
- Set production environment variables on the host. Use a managed PostgreSQL database and set PGSSL=true if required by your provider.
- Set NODE_ENV=production, CLIENT_ORIGIN and WEBAUTHN_ORIGIN to the exact HTTPS origin, RP_ID to the hostname, SMTP settings, DATABASE_URL, JWT_SECRET and FILE_ENCRYPTION_KEY.
- Persist `STORAGE_DIR` on a private persistent volume. Do not use ephemeral server storage for user documents.
- Back up PostgreSQL and encrypted files together. Keep encryption keys in a secrets manager and maintain a tested recovery procedure.
- Do not commit .env, uploaded files, keys, database dumps, or identity documents to Git.
- Add a privacy notice, retention policy, consent flow, security review and legal review before real users or sensitive identity documents are accepted.

## API
- POST /api/auth/register {email,password}
- POST /api/auth/verify-email {email,otp}
- POST /api/auth/login {email,password}
- POST /api/auth/logout
- GET /api/auth/me
- POST /api/auth/passkey/register-options (signed in)
- POST /api/auth/passkey/register-verify (signed in)
- POST /api/auth/passkey/login-options {email}
- POST /api/auth/passkey/login-verify {userId,response}
- GET /api/documents (signed in)
- POST /api/documents multipart: document, category (aadhaar|pan|other)
- GET /api/documents/:id/download (signed in)
- DELETE /api/documents/:id (signed in)

## Important security notes
This is a starter implementation, not a certified identity verification or audited secure vault. Use only documents you are authorized to store. For production, complete independent penetration testing, malware scanning, audit logging, CSRF/origin review, account recovery, key rotation, backup restoration testing, and privacy/legal review. Keep the server's encrypted storage directory outside any public web root.
