import { Router } from 'express';
import bcrypt from 'bcryptjs';
import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';
import nodemailer from 'nodemailer';
import { z } from 'zod';
import { pool } from './db.js';
import { generateAuthenticationOptions, verifyAuthenticationResponse, generateRegistrationOptions, verifyRegistrationResponse } from '@simplewebauthn/server';

const router = Router();
const emailSchema = z.string().email().max(254);
const cookieOptions = { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'strict', path: '/' };
const sign = user => jwt.sign({ sub: user.id, email: user.email }, process.env.JWT_SECRET, { expiresIn: '2h' });
const cleanUser = user => ({ id: user.id, email: user.email, emailVerified: user.email_verified });

async function sendOtp(email, otp) {
  if (!process.env.SMTP_HOST) {
    if (process.env.NODE_ENV === 'production') throw new Error('SMTP is not configured');
    console.info('[DEV EMAIL OTP]', email, otp);
    return;
  }
  const transporter = nodemailer.createTransport({
    host: process.env.SMTP_HOST, port: Number(process.env.SMTP_PORT || 587),
    secure: process.env.SMTP_SECURE === 'true',
    auth: process.env.SMTP_USER ? { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS } : undefined
  });
  await transporter.sendMail({ from: process.env.MAIL_FROM, to: email, subject: 'Your LandLink Locker verification code', text: 'Your code is ' + otp + '. It expires in 10 minutes. If you did not request it, ignore this email.' });
}

router.post('/register', async (req, res, next) => {
  try {
    const data = z.object({ email: emailSchema, password: z.string().min(12).max(128) }).parse(req.body);
    const hash = await bcrypt.hash(data.password, 12);
    const result = await pool.query('INSERT INTO users(email,password_hash) VALUES($1,$2) RETURNING id,email,email_verified', [data.email.toLowerCase(), hash]);
    const user = result.rows[0];
    const otp = String(crypto.randomInt(100000, 1000000));
    await pool.query('INSERT INTO email_otps(user_id,otp_hash,expires_at) VALUES($1,$2,NOW()+INTERVAL \'10 minutes\')', [user.id, await bcrypt.hash(otp, 10)]);
    await sendOtp(user.email, otp);
    res.status(201).json({ message: 'Account created. Verify the email code to continue.', user: cleanUser(user) });
  } catch (e) { next(e); }
});

router.post('/verify-email', async (req, res, next) => {
  try {
    const data = z.object({ email: emailSchema, otp: z.string().regex(/^\d{6}$/) }).parse(req.body);
    const found = await pool.query('SELECT u.id,u.email,u.email_verified,o.id AS otp_id,o.otp_hash,o.expires_at,o.attempts FROM users u JOIN email_otps o ON o.user_id=u.id WHERE u.email=$1 ORDER BY o.created_at DESC LIMIT 1', [data.email.toLowerCase()]);
    const row = found.rows[0];
    if (!row || row.email_verified || new Date(row.expires_at) < new Date() || row.attempts >= 5 || !(await bcrypt.compare(data.otp, row.otp_hash))) {
      if (row) await pool.query('UPDATE email_otps SET attempts=attempts+1 WHERE id=$1', [row.otp_id]);
      return res.status(400).json({ error: 'Invalid or expired verification code.' });
    }
    await pool.query('UPDATE users SET email_verified=true WHERE id=$1', [row.id]);
    await pool.query('DELETE FROM email_otps WHERE user_id=$1', [row.id]);
    res.cookie('ll_session', sign(row), cookieOptions).json({ user: { id: row.id, email: row.email, emailVerified: true } });
  } catch (e) { next(e); }
});

router.post('/login', async (req, res, next) => {
  try {
    const data = z.object({ email: emailSchema, password: z.string().min(1) }).parse(req.body);
    const q = await pool.query('SELECT * FROM users WHERE email=$1', [data.email.toLowerCase()]);
    const user = q.rows[0];
    if (!user || !user.email_verified || !(await bcrypt.compare(data.password, user.password_hash))) return res.status(401).json({ error: 'Email or password is incorrect, or email is not verified.' });
    res.cookie('ll_session', sign(user), cookieOptions).json({ user: cleanUser(user) });
  } catch (e) { next(e); }
});

router.post('/logout', (req, res) => res.clearCookie('ll_session', cookieOptions).json({ message: 'Logged out.' }));

router.get('/me', async (req, res) => {
  try {
    const token = req.cookies.ll_session;
    const payload = jwt.verify(token || '', process.env.JWT_SECRET);
    const q = await pool.query('SELECT id,email,email_verified FROM users WHERE id=$1', [payload.sub]);
    if (!q.rows[0]) return res.status(401).json({ error: 'Not signed in.' });
    res.json({ user: cleanUser(q.rows[0]) });
  } catch { res.status(401).json({ error: 'Not signed in.' }); }
});

// Passkeys use the device/platform authenticator (e.g. Windows Hello or phone biometrics).
router.post('/passkey/register-options', async (req, res) => {
  const user = req.user;
  const existing = await pool.query('SELECT credential_id FROM webauthn_credentials WHERE user_id=$1', [user.id]);
  const options = await generateRegistrationOptions({
    rpName: process.env.RP_NAME || 'LandLink Locker',
    rpID: process.env.RP_ID || 'localhost',
    userID: new TextEncoder().encode(user.id),
    userName: user.email,
    attestationType: 'none',
    excludeCredentials: existing.rows.map(x => ({ id: x.credential_id }))
  });
  await pool.query('UPDATE users SET webauthn_challenge=$1 WHERE id=$2', [options.challenge, user.id]);
  res.json(options);
});

router.post('/passkey/register-verify', async (req, res, next) => {
  try {
    const q = await pool.query('SELECT webauthn_challenge FROM users WHERE id=$1', [req.user.id]);
    const verification = await verifyRegistrationResponse({
      response: req.body,
      expectedChallenge: q.rows[0]?.webauthn_challenge,
      expectedOrigin: process.env.WEBAUTHN_ORIGIN || 'http://localhost:5173',
      expectedRPID: process.env.RP_ID || 'localhost'
    });
    if (!verification.verified || !verification.registrationInfo) return res.status(400).json({ error: 'Passkey registration failed.' });
    const info = verification.registrationInfo;
    await pool.query('INSERT INTO webauthn_credentials(credential_id,user_id,public_key,counter,transports) VALUES($1,$2,$3,$4,$5)',
      [info.credential.id, req.user.id, Buffer.from(info.credential.publicKey), info.credential.counter, info.credential.transports || []]);
    await pool.query('UPDATE users SET webauthn_challenge=NULL WHERE id=$1', [req.user.id]);
    res.json({ message: 'Passkey added. Your device manages biometric verification.' });
  } catch (e) { next(e); }
});

router.post('/passkey/login-options', async (req, res) => {
  const email = emailSchema.parse(req.body.email).toLowerCase();
  const q = await pool.query('SELECT id FROM users WHERE email=$1 AND email_verified=true', [email]);
  if (!q.rows[0]) return res.status(404).json({ error: 'Account not found.' });
  const creds = await pool.query('SELECT credential_id,transports FROM webauthn_credentials WHERE user_id=$1', [q.rows[0].id]);
  if (!creds.rows.length) return res.status(400).json({ error: 'No passkey registered for this account.' });
  const options = await generateAuthenticationOptions({
    rpID: process.env.RP_ID || 'localhost',
    allowCredentials: creds.rows.map(c => ({ id: c.credential_id, transports: c.transports }))
  });
  await pool.query('UPDATE users SET webauthn_challenge=$1 WHERE id=$2', [options.challenge, q.rows[0].id]);
  res.json({ options, userId: q.rows[0].id });
});

router.post('/passkey/login-verify', async (req, res, next) => {
  try {
    const { userId, response } = req.body;
    const u = await pool.query('SELECT id,email,email_verified,webauthn_challenge FROM users WHERE id=$1', [userId]);
    if (!u.rows[0]?.webauthn_challenge) return res.status(400).json({ error: 'Passkey challenge expired.' });
    const c = await pool.query('SELECT * FROM webauthn_credentials WHERE credential_id=$1 AND user_id=$2', [response.id, userId]);
    if (!c.rows[0]) return res.status(400).json({ error: 'Passkey not recognised.' });
    const stored = c.rows[0];
    const verification = await verifyAuthenticationResponse({
      response, expectedChallenge: u.rows[0].webauthn_challenge,
      expectedOrigin: process.env.WEBAUTHN_ORIGIN || 'http://localhost:5173',
      expectedRPID: process.env.RP_ID || 'localhost',
      credential: { id: stored.credential_id, publicKey: stored.public_key, counter: Number(stored.counter), transports: stored.transports }
    });
    if (!verification.verified) return res.status(401).json({ error: 'Passkey verification failed.' });
    await pool.query('UPDATE webauthn_credentials SET counter=$1 WHERE credential_id=$2', [verification.authenticationInfo.newCounter, stored.credential_id]);
    await pool.query('UPDATE users SET webauthn_challenge=NULL WHERE id=$1', [userId]);
    res.cookie('ll_session', sign(u.rows[0]), cookieOptions).json({ user: cleanUser(u.rows[0]) });
  } catch (e) { next(e); }
});

export default router;
