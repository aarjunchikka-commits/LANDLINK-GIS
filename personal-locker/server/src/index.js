import 'dotenv/config';
import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import cookieParser from 'cookie-parser';
import jwt from 'jsonwebtoken';
import rateLimit from 'express-rate-limit';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import fs from 'node:fs/promises';
import { pool } from './db.js';
import authRoutes from './auth.js';
import documentRoutes from './documents.js';

const app = express();
const port = Number(process.env.PORT || 4000);
const origin = process.env.CLIENT_ORIGIN || 'http://localhost:5173';

app.use(helmet());
app.use(cors({ origin, credentials: true }));
app.use(express.json({ limit: '32kb' }));
app.use(cookieParser());
app.use('/api/auth', rateLimit({ windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: true, legacyHeaders: false }));
app.use((req, res, next) => {
  try {
    const token = req.cookies.ll_session;
    if (token) req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch { res.clearCookie('ll_session'); next(); }
});
app.get('/api/health', (req, res) => res.json({ status: 'ok' }));
app.use('/api/auth', authRoutes);
app.use('/api/documents', (req, res, next) => req.user ? next() : res.status(401).json({ error: 'Please sign in.' }), documentRoutes);

const dirname = path.dirname(fileURLToPath(import.meta.url));
app.use(express.static(path.resolve(dirname, '../../client/dist')));
app.get('*', (req, res, next) => {
  if (req.path.startsWith('/api/')) return res.status(404).json({ error: 'API route not found.' });
  res.sendFile(path.resolve(dirname, '../../client/dist/index.html'), err => { if (err) next(); });
});

app.use((err, req, res, next) => {
  console.error(err);
  if (err.name === 'ZodError') return res.status(400).json({ error: 'Please check the information entered.' });
  if (err.code === '23505') return res.status(409).json({ error: 'An account with this email already exists.' });
  if (err.code === 'LIMIT_FILE_SIZE') return res.status(413).json({ error: 'Maximum file size is 10 MB.' });
  res.status(500).json({ error: 'Something went wrong. Check server configuration and logs.' });
});

await fs.mkdir(path.resolve(process.env.STORAGE_DIR || './storage'), { recursive: true, mode: 0o700 });
await pool.query('SELECT 1');
app.listen(port, () => console.log('LandLink Locker API listening on port ' + port));
