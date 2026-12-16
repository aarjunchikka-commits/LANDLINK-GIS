import { Router } from 'express';
import multer from 'multer';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import { pool } from './db.js';
import { saveEncrypted, readEncrypted } from './security.js';

const router = Router();
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 10 * 1024 * 1024, files: 1 } });
const allowed = new Set(['application/pdf', 'image/jpeg', 'image/png']);

router.get('/', async (req, res, next) => {
  try {
    const q = await pool.query('SELECT id,category,original_name,mime_type,size_bytes,created_at FROM documents WHERE user_id=$1 ORDER BY created_at DESC', [req.user.id]);
    res.json({ documents: q.rows });
  } catch (e) { next(e); }
});

router.post('/', upload.single('document'), async (req, res, next) => {
  let filePath;
  try {
    if (!req.file || !allowed.has(req.file.mimetype)) return res.status(400).json({ error: 'Upload a PDF, JPEG or PNG file.' });
    const category = ['aadhaar','pan','other'].includes(req.body.category) ? req.body.category : 'other';
    const id = crypto.randomUUID();
    filePath = await saveEncrypted(req.file.buffer, id);
    const q = await pool.query(
      'INSERT INTO documents(id,user_id,category,original_name,mime_type,size_bytes,encrypted_path) VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id,category,original_name,mime_type,size_bytes,created_at',
      [id, req.user.id, category, req.file.originalname.slice(0,180), req.file.mimetype, req.file.size, filePath]
    );
    res.status(201).json({ document: q.rows[0] });
  } catch (e) {
    if (filePath) await fs.unlink(filePath).catch(()=>{});
    next(e);
  }
});

router.get('/:id/download', async (req, res, next) => {
  try {
    const q = await pool.query('SELECT * FROM documents WHERE id=$1 AND user_id=$2', [req.params.id, req.user.id]);
    const doc = q.rows[0];
    if (!doc) return res.status(404).json({ error: 'Document not found.' });
    const buffer = await readEncrypted(doc.encrypted_path);
    res.setHeader('Content-Type', doc.mime_type);
    res.setHeader('Content-Disposition', 'attachment; filename="document"');
    res.setHeader('Cache-Control', 'no-store');
    res.send(buffer);
  } catch (e) { next(e); }
});

router.delete('/:id', async (req, res, next) => {
  try {
    const q = await pool.query('DELETE FROM documents WHERE id=$1 AND user_id=$2 RETURNING encrypted_path', [req.params.id, req.user.id]);
    if (!q.rows[0]) return res.status(404).json({ error: 'Document not found.' });
    await fs.unlink(q.rows[0].encrypted_path).catch(()=>{});
    res.json({ message: 'Document deleted.' });
  } catch (e) { next(e); }
});

export default router;
