import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';

const key = () => {
  const value = process.env.FILE_ENCRYPTION_KEY || '';
  if (!/^[a-f0-9]{64}$/i.test(value)) throw new Error('FILE_ENCRYPTION_KEY must be exactly 64 hexadecimal characters');
  return Buffer.from(value, 'hex');
};

export async function saveEncrypted(buffer, id) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key(), iv);
  const encrypted = Buffer.concat([cipher.update(buffer), cipher.final()]);
  const tag = cipher.getAuthTag();
  const dir = path.resolve(process.env.STORAGE_DIR || './storage');
  await fs.mkdir(dir, { recursive: true, mode: 0o700 });
  const file = path.join(dir, id + '.bin');
  await fs.writeFile(file, Buffer.concat([iv, tag, encrypted]), { mode: 0o600, flag: 'wx' });
  return file;
}

export async function readEncrypted(file) {
  const data = await fs.readFile(file);
  const iv = data.subarray(0, 12);
  const tag = data.subarray(12, 28);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key(), iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(data.subarray(28)), decipher.final()]);
}
