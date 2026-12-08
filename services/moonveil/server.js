import http from 'node:http';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const PORT = Number(process.env.PORT || 8080);
const BIN = process.env.MOONVEIL_BIN || '/app/moonveil/MoonVeil';
const SECRET = process.env.MOONVEIL_API_SECRET || '';
const MAX_BYTES = 10 * 1024 * 1024;

function sendJson(res, status, body) {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(payload),
  });
  res.end(payload);
}

async function readBody(req) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > MAX_BYTES) throw new Error('Payload too large');
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

const server = http.createServer(async (req, res) => {
  if (req.method === 'GET' && req.url === '/health') {
    return sendJson(res, 200, { ok: true, service: 'moonveil-1.4.5' });
  }

  if (req.method === 'POST' && req.url === '/deobfuscate') {
    if (SECRET && req.headers.authorization !== `Bearer ${SECRET}`) {
      return sendJson(res, 401, { ok: false, error: 'Unauthorized' });
    }

    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'mv-'));
    try {
      const { source } = await readBody(req);
      if (typeof source !== 'string' || !source.trim()) {
        return sendJson(res, 400, { ok: false, error: 'source required' });
      }
      const id = crypto.randomBytes(6).toString('hex');
      const inPath = path.join(tmpDir, `${id}.lua`);
      const outPath = path.join(tmpDir, `${id}.out.lua`);
      await fs.writeFile(inPath, source, 'latin1');

      await execFileAsync(BIN, [inPath, '-o', outPath], {
        timeout: 60000,
        maxBuffer: 16 * 1024 * 1024,
      });

      const output = await fs.readFile(outPath, 'utf8');
      return sendJson(res, 200, { ok: true, output });
    } catch (err) {
      const stderr = err?.stderr ? String(err.stderr).trim() : '';
      return sendJson(res, 500, {
        ok: false,
        error: stderr || err?.message || 'MoonVeil deobfuscation failed',
      });
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => {});
    }
  }

  return sendJson(res, 404, { ok: false, error: 'Not found' });
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`MoonVeil 1.4.5 service listening on :${PORT}`);
});
