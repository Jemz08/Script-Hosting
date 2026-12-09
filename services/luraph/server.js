'use strict';

const http = require('node:http');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);
const PORT = Number(process.env.PORT || 8080);
const SECRET = process.env.LURAPH_API_SECRET || '';
const DEOB_ENTRY = path.join(__dirname, 'deob.js');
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
    return sendJson(res, 200, { ok: true, service: 'luraph-v15-deobfuscator' });
  }

  if (req.method === 'POST' && req.url === '/deobfuscate') {
    if (SECRET && req.headers.authorization !== `Bearer ${SECRET}`) {
      return sendJson(res, 401, { ok: false, error: 'Unauthorized' });
    }

    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'lph-'));
    try {
      const { source } = await readBody(req);
      if (typeof source !== 'string' || !source.trim()) {
        return sendJson(res, 400, { ok: false, error: 'source required' });
      }
      const id = crypto.randomBytes(6).toString('hex');
      const inPath = path.join(tmpDir, `${id}.lua`);
      const outPath = path.join(tmpDir, `${id}.out.lua`);
      await fs.writeFile(inPath, source, 'latin1');

      await execFileAsync(
        process.execPath,
        [DEOB_ENTRY, inPath, '-o', outPath, '--timeout', '50', '--budget', '35'],
        {
          timeout: 58000,
          maxBuffer: 32 * 1024 * 1024,
        }
      );

      const output = await fs.readFile(outPath, 'utf8');
      return sendJson(res, 200, { ok: true, output });
    } catch (err) {
      return sendJson(res, 422, {
        ok: false,
        error: err?.stderr || err?.message || 'Luraph deobfuscation failed',
      });
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => {});
    }
  }

  return sendJson(res, 404, { ok: false, error: 'Not found' });
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`Luraph v15 deobfuscator service listening on :${PORT}`);
});
