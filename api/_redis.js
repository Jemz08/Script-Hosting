import crypto from 'node:crypto';
import { Redis } from '@upstash/redis';

const url = process.env.UPSTASH_REDIS_REST_URL || process.env.KV_REST_API_URL;
const token = process.env.UPSTASH_REDIS_REST_TOKEN || process.env.KV_REST_API_TOKEN;

export const redis = new Redis({ url, token });

/**
 * Cryptographically secure random script ID (72 bits of entropy, URL-safe).
 * Prevents crackers from brute-forcing or guessing script IDs.
 */
export function genId() {
  return crypto.randomBytes(9).toString('base64url');
}

export const LIMITS = {
  USER_MAX_SCRIPTS: 25,
  USER_MAX_CODE_BYTES: 256 * 1024, // 256 KB per script for regular users
  OWNER_MAX_CODE_BYTES: 5 * 1024 * 1024, // 5 MB for owner
  MAX_NAME_LENGTH: 120,
  MAX_ID_LENGTH: 64,
};

export function isValidScriptId(id) {
  return (
    typeof id === 'string' &&
    id.length >= 4 &&
    id.length <= LIMITS.MAX_ID_LENGTH &&
    /^[A-Za-z0-9_-]+$/.test(id)
  );
}

export function sanitizeScriptName(name) {
  if (typeof name !== 'string') return '';
  return name.replace(/[\r\n\t\0]/g, ' ').trim();
}
