// Shared helpers for the single administrator login. Files starting with "_" are not exposed as API routes.
// Vercel environment variables:
//   ADMIN_USERNAME  the one login name (default: BAKARR)
//   ADMIN_PASSWORD  the one password (default: 2010). Set your own in Vercel to override the default.
//   AUTH_SECRET     optional long random text used to sign login tokens (falls back to ADMIN_PASSWORD)
const crypto = require('crypto');
const { pool, authTables } = require('./_db');

const TOKEN_HOURS = 12;
const DEFAULT_USER = 'BAKARR';
const DEFAULT_PASS = '2010';
const secret = () => process.env.AUTH_SECRET || process.env.ADMIN_PASSWORD || DEFAULT_PASS;
const b64 = (s) => Buffer.from(s).toString('base64url');
const mac = (s) => crypto.createHmac('sha256', secret()).update(s).digest('base64url');
const digest = (s) => crypto.createHash('sha256').update(String(s)).digest();

function same(a, b) {
  return crypto.timingSafeEqual(digest(a), digest(b));
}

function hashPassword(password, salt) {
  salt = salt || crypto.randomBytes(16).toString('hex');
  return { salt, hash: crypto.scryptSync(String(password), salt, 32).toString('hex') };
}

function passwordMatches(password, stored) {
  const h = crypto.scryptSync(String(password), stored.salt, 32);
  const want = Buffer.from(stored.hash, 'hex');
  return h.length === want.length && crypto.timingSafeEqual(h, want);
}

// A password chosen through "Forgot password" is kept (hashed) in the database and replaces the default / Vercel password.
async function storedPassword() {
  if (!pool) return null;
  try {
    await authTables();
    const r = await pool.query('SELECT salt, hash FROM admin_auth WHERE id = 1');
    return r.rows[0] || null;
  } catch (e) {
    return null;
  }
}

async function checkLogin(username, password) {
  const user = process.env.ADMIN_USERNAME || DEFAULT_USER;
  const stored = await storedPassword();
  // Evaluate both so the time taken does not reveal which one was wrong. The username ignores capital letters.
  const okUser = same(String(username || '').trim().toLowerCase(), user.toLowerCase());
  const okPass = stored
    ? passwordMatches(password || '', stored)
    : same(password || '', process.env.ADMIN_PASSWORD || DEFAULT_PASS);
  return { configured: true, ok: okUser && okPass };
}

function makeToken(username) {
  const body = b64(JSON.stringify({ u: username, exp: Date.now() + TOKEN_HOURS * 3600 * 1000 }));
  return body + '.' + mac(body);
}

function verifyRequest(req) {
  if (!secret()) return false;
  const h = String(req.headers['authorization'] || '');
  const token = h.startsWith('Bearer ') ? h.slice(7) : '';
  const [body, sig] = token.split('.');
  if (!body || !sig) return false;
  const expected = mac(body);
  if (sig.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return false;
  try {
    const p = JSON.parse(Buffer.from(body, 'base64url').toString());
    return typeof p.exp === 'number' && p.exp > Date.now();
  } catch (e) {
    return false;
  }
}

module.exports = { checkLogin, makeToken, verifyRequest, hashPassword, TOKEN_HOURS };
