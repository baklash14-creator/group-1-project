// Shared helpers for the single administrator login. Files starting with "_" are not exposed as API routes.
// Vercel environment variables:
//   ADMIN_USERNAME  the one login name (default: admin)
//   ADMIN_PASSWORD  the one password (required)
//   AUTH_SECRET     optional long random text used to sign login tokens (falls back to ADMIN_PASSWORD)
const crypto = require('crypto');

const TOKEN_HOURS = 12;
const secret = () => process.env.AUTH_SECRET || process.env.ADMIN_PASSWORD || '';
const b64 = (s) => Buffer.from(s).toString('base64url');
const mac = (s) => crypto.createHmac('sha256', secret()).update(s).digest('base64url');
const digest = (s) => crypto.createHash('sha256').update(String(s)).digest();

function same(a, b) {
  return crypto.timingSafeEqual(digest(a), digest(b));
}

function checkLogin(username, password) {
  const user = process.env.ADMIN_USERNAME || 'admin';
  const pass = process.env.ADMIN_PASSWORD;
  if (!pass) return { configured: false, ok: false };
  // Evaluate both so the time taken does not reveal which one was wrong.
  const okUser = same(username || '', user);
  const okPass = same(password || '', pass);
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

module.exports = { checkLogin, makeToken, verifyRequest, TOKEN_HOURS };
