// Forgot password, in two steps (POST only):
//   { action: "request" }                               -> emails a 6-digit code to the recovery email
//   { action: "reset", code, newPassword }              -> checks the code and saves the new password
// Vercel environment variables needed for the email step:
//   RECOVERY_EMAIL        where the code is sent
//   EMAILJS_PRIVATE_KEY   EmailJS > Account > General > Private Key
//                         (also turn on "Allow EmailJS API for non-browser applications" in EmailJS > Account > Security)
// Optional: EMAILJS_SERVICE_ID, EMAILJS_TEMPLATE_ID, EMAILJS_PUBLIC_KEY (they default to the ones used by the website).
const crypto = require('crypto');
const { pool, authTables } = require('./_db');
const { hashPassword } = require('./_auth');

const CODE_MINUTES = 15;
const MAX_TRIES = 5;
const WAIT_SECONDS = 60;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const codeHash = (code) => crypto.createHash('sha256').update(code + (process.env.AUTH_SECRET || 'reset')).digest('hex');
const mask = (e) => e.replace(/^(.).*(@.*)$/, '$1***$2');

async function sendCode(email, code) {
  const key = process.env.EMAILJS_PRIVATE_KEY;
  const html = `<p>Your password reset code is <b style="font-size:20px;letter-spacing:3px">${code}</b></p>` +
    `<p>It works for ${CODE_MINUTES} minutes. If you did not ask for it, ignore this email.</p>`;
  const r = await fetch('https://api.emailjs.com/api/v1.0/email/send', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      service_id: process.env.EMAILJS_SERVICE_ID || 'service_8ov540p',
      template_id: process.env.EMAILJS_TEMPLATE_ID || 'template_v40cfjf',
      user_id: process.env.EMAILJS_PUBLIC_KEY || 'OS23uGHlDOK1yGtL5',
      accessToken: key,
      template_params: {
        to_email: email, email, to: email, user_email: email, recipient: email, reply_to: email,
        to_name: 'Administrator', company: 'Smart Technology Limited', date: new Date().toISOString().slice(0, 10),
        count: 1, subject: 'Smart Technology Limited: password reset code',
        reminders_html: html, reminders_text: 'Your password reset code is ' + code,
      },
    }),
  });
  if (!r.ok) throw new Error('EmailJS: ' + (await r.text()).slice(0, 200));
}

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    return res.status(405).json({ error: 'Method not allowed' });
  }
  let body = req.body;
  try { if (typeof body === 'string') body = JSON.parse(body || '{}'); } catch (e) { body = {}; }
  body = body || {};
  if (!pool) return res.status(500).json({ error: 'The database is not connected, so the password cannot be reset.' });

  try {
    await authTables();
    if (body.action === 'request') {
      const email = (process.env.RECOVERY_EMAIL || '').trim();
      if (!email || !process.env.EMAILJS_PRIVATE_KEY) {
        return res.status(500).json({ error: 'Password reset is not set up yet. Add RECOVERY_EMAIL and EMAILJS_PRIVATE_KEY in the Vercel environment variables, then redeploy.' });
      }
      const old = await pool.query('SELECT created FROM admin_reset WHERE id = 1');
      if (old.rows[0] && Date.now() - Number(old.rows[0].created) < WAIT_SECONDS * 1000) {
        return res.status(429).json({ error: `Please wait ${WAIT_SECONDS} seconds before asking for another code.` });
      }
      const code = String(crypto.randomInt(100000, 1000000));
      await pool.query(
        `INSERT INTO admin_reset (id, code_hash, expires, tries, created) VALUES (1, $1, $2, 0, $3)
         ON CONFLICT (id) DO UPDATE SET code_hash = $1, expires = $2, tries = 0, created = $3`,
        [codeHash(code), Date.now() + CODE_MINUTES * 60000, Date.now()]);
      await sendCode(email, code);
      return res.status(200).json({ ok: true, sentTo: mask(email), minutes: CODE_MINUTES });
    }

    if (body.action === 'reset') {
      const code = String(body.code || '').trim();
      const pw = String(body.newPassword || '');
      if (pw.length < 6) return res.status(400).json({ error: 'The new password must have at least 6 characters.' });
      const r = await pool.query('SELECT code_hash, expires, tries FROM admin_reset WHERE id = 1');
      const row = r.rows[0];
      if (!row || Number(row.expires) < Date.now()) return res.status(400).json({ error: 'The code has expired. Ask for a new one.' });
      if (row.tries >= MAX_TRIES) return res.status(400).json({ error: 'Too many wrong codes. Ask for a new one.' });
      const a = Buffer.from(codeHash(code)), b = Buffer.from(row.code_hash);
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
        await pool.query('UPDATE admin_reset SET tries = tries + 1 WHERE id = 1');
        await sleep(800);
        return res.status(400).json({ error: 'That code is not correct.' });
      }
      const h = hashPassword(pw);
      await pool.query(
        `INSERT INTO admin_auth (id, salt, hash) VALUES (1, $1, $2)
         ON CONFLICT (id) DO UPDATE SET salt = $1, hash = $2, updated = now()`, [h.salt, h.hash]);
      await pool.query('DELETE FROM admin_reset WHERE id = 1');
      return res.status(200).json({ ok: true });
    }
    return res.status(400).json({ error: 'Unknown request.' });
  } catch (e) {
    console.error(e);
    return res.status(500).json({ error: 'Could not complete the request: ' + String(e.message || e) });
  }
};
