// POST /api/login  { username, password }  ->  { token }
const { checkLogin, makeToken } = require('./_auth');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    return res.status(405).json({ error: 'Method not allowed' });
  }
  let body = req.body;
  try { if (typeof body === 'string') body = JSON.parse(body || '{}'); } catch (e) { body = {}; }
  body = body || {};
  const r = await checkLogin(String(body.username || ''), String(body.password || ''));
  if (!r.configured) {
    return res.status(500).json({ error: 'Login is not set up yet. Add ADMIN_PASSWORD (and optionally ADMIN_USERNAME) in the Vercel environment variables, then redeploy.' });
  }
  if (!r.ok) {
    await sleep(800); // slows down password guessing
    return res.status(401).json({ error: 'Wrong username or password.' });
  }
  return res.status(200).json({ token: makeToken(String(body.username)) });
};
