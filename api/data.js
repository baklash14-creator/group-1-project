// Vercel serverless function: reads and saves the asset desk data in the Neon PostgreSQL database.
// GET  /api/data  -> { assets, users, maint, log }
// POST /api/data  -> saves the whole data set in one transaction
const { Pool } = require('pg');
const { verifyRequest } = require('./_auth');

const connectionString = process.env.DATABASE_URL || process.env.POSTGRES_URL;
const pool = connectionString
  ? new Pool({ connectionString, max: 3, ssl: /localhost|\/var\/run|host=\//.test(connectionString) ? false : { rejectUnauthorized: false } })
  : null;

const DEPTS = ['IT', 'Finance', 'HR', 'Sales', 'Operations', 'Administration'];

const SCHEMA = `
CREATE TABLE IF NOT EXISTS departments (
  name VARCHAR(50) PRIMARY KEY
);
CREATE TABLE IF NOT EXISTS users (
  id    VARCHAR(10) PRIMARY KEY,
  name  VARCHAR(100) NOT NULL,
  dept  VARCHAR(50) REFERENCES departments(name),
  email VARCHAR(120)
);
CREATE TABLE IF NOT EXISTS assets (
  id            VARCHAR(10) PRIMARY KEY,
  name          VARCHAR(120) NOT NULL,
  category      VARCHAR(30) NOT NULL
    CHECK (category IN ('Desktop','Laptop','Printer','Network Device','Server','Monitor','Other')),
  serial        VARCHAR(60),
  purchase_date DATE,
  warranty_end  DATE,
  next_maint    DATE,
  cost          NUMERIC(10,2) DEFAULT 0,
  status        VARCHAR(20) NOT NULL DEFAULT 'Available'
    CHECK (status IN ('Available','Assigned','Under Maintenance','Retired')),
  assigned_to   VARCHAR(10) REFERENCES users(id) ON DELETE SET NULL,
  notes         TEXT
);
CREATE TABLE IF NOT EXISTS maintenance (
  id          VARCHAR(10) PRIMARY KEY,
  asset_id    VARCHAR(10) NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  type        VARCHAR(20) CHECK (type IN ('Preventive','Repair','Upgrade','Inspection')),
  description TEXT,
  job_date    DATE NOT NULL,
  technician  VARCHAR(100),
  cost        NUMERIC(10,2) DEFAULT 0,
  status      VARCHAR(20) CHECK (status IN ('Scheduled','In Progress','Completed'))
);
CREATE TABLE IF NOT EXISTS activity_log (
  id      SERIAL PRIMARY KEY,
  logged  TIMESTAMP NOT NULL DEFAULT now(),
  message TEXT NOT NULL
);`;

let schemaReady = false;
async function ensureSchema(client) {
  if (schemaReady) return;
  await client.query(SCHEMA);
  schemaReady = true;
}

const day = (v) => (v ? String(v).slice(0, 10) : null);
const num = (v) => (v === '' || v == null || isNaN(Number(v)) ? 0 : Number(v));
const txt = (v) => (v == null ? '' : String(v));

async function readAll(client) {
  const users = await client.query('SELECT id, name, dept, email FROM users ORDER BY id');
  const assets = await client.query(`SELECT id, name, category, serial,
      to_char(purchase_date,'YYYY-MM-DD') AS purchase_date, to_char(warranty_end,'YYYY-MM-DD') AS warranty_end,
      to_char(next_maint,'YYYY-MM-DD') AS next_maint, cost, status, assigned_to, notes
    FROM assets ORDER BY id`);
  const maint = await client.query(`SELECT id, asset_id, type, description, to_char(job_date,'YYYY-MM-DD') AS job_date,
      technician, cost, status FROM maintenance ORDER BY id`);
  const log = await client.query(`SELECT to_char(logged,'YYYY-MM-DD"T"HH24:MI:SS') AS t, message FROM activity_log ORDER BY logged DESC, id DESC LIMIT 60`);
  return {
    users: users.rows.map((u) => ({ id: u.id, name: u.name, dept: txt(u.dept), email: txt(u.email) })),
    assets: assets.rows.map((a) => ({
      id: a.id, name: a.name, category: a.category, serial: txt(a.serial),
      purchaseDate: txt(a.purchase_date), warrantyEnd: txt(a.warranty_end), nextMaint: txt(a.next_maint),
      cost: Number(a.cost), status: a.status, assignedTo: txt(a.assigned_to), notes: txt(a.notes),
    })),
    maint: maint.rows.map((m) => ({
      id: m.id, assetId: m.asset_id, type: m.type, description: txt(m.description), date: m.job_date,
      technician: txt(m.technician), cost: Number(m.cost), status: m.status,
    })),
    log: log.rows.map((l) => ({ t: l.t, msg: l.message })),
  };
}

async function saveAll(client, data) {
  const users = Array.isArray(data.users) ? data.users : [];
  const assets = Array.isArray(data.assets) ? data.assets : [];
  const maint = Array.isArray(data.maint) ? data.maint : [];
  const log = Array.isArray(data.log) ? data.log : [];
  const userIds = new Set(users.map((u) => u.id));
  const assetIds = new Set(assets.map((a) => a.id));

  await client.query('BEGIN');
  try {
    await client.query('DELETE FROM maintenance');
    await client.query('DELETE FROM assets');
    await client.query('DELETE FROM users');
    await client.query('DELETE FROM activity_log');
    for (const name of new Set([...DEPTS, ...users.map((u) => u.dept).filter(Boolean)])) {
      await client.query('INSERT INTO departments (name) VALUES ($1) ON CONFLICT DO NOTHING', [name]);
    }
    for (const u of users) {
      await client.query('INSERT INTO users (id, name, dept, email) VALUES ($1,$2,$3,$4)',
        [u.id, txt(u.name), u.dept || null, txt(u.email)]);
    }
    for (const a of assets) {
      await client.query(`INSERT INTO assets (id, name, category, serial, purchase_date, warranty_end, next_maint, cost, status, assigned_to, notes)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
        [a.id, txt(a.name), a.category, txt(a.serial), day(a.purchaseDate), day(a.warrantyEnd), day(a.nextMaint),
          num(a.cost), a.status || 'Available', userIds.has(a.assignedTo) ? a.assignedTo : null, txt(a.notes)]);
    }
    for (const m of maint) {
      if (!assetIds.has(m.assetId)) continue;
      await client.query(`INSERT INTO maintenance (id, asset_id, type, description, job_date, technician, cost, status)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
        [m.id, m.assetId, m.type, txt(m.description), day(m.date), txt(m.technician), num(m.cost), m.status]);
    }
    for (const l of [...log].reverse()) {
      await client.query('INSERT INTO activity_log (logged, message) VALUES ($1,$2)',
        [l.t ? String(l.t).replace('Z', '') : new Date().toISOString(), txt(l.msg)]);
    }
    await client.query('COMMIT');
  } catch (e) {
    await client.query('ROLLBACK');
    throw e;
  }
}

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  if (!verifyRequest(req)) return res.status(401).json({ error: 'Please sign in.' });
  if (!pool) return res.status(500).json({ error: 'DATABASE_URL is not set on this deployment.' });
  let client;
  try {
    client = await pool.connect();
    await ensureSchema(client);
    if (req.method === 'GET') return res.status(200).json(await readAll(client));
    if (req.method === 'POST') {
      const body = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : req.body || {};
      await saveAll(client, body);
      return res.status(200).json({ ok: true, assets: (body.assets || []).length });
    }
    res.setHeader('Allow', 'GET, POST');
    return res.status(405).json({ error: 'Method not allowed' });
  } catch (e) {
    console.error(e);
    return res.status(500).json({ error: String(e.message || e) });
  } finally {
    if (client) client.release();
  }
};
