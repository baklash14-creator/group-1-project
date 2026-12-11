// Database connection shared by the login and password-reset functions (files starting with "_" are not API routes).
const { Pool } = require('pg');

const connectionString = process.env.DATABASE_URL || process.env.POSTGRES_URL;
const pool = connectionString
  ? new Pool({ connectionString, max: 2, ssl: /localhost|\/var\/run|host=\//.test(connectionString) ? false : { rejectUnauthorized: false } })
  : null;

let ready = false;
async function authTables() {
  if (!pool || ready) return;
  await pool.query(`CREATE TABLE IF NOT EXISTS admin_auth (
    id INT PRIMARY KEY, salt TEXT NOT NULL, hash TEXT NOT NULL, updated TIMESTAMP DEFAULT now())`);
  await pool.query(`CREATE TABLE IF NOT EXISTS admin_reset (
    id INT PRIMARY KEY, code_hash TEXT NOT NULL, expires BIGINT NOT NULL, tries INT NOT NULL DEFAULT 0, created BIGINT NOT NULL)`);
  ready = true;
}

module.exports = { pool, authTables };
