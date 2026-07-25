const crypto = require('crypto');
const { neon } = require('@neondatabase/serverless');

function json(response, status, value) {
  response.status(status).setHeader('Cache-Control', 'no-store').json(value);
}

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString('hex');
}

function tokenHash(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}

async function setup(sql) {
  await sql`CREATE TABLE IF NOT EXISTS chat_users (
    id BIGSERIAL PRIMARY KEY,
    username VARCHAR(24) NOT NULL,
    username_key VARCHAR(24) UNIQUE NOT NULL,
    password_salt VARCHAR(32) NOT NULL,
    password_hash VARCHAR(128) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`;
  await sql`CREATE TABLE IF NOT EXISTS chat_sessions (
    token_hash VARCHAR(64) PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES chat_users(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`;
  await sql`CREATE TABLE IF NOT EXISTS chat_messages (
    id BIGSERIAL PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES chat_users(id) ON DELETE CASCADE,
    message VARCHAR(300) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`;
  await sql`CREATE TABLE IF NOT EXISTS live_viewers (
    viewer_id VARCHAR(80) PRIMARY KEY,
    last_seen TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`;
}

async function signedInUser(sql, request) {
  const token = String(request.headers.authorization || '').replace(/^Bearer\s+/i, '');
  if (!token) return null;
  const rows = await sql`SELECT u.id, u.username FROM chat_sessions s
    JOIN chat_users u ON u.id = s.user_id WHERE s.token_hash = ${tokenHash(token)} LIMIT 1`;
  return rows[0] || null;
}

module.exports = async function handler(request, response) {
  if (!process.env.DATABASE_URL) return json(response, 503, { error: 'Database is not connected.' });
  const sql = neon(process.env.DATABASE_URL);
  await setup(sql);
  const route = String(request.query.route || '').replace(/^\/+|\/+$/g, '');

  try {
    if ((route === 'register' || route === 'login') && request.method === 'POST') {
      const name = String(request.body?.name || '').trim().slice(0, 24);
      const password = String(request.body?.password || '');
      const key = name.toLowerCase();
      if (!/^[a-zA-Z0-9_ ]{3,24}$/.test(name) || password.length < 6 || password.length > 72) {
        return json(response, 400, { error: 'Use a 3–24 character name and a password of at least 6 characters.' });
      }

      let user;
      if (route === 'register') {
        const existing = await sql`SELECT id FROM chat_users WHERE username_key = ${key}`;
        if (existing.length) return json(response, 409, { error: 'That name is already registered.' });
        const salt = crypto.randomBytes(16).toString('hex');
        const rows = await sql`INSERT INTO chat_users (username, username_key, password_salt, password_hash)
          VALUES (${name}, ${key}, ${salt}, ${hashPassword(password, salt)}) RETURNING id, username`;
        user = rows[0];
      } else {
        const rows = await sql`SELECT id, username, password_salt, password_hash FROM chat_users WHERE username_key = ${key} LIMIT 1`;
        user = rows[0];
        if (!user) return json(response, 401, { error: 'Incorrect name or password.' });
        const actual = Buffer.from(user.password_hash, 'hex');
        const supplied = Buffer.from(hashPassword(password, user.password_salt), 'hex');
        if (!crypto.timingSafeEqual(actual, supplied)) return json(response, 401, { error: 'Incorrect name or password.' });
      }

      const token = crypto.randomBytes(32).toString('hex');
      await sql`INSERT INTO chat_sessions (token_hash, user_id) VALUES (${tokenHash(token)}, ${user.id})`;
      return json(response, 200, { token, name: user.username });
    }

    if (route === 'logout' && request.method === 'POST') {
      const token = String(request.headers.authorization || '').replace(/^Bearer\s+/i, '');
      if (token) await sql`DELETE FROM chat_sessions WHERE token_hash = ${tokenHash(token)}`;
      return json(response, 200, { ok: true });
    }

    if (route === 'messages' && request.method === 'GET') {
      const rows = await sql`SELECT m.id, u.username AS name, m.message AS text, m.created_at AS time
        FROM chat_messages m JOIN chat_users u ON u.id = m.user_id ORDER BY m.id DESC LIMIT 100`;
      return json(response, 200, rows.reverse());
    }

    if (route === 'messages' && request.method === 'POST') {
      const user = await signedInUser(sql, request);
      if (!user) return json(response, 401, { error: 'Log in to chat.' });
      const text = String(request.body?.text || '').trim().slice(0, 300);
      if (!text) return json(response, 400, { error: 'Message is required.' });
      await sql`INSERT INTO chat_messages (user_id, message) VALUES (${user.id}, ${text})`;
      return json(response, 201, { ok: true });
    }

    if (route === 'presence' && request.method === 'POST') {
      const id = String(request.body?.id || '').slice(0, 80);
      if (id) await sql`INSERT INTO live_viewers (viewer_id, last_seen) VALUES (${id}, NOW())
        ON CONFLICT (viewer_id) DO UPDATE SET last_seen = NOW()`;
      await sql`DELETE FROM live_viewers WHERE last_seen < NOW() - INTERVAL '15 seconds'`;
      const rows = await sql`SELECT COUNT(*)::int AS viewers FROM live_viewers`;
      return json(response, 200, { viewers: rows[0].viewers });
    }

    return json(response, 404, { error: 'Not found.' });
  } catch (error) {
    console.error(error);
    return json(response, 500, { error: 'Server error.' });
  }
};

