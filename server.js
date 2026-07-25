const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const root = __dirname;
const types = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8' };
const messages = [];
const viewers = new Map();
const sessions = new Map();
const usersFile = path.join(root, 'users.json');
let users = {};
try { users = JSON.parse(fs.readFileSync(usersFile, 'utf8')); } catch { users = {}; }

function sendJson(response, status, value) {
  response.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  response.end(JSON.stringify(value));
}

function readJson(request) {
  return new Promise((resolve, reject) => {
    let body = '';
    request.on('data', chunk => {
      body += chunk;
      if (body.length > 4096) reject(new Error('Request too large'));
    });
    request.on('end', () => {
      try { resolve(JSON.parse(body)); } catch { reject(new Error('Invalid JSON')); }
    });
  });
}

function currentUser(request) {
  const token = String(request.headers.authorization || '').replace(/^Bearer\s+/i, '');
  return sessions.get(token);
}

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString('hex');
}

http.createServer((request, response) => {
  const pathname = decodeURIComponent(new URL(request.url, 'http://localhost').pathname);

  if ((pathname === '/api/register' || pathname === '/api/login') && request.method === 'POST') {
    readJson(request).then(input => {
      const name = String(input.name || '').trim().slice(0, 24);
      const password = String(input.password || '');
      const key = name.toLowerCase();
      if (!/^[a-zA-Z0-9_ ]{3,24}$/.test(name) || password.length < 6 || password.length > 72) {
        return sendJson(response, 400, { error: 'Use a 3–24 character name and a password of at least 6 characters.' });
      }

      if (pathname === '/api/register') {
        if (users[key]) return sendJson(response, 409, { error: 'That name is already registered.' });
        const salt = crypto.randomBytes(16).toString('hex');
        users[key] = { name, salt, hash: hashPassword(password, salt) };
        fs.writeFileSync(usersFile, JSON.stringify(users, null, 2));
      } else {
        const user = users[key];
        if (!user || !crypto.timingSafeEqual(Buffer.from(user.hash, 'hex'), Buffer.from(hashPassword(password, user.salt), 'hex'))) {
          return sendJson(response, 401, { error: 'Incorrect name or password.' });
        }
      }

      const user = users[key];
      const token = crypto.randomBytes(32).toString('hex');
      sessions.set(token, user.name);
      sendJson(response, 200, { token, name: user.name });
    }).catch(() => sendJson(response, 400, { error: 'Invalid request.' }));
    return;
  }

  if (pathname === '/api/logout' && request.method === 'POST') {
    const token = String(request.headers.authorization || '').replace(/^Bearer\s+/i, '');
    sessions.delete(token);
    sendJson(response, 200, { ok: true });
    return;
  }

  if (pathname === '/api/messages' && request.method === 'GET') {
    sendJson(response, 200, messages);
    return;
  }

  if (pathname === '/api/presence' && request.method === 'POST') {
    let body = '';
    request.on('data', chunk => { body += chunk; });
    request.on('end', () => {
      try {
        const id = String(JSON.parse(body).id || '').slice(0, 80);
        if (id) viewers.set(id, Date.now());
        const cutoff = Date.now() - 15000;
        for (const [viewerId, seen] of viewers) if (seen < cutoff) viewers.delete(viewerId);
        sendJson(response, 200, { viewers: viewers.size });
      } catch {
        sendJson(response, 400, { error: 'Invalid presence request.' });
      }
    });
    return;
  }

  if (pathname === '/api/messages' && request.method === 'POST') {
    const signedInName = currentUser(request);
    if (!signedInName) {
      sendJson(response, 401, { error: 'Log in to chat.' });
      return;
    }
    let body = '';
    request.on('data', chunk => {
      body += chunk;
      if (body.length > 4096) request.destroy();
    });
    request.on('end', () => {
      try {
        const input = JSON.parse(body);
        const name = signedInName;
        const text = String(input.text || '').trim().slice(0, 300);
        if (!name || !text) return sendJson(response, 400, { error: 'Name and message are required.' });
        messages.push({ id: Date.now() + Math.random(), name, text, time: new Date().toISOString() });
        if (messages.length > 100) messages.shift();
        sendJson(response, 201, { ok: true });
      } catch {
        sendJson(response, 400, { error: 'Invalid message.' });
      }
    });
    return;
  }

  const relative = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
  const file = path.resolve(root, relative);

  if (!file.startsWith(root + path.sep)) {
    response.writeHead(403).end('Forbidden');
    return;
  }

  fs.readFile(file, (error, data) => {
    if (error) {
      response.writeHead(error.code === 'ENOENT' ? 404 : 500).end('Not found');
      return;
    }
    response.writeHead(200, { 'Content-Type': types[path.extname(file)] || 'application/octet-stream' });
    response.end(data);
  });
}).listen(8000, '127.0.0.1', () => console.log('http://127.0.0.1:8000/'));
