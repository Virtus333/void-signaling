'use strict';

const http = require('node:http');
const crypto = require('node:crypto');
const WebSocket = require('ws');

const PORT = Number(process.env.PORT || 8080);
const INVITE_TTL_MS = 10 * 60 * 1000;
const MAX_CONNECTIONS_PER_IP = 8;
const invites = new Map();
const socketMeta = new WeakMap();
const ipCounts = new Map();

const server = http.createServer((req, res) => {
  if (req.url === '/health') {
    res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    return res.end(JSON.stringify({ service: 'VOID signaling', version: '0.4.1', status: 'ok', persistentStorage: false }));
  }
  res.writeHead(404, { 'content-type': 'text/plain' });
  res.end('Not found');
});

const wss = new WebSocket.Server({ server, maxPayload: 64 * 1024 });

function send(ws, data) {
  if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(data));
}

function makeCode() {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let code;
  do {
    const bytes = crypto.randomBytes(8);
    code = Array.from(bytes, b => alphabet[b % alphabet.length]).join('');
  } while (invites.has(code));
  return code;
}

function removeSocket(ws) {
  const meta = socketMeta.get(ws);
  if (!meta) return;
  if (meta.ip) {
    const count = (ipCounts.get(meta.ip) || 1) - 1;
    if (count <= 0) ipCounts.delete(meta.ip); else ipCounts.set(meta.ip, count);
  }
  if (meta.code) {
    const entry = invites.get(meta.code);
    if (entry && (entry.socket === ws || entry.peer === ws)) {
      const other = entry.socket === ws ? entry.peer : entry.socket;
      send(other, { type: 'peer_disconnected' });
      invites.delete(meta.code);
      if (other) {
        const otherMeta = socketMeta.get(other);
        if (otherMeta) otherMeta.code = null;
      }
    }
  }
  socketMeta.delete(ws);
}

wss.on('connection', (ws, req) => {
  const ip = req.socket.remoteAddress || 'unknown';
  const count = ipCounts.get(ip) || 0;
  if (count >= MAX_CONNECTIONS_PER_IP) {
    send(ws, { type: 'error', message: 'Zu viele gleichzeitige Verbindungen von dieser IP.' });
    return ws.close(1008, 'rate limit');
  }
  ipCounts.set(ip, count + 1);
  socketMeta.set(ws, { ip, code: null, isAlive: true });

  ws.on('pong', () => {
    const meta = socketMeta.get(ws);
    if (meta) meta.isAlive = true;
  });

  ws.on('message', raw => {
    let msg;
    try { msg = JSON.parse(raw.toString()); } catch { return send(ws, { type: 'error', message: 'Ungültiges Datenformat.' }); }
    const meta = socketMeta.get(ws);
    if (!meta) return;

    if (msg.type === 'create_invite') {
      if (meta.code) return send(ws, { type: 'error', message: 'Diese Verbindung besitzt bereits einen Einladungscode.' });
      const code = makeCode();
      const expiresAt = Date.now() + INVITE_TTL_MS;
      invites.set(code, { socket: ws, peer: null, expiresAt });
      meta.code = code;
      send(ws, { type: 'invite_created', code, expiresInSeconds: 600 });
      return;
    }

    if (msg.type === 'join_invite') {
      const code = String(msg.code || '').toUpperCase();
      const entry = invites.get(code);
      if (!/^[A-HJ-NP-Z2-9]{8}$/.test(code) || !entry || entry.expiresAt < Date.now()) {
        if (entry && entry.expiresAt < Date.now()) invites.delete(code);
        return send(ws, { type: 'error', message: 'Einladung ungültig oder abgelaufen.' });
      }
      if (entry.socket === ws || entry.peer) return send(ws, { type: 'error', message: 'Einladung wurde bereits verwendet.' });
      entry.peer = ws;
      meta.code = code;
      const ownerMeta = socketMeta.get(entry.socket);
      if (ownerMeta) ownerMeta.code = code;
      send(entry.socket, { type: 'peer_joined' });
      send(ws, { type: 'peer_joined' });
      return;
    }

    if (['signal_offer', 'signal_answer', 'signal_ice'].includes(msg.type)) {
      const entry = meta.code && invites.get(meta.code);
      if (!entry || !entry.peer) return send(ws, { type: 'error', message: 'Noch keine Gegenstelle verbunden.' });
      const target = entry.socket === ws ? entry.peer : entry.socket;
      if (Buffer.byteLength(raw) > 48000) return send(ws, { type: 'error', message: 'Signalisierungsnachricht zu groß.' });
      send(target, { type: msg.type, payload: msg.payload });
      return;
    }

    send(ws, { type: 'error', message: 'Unbekannter Nachrichtentyp.' });
  });

  ws.on('close', () => removeSocket(ws));
  ws.on('error', () => removeSocket(ws));
});

const cleanup = setInterval(() => {
  const now = Date.now();
  for (const [code, entry] of invites) {
    if (entry.expiresAt <= now) {
      send(entry.socket, { type: 'invite_expired' });
      send(entry.peer, { type: 'invite_expired' });
      invites.delete(code);
      for (const ws of [entry.socket, entry.peer]) {
        const meta = ws && socketMeta.get(ws);
        if (meta) meta.code = null;
      }
    }
  }
  wss.clients.forEach(ws => {
    const meta = socketMeta.get(ws);
    if (!meta) return;
    if (!meta.isAlive) return ws.terminate();
    meta.isAlive = false;
    ws.ping();
  });
}, 30_000);

server.listen(PORT, '0.0.0.0', () => {
  console.log(`VOID ephemeral signaling 0.4.1 listening on ${PORT}`);
});
process.on('SIGTERM', () => { clearInterval(cleanup); wss.close(); server.close(() => process.exit(0)); });
