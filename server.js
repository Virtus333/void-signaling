'use strict';

const http = require('node:http');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const WebSocket = require('ws');

const VERSION = '0.7.4';
const PORT = Number(process.env.PORT || 8080);
const INVITE_TTL_MS = 10 * 60 * 1000;
const MAX_CONNECTIONS_PER_IP = 8;
const MIN_ROOM_SIZE = 2;
const MAX_ROOM_SIZE = 6; // Mesh: jedes Mitglied hält N-1 Verbindungen
// Relay-Gruppen (Ende-zu-Ende verschlüsselt): der Server leitet nur Chiffretext weiter und kennt den Schlüssel nicht.
const MAX_RELAY_SIZE = Math.min(1000, Math.max(7, Number(process.env.VOID_RELAY_MAX || 200)));
const MAX_RELAY_ROOMS = 2000;
// Codewörter (Türsteher): VOID_WORDS="mein geheimer satz=6;anderer satz=4" (Zahl = max. Gruppengröße, optional)
const WORDS = new Map();
for (const part of String(process.env.VOID_WORDS || '').split(';')) {
  const i = part.lastIndexOf('=');
  const word = (i > 0 ? part.slice(0, i) : part).trim().toLowerCase().replace(/\s+/g, ' ');
  if (!word) continue;
  const n = i > 0 ? Number(part.slice(i + 1)) : NaN;
  WORDS.set(word, Number.isFinite(n) ? Math.min(MAX_ROOM_SIZE, Math.max(MIN_ROOM_SIZE, Math.floor(n))) : MAX_ROOM_SIZE);
}
const failures = new Map(); // ip -> { n, until }
const globalFails = { n: 0, start: Date.now(), until: 0 }; // Notbremse, falls die IP-Erkennung umgangen wird
const downloads = { n: 0, last: null }; // nur im Arbeitsspeicher, geht bei Neustart verloren (Render-Logs behalten die Zeilen)
const startedAt = new Date().toISOString();
const rooms = new Map(); // code -> { members: Map(id -> ws), max, expiresAt }
const dissolvedRooms = new Set(); // aufgelöste Gruppen-Codes; nicht wieder anlegbar (nur bis zum Neustart)
const socketMeta = new WeakMap();
const ipCounts = new Map();

// Beitritt zu einem Codewort-Raum. Ist er voll, werden stumme (tote) Verbindungen, z. B. nach beendeter App,
// angepingt und nach 1,5 s entfernt, bevor der Beitritt abgelehnt wird.
function enterWordRoom(ws, meta, code, max, prev, retried) {
  if (ws.readyState !== WebSocket.OPEN) return;
  let room = rooms.get(code);
  if (!room) { room = { members: new Map(), max, expiresAt: Infinity, word: true }; rooms.set(code, room); }
  if (prev && room.members.has(prev)) evictMember(room, prev);
  if (room.members.size >= room.max) {
    if (retried) return send(ws, { type: 'error', message: 'Die Gruppe ist bereits voll.' });
    for (const m of room.members.values()) {
      const mm = socketMeta.get(m);
      if (mm) mm.isAlive = false;
      try { m.ping(); } catch {}
    }
    setTimeout(() => {
      for (const m of [...room.members.values()]) {
        const mm = socketMeta.get(m);
        if (mm && !mm.isAlive) m.terminate();
      }
      setTimeout(() => enterWordRoom(ws, meta, code, max, prev, true), 200); // warten, bis die Schließ-Ereignisse verarbeitet sind
    }, 1500);
    return;
  }
  const id = makeId();
  const existing = Array.from(room.members.keys());
  room.members.set(id, ws);
  meta.code = code;
  meta.id = id;
  send(ws, { type: 'joined', selfId: id, peers: existing, max: room.max });
  for (const other of room.members.values()) {
    if (other !== ws) send(other, { type: 'peer_joined', id });
  }
}

// CSP: Skripte nur per Hash (kein fremder Code), Verbindungen nur zum Server selbst.
function cspFor(html) {
  const h = t => "'sha256-" + crypto.createHash('sha256').update(t).digest('base64') + "'";
  const scripts = [...html.matchAll(/<script(?:\s[^>]*)?>([\s\S]*?)<\/script>/gi)].map(m => h(m[1])).join(' ');
  return "default-src 'none'; script-src " + scripts + "; style-src 'unsafe-inline'; img-src 'self' blob:; media-src blob:; " +
    "connect-src 'self' wss:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
}

const server = http.createServer((req, res) => {
  if (req.url === '/health') {
    res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    return res.end(JSON.stringify({ service: 'VOID signaling', version: VERSION, status: 'ok', persistentStorage: false }));
  }
  const route = (req.url || '/').split('?')[0];
  if (route === '/download') {
    const apk = path.join(__dirname, 'public', 'VOID.apk');
    if (fs.existsSync(apk)) {
      res.writeHead(200, {
        'content-type': 'application/vnd.android.package-archive',
        'content-disposition': 'attachment; filename="VOID.apk"',
        'content-length': fs.statSync(apk).size,
        'x-content-type-options': 'nosniff'
      });
      res.on('finish', () => { downloads.n++; downloads.last = new Date().toISOString(); console.log('APK-Download abgeschlossen (seit Start: ' + downloads.n + ')'); });
      return fs.createReadStream(apk).on('error', () => res.destroy()).pipe(res);
    }
    const link = process.env.VOID_APK_URL || '';
    if (/^https:\/\//.test(link)) {
      downloads.n++; downloads.last = new Date().toISOString();
      console.log('APK-Link geöffnet (seit Start: ' + downloads.n + ')');
      res.writeHead(302, { location: link });
      return res.end();
    }
    res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
    return res.end('Keine APK hinterlegt.');
  }
  if (route === '/stats') {
    const key = process.env.VOID_STATS_KEY || '';
    const given = new URL(req.url, 'http://x').searchParams.get('key') || '';
    const ok = key && given.length === key.length && crypto.timingSafeEqual(Buffer.from(given), Buffer.from(key));
    if (!ok) { res.writeHead(404, { 'content-type': 'text/plain' }); return res.end('Not found'); }
    res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    return res.end(JSON.stringify({ apkDownloads: downloads.n, last: downloads.last, since: startedAt }));
  }
  const files = { '/': ['index.html', 'text/html; charset=utf-8'], '/index.html': ['index.html', 'text/html; charset=utf-8'], '/icon.png': ['icon.png', 'image/png'] };
  const hit = files[(req.url || '/').split('?')[0]];
  if (hit) {
    return fs.readFile(path.join(__dirname, 'public', hit[0]), (err, data) => {
      if (err) { res.writeHead(404, { 'content-type': 'text/plain' }); return res.end('Not found'); }
      const headers = {
        'content-type': hit[1], 'cache-control': 'no-cache', 'x-content-type-options': 'nosniff',
        'referrer-policy': 'no-referrer', 'x-frame-options': 'DENY',
        'permissions-policy': 'camera=(self), microphone=(self), geolocation=()'
      };
      if (hit[0] === 'index.html') headers['content-security-policy'] = cspFor(data.toString('utf8'));
      res.writeHead(200, headers);
      res.end(data);
    });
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
  } while (rooms.has(code));
  return code;
}

function makeId() {
  return crypto.randomBytes(4).toString('hex');
}

function leaveRoom(ws) {
  const meta = socketMeta.get(ws);
  if (!meta || !meta.code) return;
  const room = rooms.get(meta.code);
  if (room) {
    room.members.delete(meta.id);
    if (room.members.size > 0 && !room.word && !room.relay) room.expiresAt = Date.now() + INVITE_TTL_MS; // Wiederbeitritt nach Verbindungsabbruch
    for (const other of room.members.values()) send(other, { type: 'peer_left', id: meta.id, explicit: !!meta.explicitLeave });
    if (room.members.size === 0) rooms.delete(meta.code);
  }
  meta.code = null;
  meta.id = null;
}

// Eigener alter Eintrag (z. B. toter Socket nach Hintergrund) wird beim Wiederbeitritt ersetzt.
function evictMember(room, id) {
  const old = room.members.get(id);
  room.members.delete(id);
  const oldMeta = old && socketMeta.get(old);
  if (oldMeta) { oldMeta.code = null; oldMeta.id = null; }
  for (const other of room.members.values()) send(other, { type: 'peer_left', id });
  if (old) old.close(1000, 'replaced');
}

function removeSocket(ws) {
  const meta = socketMeta.get(ws);
  if (!meta) return;
  if (meta.ip) {
    const count = (ipCounts.get(meta.ip) || 1) - 1;
    if (count <= 0) ipCounts.delete(meta.ip); else ipCounts.set(meta.ip, count);
  }
  leaveRoom(ws);
  socketMeta.delete(ws);
}

wss.on('connection', (ws, req) => {
  // Render sitzt hinter Cloudflare: cf-connecting-ip wird dort gesetzt und lässt sich vom Client nicht fälschen.
  const cf = String(req.headers['cf-connecting-ip'] || '').trim();
  const fwd = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  const ip = cf || fwd || req.socket.remoteAddress || 'unknown';
  const count = ipCounts.get(ip) || 0;
  if (count >= MAX_CONNECTIONS_PER_IP) {
    send(ws, { type: 'error', message: 'Zu viele gleichzeitige Verbindungen von dieser IP.' });
    return ws.close(1008, 'rate limit');
  }
  ipCounts.set(ip, count + 1);
  socketMeta.set(ws, { ip, code: null, id: null, isAlive: true });

  ws.on('pong', () => {
    const meta = socketMeta.get(ws);
    if (meta) meta.isAlive = true;
  });

  ws.on('message', raw => {
    // Flut-Schutz: höchstens 400 Nachrichten pro 10 s und Verbindung
    const m0 = socketMeta.get(ws);
    const t0 = Date.now();
    if (m0) {
      if (t0 - (m0.winStart || 0) > 10000) { m0.winStart = t0; m0.cnt = 0; }
      if (++m0.cnt > 400) return ws.close(1008, 'rate limit');
    }
    let msg;
    try { msg = JSON.parse(raw.toString()); } catch { return send(ws, { type: 'error', message: 'Ungültiges Datenformat.' }); }
    const meta = socketMeta.get(ws);
    if (!meta) return;

    if (msg.type === 'create_invite') {
      if (meta.code) return send(ws, { type: 'error', message: 'Diese Verbindung ist bereits in einer Gruppe.' });
      const requested = Math.floor(Number(msg.max) || MIN_ROOM_SIZE);
      const max = Math.min(MAX_ROOM_SIZE, Math.max(MIN_ROOM_SIZE, requested));
      const code = makeCode();
      const id = makeId();
      rooms.set(code, { members: new Map([[id, ws]]), max, expiresAt: Date.now() + INVITE_TTL_MS });
      meta.code = code;
      meta.id = id;
      send(ws, { type: 'invite_created', code, expiresInSeconds: INVITE_TTL_MS / 1000, selfId: id, max });
      return;
    }

    if (msg.type === 'join_invite') {
      if (meta.code) return send(ws, { type: 'error', message: 'Diese Verbindung ist bereits in einer Gruppe.' });
      const code = String(msg.code || '').toUpperCase();
      const room = rooms.get(code);
      const prev = String(msg.prev || '');
      const isRejoin = !!(room && prev && room.members.has(prev));
      if (!/^[A-HJ-NP-Z2-9]{8}$/.test(code) || !room || (room.expiresAt < Date.now() && !isRejoin)) {
        return send(ws, { type: 'error', message: 'Einladung ungültig oder abgelaufen.' });
      }
      if (isRejoin) evictMember(room, prev);
      if (room.members.size >= room.max) return send(ws, { type: 'error', message: 'Die Gruppe ist bereits voll.' });
      const id = makeId();
      const existing = Array.from(room.members.keys());
      room.members.set(id, ws);
      meta.code = code;
      meta.id = id;
      send(ws, { type: 'joined', selfId: id, peers: existing, max: room.max });
      for (const other of room.members.values()) {
        if (other !== ws) send(other, { type: 'peer_joined', id });
      }
      return;
    }

    if (msg.type === 'join_word') {
      if (meta.code) return send(ws, { type: 'error', message: 'Diese Verbindung ist bereits in einer Gruppe.' });
      const f = failures.get(meta.ip);
      if (globalFails.until > Date.now()) return send(ws, { type: 'error', message: 'Zu viele Versuche. Bitte später erneut versuchen.' });
      if (f && f.until > Date.now()) return send(ws, { type: 'error', message: 'Zu viele Versuche. Bitte später erneut versuchen.' });
      const word = String(msg.word || '').trim().toLowerCase().replace(/\s+/g, ' ');
      const max = WORDS.get(word);
      if (max === undefined) {
        const n = ((f && f.n) || 0) + 1;
        failures.set(meta.ip, { n, until: n >= 5 ? Date.now() + 10 * 60 * 1000 : 0 });
        if (Date.now() - globalFails.start > 600000) { globalFails.start = Date.now(); globalFails.n = 0; }
        if (++globalFails.n >= 100) { globalFails.until = Date.now() + 10 * 60 * 1000; globalFails.n = 0; }
        return send(ws, { type: 'error', message: 'Ungültig.' });
      }
      failures.delete(meta.ip);
      const code = 'w_' + crypto.createHash('sha256').update(word).digest('hex').slice(0, 16);
      enterWordRoom(ws, meta, code, max, String(msg.prev || ''), false);
      return;
    }

    if (msg.type === 'join_relay') {
      if (meta.code) return send(ws, { type: 'error', message: 'Diese Verbindung ist bereits in einer Gruppe.' });
      const code = String(msg.code || '').toUpperCase();
      if (!/^[A-HJ-NP-Z2-9]{8}$/.test(code)) return send(ws, { type: 'error', message: 'Einladung ungültig.' });
      if (dissolvedRooms.has(code)) return send(ws, { type: 'error', message: 'Diese Gruppe existiert nicht mehr.' });
      let room = rooms.get(code);
      if (room && !room.relay) return send(ws, { type: 'error', message: 'Einladung ungültig.' });
      if (!room) {
        // Der Code stammt vom Gründer-Gerät; der Raum wird bei Bedarf (auch nach einem Serverneustart) neu angelegt.
        if (rooms.size >= MAX_RELAY_ROOMS) return send(ws, { type: 'error', message: 'Server ausgelastet. Bitte später erneut versuchen.' });
        room = { members: new Map(), max: MAX_RELAY_SIZE, expiresAt: Infinity, relay: true };
        rooms.set(code, room);
      }
      const prev = String(msg.prev || '');
      if (prev && room.members.has(prev)) evictMember(room, prev);
      if (room.members.size >= room.max) return send(ws, { type: 'error', message: 'Die Gruppe ist bereits voll.' });
      const id = makeId();
      if (!room.founderId || (prev && prev === room.founderId)) room.founderId = id; // erster Beitritt bzw. Gründer nach Wiederverbindung
      const existing = Array.from(room.members.keys());
      room.members.set(id, ws);
      meta.code = code;
      meta.id = id;
      send(ws, { type: 'joined', selfId: id, peers: existing, max: room.max, relay: true });
      for (const other of room.members.values()) {
        if (other !== ws) send(other, { type: 'peer_joined', id });
      }
      return;
    }

    if (msg.type === 'leave_relay') {
      const room = meta.code && rooms.get(meta.code);
      if (!room || !room.relay) return;
      if (meta.id === room.founderId) return send(ws, { type: 'error', message: 'Der Gründer kann die Gruppe nur auflösen.' });
      meta.explicitLeave = true; // bewusster Austritt: Gründer-Gerät erneuert daraufhin den Schlüssel
      leaveRoom(ws);
      return;
    }

    if (msg.type === 'close_relay') {
      const room = meta.code && rooms.get(meta.code);
      if (!room || !room.relay) return send(ws, { type: 'error', message: 'Keiner Relay-Gruppe zugeordnet.' });
      if (meta.id !== room.founderId) return send(ws, { type: 'error', message: 'Nur der Gründer kann die Gruppe auflösen.' });
      dissolvedRooms.add(meta.code);
      rooms.delete(meta.code);
      for (const m of room.members.values()) {
        const mm = socketMeta.get(m);
        if (mm) { mm.code = null; mm.id = null; }
        send(m, { type: 'group_dissolved' });
        if (m !== ws) m.close(1000, 'dissolved');
      }
      return;
    }

    if (msg.type === 'relay') {
      const room = meta.code && rooms.get(meta.code);
      if (!room || !room.relay) return send(ws, { type: 'error', message: 'Keiner Relay-Gruppe zugeordnet.' });
      if (Buffer.byteLength(raw) > 48000) return send(ws, { type: 'error', message: 'Nachricht zu groß.' });
      const d = typeof msg.d === 'string' ? msg.d : '';
      if (!d || d.length > 48000) return;
      const out = JSON.stringify({ type: 'relay', from: meta.id, d });
      if (msg.to) {
        const target = room.members.get(String(msg.to));
        if (target && target !== ws && target.readyState === WebSocket.OPEN && target.bufferedAmount <= 8 * 1024 * 1024) {
          target.send(out);
        }
        return;
      }
      for (const other of room.members.values()) {
        if (other === ws || other.readyState !== WebSocket.OPEN) continue;
        if (other.bufferedAmount > 8 * 1024 * 1024) continue; // sehr langsame Empfänger nicht den Server füllen lassen
        other.send(out);
      }
      return;
    }

    if (['signal_offer', 'signal_answer', 'signal_ice'].includes(msg.type)) {
      const room = meta.code && rooms.get(meta.code);
      if (!room) return send(ws, { type: 'error', message: 'Keiner Gruppe zugeordnet.' });
      if (Buffer.byteLength(raw) > 48000) return send(ws, { type: 'error', message: 'Signalisierungsnachricht zu groß.' });
      if (!msg.payload || typeof msg.payload !== 'object' || Array.isArray(msg.payload)) {
        return send(ws, { type: 'error', message: 'Ungültige Signalisierungsdaten.' });
      }
      if (typeof msg.to !== 'string' || !msg.to || msg.to.length > 32) return;
      const target = room.members.get(msg.to);
      if (!target || target === ws) return;
      send(target, { type: msg.type, from: meta.id, payload: msg.payload });
      return;
    }

    send(ws, { type: 'error', message: 'Unbekannter Nachrichtentyp.' });
  });

  ws.on('close', () => removeSocket(ws));
  ws.on('error', () => removeSocket(ws));
});

const cleanup = setInterval(() => {
  const now = Date.now();
  for (const [code, room] of rooms) {
    // Abgelaufene Einladung ohne weitere Mitglieder: Raum verwerfen.
    if (room.expiresAt <= now && room.members.size < MIN_ROOM_SIZE) {
      for (const ws of room.members.values()) {
        send(ws, { type: 'invite_expired' });
        const meta = socketMeta.get(ws);
        if (meta) { meta.code = null; meta.id = null; }
      }
      rooms.delete(code);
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
  console.log(`VOID ephemeral signaling ${VERSION} listening on ${PORT}`);
});
process.on('SIGTERM', () => { clearInterval(cleanup); wss.close(); server.close(() => process.exit(0)); });
