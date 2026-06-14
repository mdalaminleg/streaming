// functions/api/[[route]].js
const JWT_SECRET = 'streamifyfifa_super_secret_key_change_in_production';
const JWT_EXPIRY_MS = 30 * 24 * 60 * 60 * 1000;

// ---------- crypto utils ----------
async function sha256(message) {
  const encoder = new TextEncoder();
  const data = encoder.encode(message);
  const hash = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(hash)).map(b => b.toString(16).padStart(2, '0')).join('');
}

async function signToken(payload) {
  payload.exp = Date.now() + JWT_EXPIRY_MS;
  const encoder = new TextEncoder();
  const toSign = JSON.stringify(payload);
  const key = await crypto.subtle.importKey('raw', encoder.encode(JWT_SECRET), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const signature = await crypto.subtle.sign('HMAC', key, encoder.encode(toSign));
  const sigB64 = btoa(String.fromCharCode(...new Uint8Array(signature)));
  return `${btoa(toSign)}.${sigB64}`;
}

async function verifyToken(token) {
  try {
    const [payloadB64, sigB64] = token.split('.');
    const payloadStr = atob(payloadB64);
    const payload = JSON.parse(payloadStr);
    if (payload.exp < Date.now()) return null;
    const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(JWT_SECRET), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
    const sigBin = Uint8Array.from(atob(sigB64), c => c.charCodeAt(0));
    const valid = await crypto.subtle.verify('HMAC', key, sigBin, new TextEncoder().encode(payloadStr));
    return valid ? payload : null;
  } catch { return null; }
}

async function getUser(request, db) {
  const auth = request.headers.get('Authorization');
  if (!auth || !auth.startsWith('Bearer ')) return null;
  const token = auth.slice(7);
  const payload = await verifyToken(token);
  if (!payload) return null;
  const user = await db.prepare('SELECT id, email, name, role, is_banned, premium_requested FROM users WHERE id = ?').bind(payload.id).first();
  return user;
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json',
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET,POST,PUT,DELETE,OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type,Authorization'
    }
  });
}
function err(msg, status = 400) { return json({ error: msg }, status); }

// ---------- stream token generation (user never sees real URL) ----------
function generateStreamToken(streamId, userId) {
  const payload = {
    stream_id: streamId,
    user_id: userId,
    exp: Math.floor(Date.now() / 1000) + (2 * 60 * 60)
  };
  return btoa(JSON.stringify(payload));
}

function verifyStreamToken(token) {
  try {
    const payload = JSON.parse(atob(token));
    if (payload.exp < Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch { return null; }
}

// ---------- database initialization ----------
async function ensureTables(db) {
  await db.prepare(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    email TEXT UNIQUE,
    name TEXT,
    password_hash TEXT,
    role TEXT DEFAULT 'free',
    is_banned INTEGER DEFAULT 0,
    premium_requested INTEGER DEFAULT 0,
    created_at INTEGER
  )`).run();

  await db.prepare(`CREATE TABLE IF NOT EXISTS groups (
    id INTEGER PRIMARY KEY,
    group_name TEXT,
    team1 TEXT, team2 TEXT, team3 TEXT, team4 TEXT
  )`).run();

  await db.prepare(`CREATE TABLE IF NOT EXISTS matches (
    id INTEGER PRIMARY KEY,
    match_number INTEGER,
    stage TEXT,
    group_name TEXT,
    team1 TEXT, team2 TEXT,
    team1_flag TEXT, team2_flag TEXT,
    stadium TEXT, location TEXT,
    match_date TEXT, match_time TEXT,
    status TEXT DEFAULT 'upcoming',
    score_team1 INTEGER DEFAULT 0,
    score_team2 INTEGER DEFAULT 0,
    created_at INTEGER
  )`).run();

  await db.prepare(`CREATE TABLE IF NOT EXISTS streams (
    id INTEGER PRIMARY KEY,
    match_id INTEGER,
    url TEXT,
    title TEXT,
    quality TEXT,
    language TEXT,
    source_name TEXT,
    is_free INTEGER DEFAULT 0,
    is_active INTEGER DEFAULT 1,
    view_count INTEGER DEFAULT 0,
    report_count INTEGER DEFAULT 0,
    created_at INTEGER,
    FOREIGN KEY (match_id) REFERENCES matches(id)
  )`).run();

  await db.prepare(`CREATE TABLE IF NOT EXISTS favorites (
    id INTEGER PRIMARY KEY,
    user_id INTEGER,
    stream_id INTEGER,
    created_at INTEGER,
    UNIQUE(user_id, stream_id)
  )`).run();

  await db.prepare(`CREATE TABLE IF NOT EXISTS premium_requests (
    id INTEGER PRIMARY KEY,
    user_id INTEGER,
    message TEXT,
    status TEXT DEFAULT 'pending',
    reviewed_by INTEGER,
    created_at INTEGER,
    reviewed_at INTEGER
  )`).run();

  await db.prepare(`CREATE TABLE IF NOT EXISTS server_controls (
    id INTEGER PRIMARY KEY,
    setting_key TEXT UNIQUE,
    setting_value TEXT,
    updated_at INTEGER,
    updated_by INTEGER
  )`).run();

  await db.prepare(`CREATE TABLE IF NOT EXISTS stream_status (
    stream_id INTEGER PRIMARY KEY,
    is_active INTEGER DEFAULT 1,
    paused_by INTEGER,
    paused_at INTEGER,
    resume_at INTEGER
  )`).run();

  await db.prepare('CREATE INDEX IF NOT EXISTS idx_matches_date ON matches(match_date)').run();
  await db.prepare('CREATE INDEX IF NOT EXISTS idx_streams_match ON streams(match_id)').run();

  const now = Math.floor(Date.now() / 1000);
  const defaultSettings = [
    ['global_stream_status', 'active'],
    ['auto_pause_start', '02:00'],
    ['auto_pause_end', '06:00'],
    ['auto_pause_enabled', '0'],
    ['max_concurrent_streams', '50'],
    ['emergency_mode', '0'],
    ['allowed_geo_regions', 'all']
  ];
  for (const [key, value] of defaultSettings) {
    await db.prepare(`INSERT OR IGNORE INTO server_controls (setting_key, setting_value, updated_at) VALUES (?, ?, ?)`).bind(key, value, now).run();
  }

  const adminPass = await sha256('admin123');
  await db.prepare(`INSERT OR IGNORE INTO users (email, name, password_hash, role, created_at)
    VALUES ('admin@streamifyfifa.com', 'Administrator', ?, 'admin', ?)`).bind(adminPass, now).run();

  const groups = [
    ['A', 'Mexico', 'South Korea', 'South Africa', 'Czechia'],
    ['B', 'Canada', 'Switzerland', 'Qatar', 'Bosnia and Herzegovina'],
    ['C', 'Brazil', 'Morocco', 'Scotland', 'Haiti'],
    ['D', 'USA', 'Australia', 'Paraguay', 'Turkey'],
    ['E', 'Germany', 'Ecuador', 'Ivory Coast', 'Curacao'],
    ['F', 'Netherlands', 'Japan', 'Tunisia', 'Sweden'],
    ['G', 'Belgium', 'Iran', 'Egypt', 'New Zealand'],
    ['H', 'Spain', 'Uruguay', 'Saudi Arabia', 'Cape Verde'],
    ['I', 'France', 'Senegal', 'Norway', 'Iraq'],
    ['J', 'Argentina', 'Austria', 'Algeria', 'Jordan'],
    ['K', 'Portugal', 'Colombia', 'Uzbekistan', 'DR Congo'],
    ['L', 'England', 'Croatia', 'Panama', 'Ghana']
  ];
  for (const g of groups) {
    await db.prepare(`INSERT OR IGNORE INTO groups (group_name, team1, team2, team3, team4) VALUES (?, ?, ?, ?, ?)`)
      .bind(g[0], g[1], g[2], g[3], g[4]).run();
  }

  const sampleMatches = [
    [1, 'group_stage', 'A', 'Mexico', 'South Africa', '🇲🇽', '🇿🇦', 'Estadio Azteca', 'Mexico City', '2026-06-12', '01:00'],
    [2, 'group_stage', 'A', 'South Korea', 'Czechia', '🇰🇷', '🇨🇿', 'Estadio Akron', 'Guadalajara', '2026-06-12', '08:00']
  ];
  for (const m of sampleMatches) {
    await db.prepare(`INSERT OR IGNORE INTO matches (match_number, stage, group_name, team1, team2, team1_flag, team2_flag, stadium, location, match_date, match_time, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`).bind(m[0], m[1], m[2], m[3], m[4], m[5], m[6], m[7], m[8], m[9], m[10], now).run();
  }
}

// ---------- API handlers ----------
async function handleAuth(method, path, body, db) {
  if (method === 'POST' && path === '/auth/register') {
    const { email, name, password } = body;
    if (!email || !name || !password) return err('Missing fields');
    if (password.length < 6) return err('Password must be at least 6 characters');
    const existing = await db.prepare('SELECT id FROM users WHERE email = ?').bind(email).first();
    if (existing) return err('Email already exists', 400);
    const hash = await sha256(password);
    const now = Math.floor(Date.now() / 1000);
    await db.prepare('INSERT INTO users (email, name, password_hash, role, created_at) VALUES (?, ?, ?, "free", ?)')
      .bind(email, name, hash, now).run();
    return json({ message: 'Account created. Please login.' }, 201);
  }

  if (method === 'POST' && path === '/auth/login') {
    const { email, password } = body;
    const user = await db.prepare('SELECT id, email, name, role, password_hash, is_banned FROM users WHERE email = ?').bind(email).first();
    if (!user) return err('Invalid credentials', 401);
    if (user.is_banned) return err('Account banned', 403);
    const hash = await sha256(password);
    if (hash !== user.password_hash) return err('Invalid credentials', 401);
    const token = await signToken({ id: user.id, email: user.email, role: user.role });
    return json({ token, user: { id: user.id, email: user.email, name: user.name, role: user.role } });
  }
  return null;
}

async function handleMatches(method, path, body, db) {
  if (method === 'GET' && path === '/matches') {
    const matches = await db.prepare('SELECT * FROM matches ORDER BY match_date, match_time').all();
    return json({ matches: matches.results });
  }
  if (method === 'GET' && path === '/matches/today') {
    const today = new Date().toISOString().split('T')[0];
    const matches = await db.prepare('SELECT * FROM matches WHERE match_date = ? ORDER BY match_time').bind(today).all();
    return json({ matches: matches.results });
  }
  if (method === 'GET' && path.match(/^\/matches\/(\d+)$/)) {
    const id = parseInt(path.split('/').pop());
    const match = await db.prepare('SELECT * FROM matches WHERE id = ?').bind(id).first();
    if (!match) return err('Not found', 404);
    const streams = await db.prepare('SELECT id, title, quality, language, source_name, is_free FROM streams WHERE match_id = ? AND is_active = 1').bind(id).all();
    return json({ match, streams: streams.results });
  }
  if (method === 'GET' && path === '/groups') {
    const groups = await db.prepare('SELECT * FROM groups ORDER BY group_name').all();
    return json({ groups: groups.results });
  }
  return null;
}

async function handleStreams(method, path, body, db, user, request) {
  const globalStatus = await db.prepare("SELECT setting_value FROM server_controls WHERE setting_key = 'global_stream_status'").first();
  const emergencyMode = await db.prepare("SELECT setting_value FROM server_controls WHERE setting_key = 'emergency_mode'").first();
  const isPaused = globalStatus?.setting_value === 'paused';
  const isEmergency = emergencyMode?.setting_value === '1';

  if (method === 'GET' && path === '/streams/free') {
    if (isPaused || isEmergency) return json({ streams: [], message: 'Streams temporarily unavailable', is_paused: true });
    const streams = await db.prepare(`SELECT s.*, m.team1, m.team2, m.match_date, m.match_time FROM streams s JOIN matches m ON s.match_id = m.id WHERE s.is_free = 1 AND s.is_active = 1 ORDER BY m.match_date, m.match_time`).all();
    return json({ streams: streams.results });
  }

  if (!user || user.is_banned) return err('Unauthorized', 401);

  if (method === 'GET' && path === '/streams/premium') {
    if (user.role !== 'premium' && user.role !== 'admin') return err('Premium subscription required', 403);
    if (isPaused || isEmergency) return json({ streams: [], message: 'Premium streams temporarily paused' });
    const streams = await db.prepare(`SELECT s.*, m.team1, m.team2, m.match_date, m.match_time FROM streams s JOIN matches m ON s.match_id = m.id WHERE s.is_active = 1 ORDER BY m.match_date, m.match_time`).all();
    return json({ streams: streams.results });
  }

  if (method === 'POST' && path === '/favorites') {
    const { stream_id } = body;
    const existing = await db.prepare('SELECT id FROM favorites WHERE user_id = ? AND stream_id = ?').bind(user.id, stream_id).first();
    if (existing) {
      await db.prepare('DELETE FROM favorites WHERE user_id = ? AND stream_id = ?').bind(user.id, stream_id).run();
      return json({ favorited: false });
    } else {
      await db.prepare('INSERT INTO favorites (user_id, stream_id, created_at) VALUES (?, ?, ?)').bind(user.id, stream_id, Math.floor(Date.now() / 1000)).run();
      return json({ favorited: true });
    }
  }

  if (method === 'GET' && path === '/favorites') {
    const favorites = await db.prepare(`SELECT f.*, s.title, s.quality, s.source_name, m.team1, m.team2 FROM favorites f JOIN streams s ON f.stream_id = s.id JOIN matches m ON s.match_id = m.id WHERE f.user_id = ?`).bind(user.id).all();
    return json({ favorites: favorites.results });
  }

  if (method === 'POST' && path === '/premium/request') {
    const { message } = body;
    const existing = await db.prepare('SELECT id FROM premium_requests WHERE user_id = ? AND status = "pending"').bind(user.id).first();
    if (existing) return err('You already have a pending request', 400);
    await db.prepare('INSERT INTO premium_requests (user_id, message, status, created_at) VALUES (?, ?, "pending", ?)')
      .bind(user.id, message || 'No message provided', Math.floor(Date.now() / 1000)).run();
    await db.prepare('UPDATE users SET premium_requested = 1 WHERE id = ?').bind(user.id).run();
    return json({ success: true });
  }

  if (method === 'GET' && path === '/premium/status') {
    const request = await db.prepare('SELECT status FROM premium_requests WHERE user_id = ? ORDER BY created_at DESC LIMIT 1').bind(user.id).first();
    return json({ status: request?.status || 'none' });
  }

  return null;
}

// ---------- PROXY ENDPOINTS (User never sees real m3u8) ----------
async function handleProxy(method, path, body, db, request) {
  if (method === 'GET' && path.match(/^\/stream\/(\d+)\/play$/)) {
    const streamId = parseInt(path.split('/')[2]);
    const user = await getUser(request, db);
    if (!user) return err('Please login to watch', 401);
    
    const stream = await db.prepare(`SELECT s.*, m.team1, m.team2 FROM streams s JOIN matches m ON s.match_id = m.id WHERE s.id = ? AND s.is_active = 1`).bind(streamId).first();
    if (!stream) return err('Stream not found', 404);
    if (stream.is_free === 0 && user.role !== 'premium' && user.role !== 'admin') return err('Premium subscription required', 403);
    
    const globalStatus = await db.prepare("SELECT setting_value FROM server_controls WHERE setting_key = 'global_stream_status'").first();
    if (globalStatus?.setting_value === 'paused') return err('Streams temporarily paused', 503);
    
    const token = generateStreamToken(streamId, user.id);
    await db.prepare('UPDATE streams SET view_count = view_count + 1 WHERE id = ?').bind(streamId).run();
    
    return json({
      success: true,
      stream: { id: stream.id, title: stream.title, quality: stream.quality, source: stream.source_name, team1: stream.team1, team2: stream.team2 },
      proxy_url: `/api/proxy/stream.m3u8?token=${token}`,
      expires_in: "2 hours"
    });
  }

  if (method === 'GET' && path === '/proxy/stream.m3u8') {
    const urlParams = new URL(request.url).searchParams;
    const token = urlParams.get('token');
    if (!token) return err('Invalid request', 403);
    const payload = verifyStreamToken(token);
    if (!payload) return err('Stream link expired', 403);
    
    const stream = await db.prepare('SELECT url, source_name FROM streams WHERE id = ? AND is_active = 1').bind(payload.stream_id).first();
    if (!stream) return err('Stream not available', 404);
    
    try {
      const response = await fetch(stream.url, {
        headers: { 'User-Agent': 'Mozilla/5.0', 'Referer': 'https://www.beinsports.com/' }
      });
      if (!response.ok) throw new Error();
      let m3u8Content = await response.text();
      const segmentUrls = m3u8Content.match(/https?:\/\/[^\s]+\.(ts|m3u8)/g) || [];
      for (const segUrl of segmentUrls) {
        const encodedUrl = btoa(segUrl);
        m3u8Content = m3u8Content.replace(segUrl, `/api/proxy/segment?url=${encodedUrl}&token=${token}`);
      }
      return new Response(m3u8Content, {
        headers: { 'Content-Type': 'application/vnd.apple.mpegurl', 'Cache-Control': 'no-cache', 'Access-Control-Allow-Origin': '*' }
      });
    } catch (error) {
      return err('Stream temporarily unavailable', 503);
    }
  }

  if (method === 'GET' && path === '/proxy/segment') {
    const urlParams = new URL(request.url).searchParams;
    const token = urlParams.get('token');
    const encodedUrl = urlParams.get('url');
    if (!token || !encodedUrl) return err('Invalid request', 403);
    const payload = verifyStreamToken(token);
    if (!payload) return err('Session expired', 403);
    const realUrl = atob(encodedUrl);
    try {
      const response = await fetch(realUrl, {
        headers: { 'User-Agent': 'Mozilla/5.0', 'Referer': 'https://www.beinsports.com/' }
      });
      const data = await response.arrayBuffer();
      return new Response(data, {
        headers: { 'Content-Type': 'video/mp2t', 'Cache-Control': 'public, max-age=3600', 'Access-Control-Allow-Origin': '*' }
      });
    } catch { return new Response(null, { status: 404 }); }
  }
  return null;
}

async function handleAdmin(method, path, body, db, user) {
  if (!user || user.role !== 'admin') return err('Forbidden', 403);

  if (method === 'GET' && path === '/admin/users') {
    const users = await db.prepare('SELECT id, email, name, role, is_banned, premium_requested, created_at FROM users ORDER BY created_at DESC').all();
    return json({ users: users.results });
  }
  if (method === 'PUT' && path.match(/^\/admin\/user\/(\d+)\/role$/)) {
    const userId = parseInt(path.split('/')[3]);
    const { role } = body;
    if (role !== 'free' && role !== 'premium') return err('Invalid role');
    const targetUser = await db.prepare('SELECT role FROM users WHERE id = ?').bind(userId).first();
    if (targetUser?.role === 'admin') return err('Cannot modify admin', 403);
    await db.prepare('UPDATE users SET role = ? WHERE id = ?').bind(role, userId).run();
    return json({ success: true });
  }
  if (method === 'POST' && path.match(/^\/admin\/user\/(\d+)\/ban$/)) {
    const userId = parseInt(path.split('/')[3]);
    const targetUser = await db.prepare('SELECT role FROM users WHERE id = ?').bind(userId).first();
    if (targetUser?.role === 'admin') return err('Cannot ban admin', 403);
    await db.prepare('UPDATE users SET is_banned = 1 WHERE id = ?').bind(userId).run();
    return json({ success: true });
  }
  if (method === 'POST' && path.match(/^\/admin\/user\/(\d+)\/unban$/)) {
    const userId = parseInt(path.split('/')[3]);
    await db.prepare('UPDATE users SET is_banned = 0 WHERE id = ?').bind(userId).run();
    return json({ success: true });
  }
  if (method === 'GET' && path === '/admin/premium-requests') {
    const requests = await db.prepare(`SELECT pr.*, u.name, u.email FROM premium_requests pr JOIN users u ON pr.user_id = u.id WHERE pr.status = 'pending' ORDER BY pr.created_at DESC`).all();
    return json({ requests: requests.results });
  }
  if (method === 'POST' && path.match(/^\/admin\/premium-requests\/(\d+)\/approve$/)) {
    const requestId = parseInt(path.split('/')[4]);
    const request = await db.prepare('SELECT user_id FROM premium_requests WHERE id = ?').bind(requestId).first();
    if (!request) return err('Request not found', 404);
    await db.prepare('UPDATE premium_requests SET status = "approved", reviewed_by = ?, reviewed_at = ? WHERE id = ?')
      .bind(user.id, Math.floor(Date.now() / 1000), requestId).run();
    await db.prepare('UPDATE users SET role = "premium", premium_requested = 0 WHERE id = ?').bind(request.user_id).run();
    return json({ success: true });
  }
  if (method === 'POST' && path === '/admin/streams/bulk') {
    const { streams } = body;
    if (!streams || !Array.isArray(streams)) return err('Invalid streams data');
    const now = Math.floor(Date.now() / 1000);
    for (const s of streams) {
      await db.prepare(`INSERT INTO streams (match_id, url, title, quality, language, source_name, is_free, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
        .bind(s.match_id, s.url, s.title || 'Untitled', s.quality || 'HD', s.language || 'English', s.source_name || 'Unknown', s.is_free ? 1 : 0, now).run();
    }
    return json({ success: true, count: streams.length });
  }
  if (method === 'DELETE' && path.match(/^\/admin\/streams\/(\d+)$/)) {
    const streamId = parseInt(path.split('/')[4]);
    await db.prepare('DELETE FROM streams WHERE id = ?').bind(streamId).run();
    return json({ success: true });
  }
  if (method === 'PUT' && path.match(/^\/admin\/streams\/(\d+)$/)) {
    const streamId = parseInt(path.split('/')[4]);
    const { is_free, is_active } = body;
    if (is_free !== undefined) await db.prepare('UPDATE streams SET is_free = ? WHERE id = ?').bind(is_free ? 1 : 0, streamId).run();
    if (is_active !== undefined) await db.prepare('UPDATE streams SET is_active = ? WHERE id = ?').bind(is_active ? 1 : 0, streamId).run();
    return json({ success: true });
  }
  if (method === 'POST' && path === '/admin/server/pause') {
    await db.prepare("UPDATE server_controls SET setting_value = 'paused', updated_at = ? WHERE setting_key = 'global_stream_status'").bind(Math.floor(Date.now() / 1000)).run();
    return json({ success: true });
  }
  if (method === 'POST' && path === '/admin/server/resume') {
    await db.prepare("UPDATE server_controls SET setting_value = 'active', updated_at = ? WHERE setting_key = 'global_stream_status'").bind(Math.floor(Date.now() / 1000)).run();
    return json({ success: true });
  }
  if (method === 'POST' && path === '/admin/server/emergency') {
    const { enabled } = body;
    await db.prepare("UPDATE server_controls SET setting_value = ?, updated_at = ? WHERE setting_key = 'emergency_mode'").bind(enabled ? '1' : '0', Math.floor(Date.now() / 1000)).run();
    return json({ success: true });
  }
  if (method === 'GET' && path === '/admin/server/status') {
    const settings = await db.prepare('SELECT setting_key, setting_value FROM server_controls').all();
    const status = {};
    for (const s of settings.results) status[s.setting_key] = s.setting_value;
    return json(status);
  }
  if (method === 'GET' && path === '/admin/stats') {
    const userCount = await db.prepare('SELECT COUNT(*) as count FROM users').first();
    const premiumCount = await db.prepare('SELECT COUNT(*) as count FROM users WHERE role = "premium"').first();
    const streamCount = await db.prepare('SELECT COUNT(*) as count FROM streams').first();
    const pendingRequests = await db.prepare('SELECT COUNT(*) as count FROM premium_requests WHERE status = "pending"').first();
    return json({ total_users: userCount?.count || 0, premium_users: premiumCount?.count || 0, total_streams: streamCount?.count || 0, pending_premium_requests: pendingRequests?.count || 0 });
  }
  return err('Not found', 404);
}

// ---------- main handler ----------
export async function onRequest(context) {
  const { request, env } = context;
  const db = env.STREAMIFY_DB;

  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'GET,POST,PUT,DELETE,OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type,Authorization' } });
  }

  const url = new URL(request.url);
  const path = url.pathname.replace(/^\/api/, '');
  const method = request.method;
  let body = {};
  if (method !== 'GET' && method !== 'DELETE') {
    try { body = await request.json(); } catch(e) {}
  }

  if (!globalThis.__tablesReady) {
    await ensureTables(db);
    globalThis.__tablesReady = true;
  }

  // Public routes
  if (path.startsWith('/auth/')) {
    const res = await handleAuth(method, path, body, db);
    if (res) return res;
  }
  if (path.startsWith('/matches') || path === '/groups') {
    const res = await handleMatches(method, path, body, db);
    if (res) return res;
  }
  if (path === '/streams/free') {
    const res = await handleStreams(method, path, body, db, null, request);
    if (res) return res;
  }

  // Proxy routes (protected, user never sees real URLs)
  const proxyRes = await handleProxy(method, path, body, db, request);
  if (proxyRes) return proxyRes;

  // Protected routes
  const user = await getUser(request, db);
  if (!user) return err('Unauthorized', 401);
  if (user.is_banned) return err('Account banned', 403);

  const streamRes = await handleStreams(method, path, body, db, user, request);
  if (streamRes) return streamRes;

  const adminRes = await handleAdmin(method, path, body, db, user);
  if (adminRes) return adminRes;

  return err('Not found', 404);
}
