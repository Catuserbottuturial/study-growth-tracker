const crypto = require('crypto');
const { MongoClient } = require('mongodb');

const COLLECTIONS = ['users','submissions','enrollments','syllabus','syllabus_progress','assignments','assignment_status','examResults','notifications','calendar_events','feedback','teacher_requests','institute_requests','courses','course_items','thanks_cards','announcements','teacher_assignments','admins','syllabus_templates'];

// Readable without logging in
const PUBLIC_READ = ['thanks_cards', 'announcements'];
// Creatable without logging in (registration and request forms)
const PUBLIC_CREATE = ['feedback', 'teacher_requests', 'institute_requests', 'notifications', 'users'];
// Only admins may change these (users may still edit their own profile, see SELF_EDIT_FIELDS)
const ADMIN_ONLY_WRITE = ['users', 'admins', 'teacher_requests', 'institute_requests', 'thanks_cards', 'feedback'];
const SELF_EDIT_FIELDS = ['fullName', 'institute', 'course', 'place', 'subjects', 'autoAccept', 'password', 'lastLogin'];
const SECRET_FIELDS = ['password', 'pwHash', 'salt'];
const SIGNUP_ROLES = ['student', 'teacher'];

const ADMIN_USERNAME = 'admin-capro';
const PRIMARY_ADMIN_ID = 'admin_001';
const SESSION_MS = 8 * 60 * 60 * 1000;

// Login rate limit: failed attempts are counted per username and per client IP
const LIMIT_WINDOW_MS = 15 * 60 * 1000;
const LIMIT_LOCK_MS = 15 * 60 * 1000;
const MAX_FAILS_PER_USER = 5;
const MAX_FAILS_PER_IP = 30;  // higher, so people sharing one network (a school, a cafe) are not locked out together

const respond = (statusCode, body) => ({ statusCode, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
const httpErr = (status, message) => Object.assign(new Error(message), { status });
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
const newId = () => 'i' + Date.now() + crypto.randomBytes(3).toString('hex');

function hashPassword(pw) {
  const salt = crypto.randomBytes(16).toString('hex');
  return { salt, pwHash: crypto.scryptSync(pw, salt, 64).toString('hex') };
}
function checkPassword(pw, salt, pwHash) {
  if (!salt || !pwHash) return false;
  const h = crypto.scryptSync(pw, salt, 64);
  const expected = Buffer.from(pwHash, 'hex');
  return expected.length === h.length && crypto.timingSafeEqual(h, expected);
}
function safeEqual(a, b) {
  return crypto.timingSafeEqual(Buffer.from(sha256(a), 'hex'), Buffer.from(sha256(b), 'hex'));
}
function stripSecrets(doc) {
  if (!doc) return doc;
  const out = { ...doc };
  SECRET_FIELDS.forEach((k) => delete out[k]);
  delete out._id;
  return out;
}
function pick(obj, keys) {
  const out = {};
  keys.forEach((k) => { if (obj[k] !== undefined) out[k] = obj[k]; });
  return out;
}
// Removes fields a client must never set directly; hashes any plain password
function sanitize(col, data) {
  const d = { ...data };
  delete d._id;
  delete d.pwHash;
  delete d.salt;
  if ((col === 'users' || col === 'admins') && typeof d.password === 'string') {
    if (d.password.length < 4) throw httpErr(400, 'Password too short');
    Object.assign(d, hashPassword(d.password));
  }
  delete d.password;
  return d;
}
function bearer(event) {
  const h = event.headers || {};
  const a = h.authorization || h.Authorization || '';
  return a.startsWith('Bearer ') ? a.slice(7) : '';
}
async function loadUser(db, uid, role) {
  if (uid === PRIMARY_ADMIN_ID) {
    return { id: PRIMARY_ADMIN_ID, role: 'admin', fullName: 'Administrator', username: ADMIN_USERNAME };
  }
  if (role === 'admin') {
    const a = await db.collection('admins').findOne({ id: uid, isActive: { $ne: false } });
    return a ? stripSecrets({ ...a, role: 'admin' }) : null;
  }
  const u = await db.collection('users').findOne({ id: uid, isActive: { $ne: false } });
  return u ? stripSecrets(u) : null;
}
async function findSession(db, event) {
  const tok = bearer(event);
  if (!tok) return null;
  const s = await db.collection('sessions').findOne({ id: sha256(tok) });
  if (!s || new Date(s.expires) < new Date()) return null;
  const user = await loadUser(db, s.uid, s.role);
  return user ? { role: user.role, user } : null;
}
// Returns true if this session may change the document, 'self' if it may change only its own profile fields
function writeAccess(col, session, docId) {
  if (!session) return false;
  if (session.role === 'admin') return true;
  if (col === 'users' && docId && docId === session.user.id) return 'self';
  if (ADMIN_ONLY_WRITE.includes(col)) return false;
  return true;
}
async function overflowDocs(uri2, col) {
  if (!uri2) return [];
  const c2 = new MongoClient(uri2, { maxPoolSize: 5 });
  try {
    await c2.connect();
    return await c2.db('studytracker').collection(col).find({}).toArray();
  } catch {
    return [];
  } finally {
    await c2.close().catch(() => {});
  }
}

function clientIp(event) {
  const h = event.headers || {};
  // Set by Netlify from the connection itself; a client cannot forge it
  return h['x-nf-client-connection-ip'] || 'unknown';
}
async function getLimit(db, key) {
  return db.collection('login_attempts').findOne({ id: sha256(key) });
}
async function lockedUntil(db, keys) {
  const now = Date.now();
  let until = 0;
  for (const k of keys) {
    const d = await getLimit(db, k);
    if (d && d.lockedUntil > now) until = Math.max(until, d.lockedUntil);
  }
  return until;
}
async function recordFailure(db, key, limit) {
  const now = Date.now();
  const coll = db.collection('login_attempts');
  const id = sha256(key);
  const d = await coll.findOne({ id });
  const inWindow = d && d.windowStart > now - LIMIT_WINDOW_MS;
  const count = (inWindow ? d.count : 0) + 1;
  const fields = {
    count,
    windowStart: inWindow ? d.windowStart : now,
    lockedUntil: count >= limit ? now + LIMIT_LOCK_MS : 0,
  };
  if (d) await coll.updateOne({ id }, { $set: fields });
  else await coll.insertOne({ id, ...fields });
}
async function clearFailures(db, key) {
  await db.collection('login_attempts').deleteOne({ id: sha256(key) });
}

// Wraps the login attempt: blocks locked accounts/IPs, counts failures, clears on success
async function login(db, body, ip) {
  const role = String(body.role || '');
  const username = String(body.username || '').trim().toLowerCase();
  const userKey = `user:${role}:${username}`;
  const ipKey = `ip:${ip}`;

  const until = await lockedUntil(db, [userKey, ipKey]);
  if (until) {
    const res = respond(429, { error: `Too many failed attempts. Try again in ${Math.ceil((until - Date.now()) / 60000)} minute(s).` });
    res.headers['Retry-After'] = String(Math.ceil((until - Date.now()) / 1000));
    return res;
  }

  const res = await attemptLogin(db, body);
  if (res.statusCode === 401) {
    await recordFailure(db, userKey, MAX_FAILS_PER_USER);
    await recordFailure(db, ipKey, MAX_FAILS_PER_IP);
  } else if (res.statusCode === 200) {
    await clearFailures(db, userKey);
  }
  return res;
}

async function attemptLogin(db, body) {
  const role = String(body.role || '');
  const username = String(body.username || '').trim().toLowerCase();
  const password = String(body.password || '');
  if (!role || !username || !password) return respond(400, { error: 'Missing fields' });

  let user;
  if (role === 'admin') {
    if (username === ADMIN_USERNAME) {
      const envPw = process.env.ADMIN_PASSWORD;
      if (!envPw) return respond(500, { error: 'ADMIN_PASSWORD is not set on the server' });
      if (!safeEqual(password, envPw)) return respond(401, { error: 'Invalid credentials' });
      user = { id: PRIMARY_ADMIN_ID, role: 'admin', fullName: 'Administrator', username: ADMIN_USERNAME };
    } else {
      const a = await db.collection('admins').findOne({ username, isActive: { $ne: false } });
      if (!a || !checkPassword(password, a.salt, a.pwHash)) return respond(401, { error: 'Invalid credentials' });
      user = stripSecrets({ ...a, role: 'admin' });
    }
  } else {
    if (!['student', 'teacher', 'institute_manager'].includes(role)) return respond(400, { error: 'Unknown role' });
    const u = await db.collection('users').findOne({ username, role });
    if (!u || !checkPassword(password, u.salt, u.pwHash)) return respond(401, { error: 'Invalid credentials' });
    if (u.isActive === false) return respond(403, { error: 'Account is disabled' });
    const cut = new Date();
    cut.setMonth(cut.getMonth() - 2);
    if (role === 'student' && u.lastLogin && new Date(u.lastLogin) < cut) {
      await db.collection('users').deleteOne({ id: u.id });
      return respond(403, { error: 'Account removed after 2 months of inactivity' });
    }
    await db.collection('users').updateOne({ id: u.id }, { $set: { lastLogin: new Date().toISOString() } });
    user = stripSecrets(u);
  }

  const token = crypto.randomBytes(32).toString('hex');
  await db.collection('sessions').insertOne({
    id: sha256(token),
    uid: user.id,
    role: user.role,
    expires: new Date(Date.now() + SESSION_MS).toISOString(),
  });
  return respond(200, { success: true, token, user });
}

exports.handler = async (event) => {
  if (event.httpMethod === 'OPTIONS') return respond(200, {});

  const uri1 = process.env.MONGODB_URI;
  if (!uri1) return respond(500, { error: 'MONGODB_URI not set' });
  const uri2 = process.env.MONGODB_URI2 || '';

  const path = event.path.replace('/.netlify/functions/api', '');
  const parts = path.split('/').filter(Boolean);
  const method = event.httpMethod;

  let body = {};
  try {
    body = event.body ? JSON.parse(event.body) : {};
  } catch {
    return respond(400, { error: 'Invalid JSON' });
  }
  if (!body || typeof body !== 'object') body = {};

  const client = new MongoClient(uri1, { maxPoolSize: 10 });
  try {
    await client.connect();
    const db = client.db('studytracker');

    // ---- AUTH ----
    if (parts[0] === 'auth') {
      if (parts[1] === 'login' && method === 'POST') return await login(db, body, clientIp(event));
      if (parts[1] === 'me' && method === 'GET') {
        const s = await findSession(db, event);
        if (!s) return respond(401, { error: 'Not logged in' });
        return respond(200, { success: true, user: s.user });
      }
      if (parts[1] === 'logout' && method === 'POST') {
        const tok = bearer(event);
        if (tok) await db.collection('sessions').deleteOne({ id: sha256(tok) });
        return respond(200, { success: true });
      }
      return respond(404, { error: 'Not found' });
    }

    const session = await findSession(db, event);

    // ---- COLLECTIONS ----
    if (parts[0] === 'collections' && parts[1]) {
      const col = parts[1];
      const id = parts[2];
      // 'sessions' is not in this list, so it can never be reached through this route
      if (!COLLECTIONS.includes(col)) return respond(404, { error: 'Unknown collection' });
      if (!session && !PUBLIC_READ.includes(col) && !(method === 'POST' && PUBLIC_CREATE.includes(col))) {
        return respond(401, { error: 'Login required' });
      }
      if (col === 'admins' && method === 'GET' && (!session || session.role !== 'admin')) {
        return respond(403, { error: 'Admin only' });
      }
      const coll = db.collection(col);

      if (method === 'GET' && !id) {
        let docs = await coll.find({}).toArray();
        const extra = await overflowDocs(uri2, col);
        const seen = new Set(docs.map((d) => d.id));
        docs = [...docs, ...extra.filter((e) => !seen.has(e.id))];
        return respond(200, { success: true, data: docs.map(stripSecrets) });
      }

      if (method === 'GET' && id) {
        const doc = await coll.findOne({ id });
        return respond(200, { success: true, data: stripSecrets(doc) });
      }

      if (method === 'POST') {
        const isAdmin = !!session && session.role === 'admin';
        if (!session && !PUBLIC_CREATE.includes(col)) return respond(401, { error: 'Login required' });
        if (!isAdmin && col === 'users' && !SIGNUP_ROLES.includes(body.role)) {
          return respond(403, { error: 'Only student or teacher signups are allowed' });
        }
        if (!isAdmin && ADMIN_ONLY_WRITE.includes(col) && !PUBLIC_CREATE.includes(col)) {
          return respond(403, { error: 'Admin only' });
        }
        const doc = sanitize(col, body);
        if (col === 'users') {
          doc.username = String(doc.username || '').trim().toLowerCase();
          if (!doc.username) return respond(400, { error: 'Username required' });
          if (await coll.findOne({ username: doc.username })) return respond(409, { error: 'Username taken' });
          doc.isActive = true;
        }
        if (!doc.id) doc.id = newId();
        doc._created = new Date().toISOString();
        await coll.insertOne(doc);
        return respond(201, { success: true, data: stripSecrets(doc) });
      }

      if (method === 'PUT' && id) {
        if (!session) return respond(401, { error: 'Login required' });
        const access = writeAccess(col, session, id);
        if (!access) return respond(403, { error: 'Not allowed' });
        let patch = access === 'self' ? pick(body, SELF_EDIT_FIELDS) : { ...body };
        patch = sanitize(col, patch);
        delete patch.id;
        await coll.updateOne({ id }, { $set: { ...patch, _updated: new Date().toISOString() } });
        return respond(200, { success: true });
      }

      if (method === 'DELETE' && id) {
        if (!session) return respond(401, { error: 'Login required' });
        if (writeAccess(col, session, id) !== true) return respond(403, { error: 'Not allowed' });
        await coll.deleteOne({ id });
        return respond(200, { success: true });
      }
    }

    // ---- BULK (logged in only) ----
    if (parts[0] === 'bulk' && parts[1] && method === 'POST') {
      if (!session) return respond(401, { error: 'Login required' });
      const col = parts[1];
      if (!COLLECTIONS.includes(col)) return respond(404, { error: 'Unknown collection' });
      if (ADMIN_ONLY_WRITE.includes(col) && session.role !== 'admin') return respond(403, { error: 'Admin only' });
      const coll = db.collection(col);
      const { action, items } = body;
      if (!Array.isArray(items)) return respond(400, { error: 'items must be an array' });

      if (action === 'insert') {
        const docs = items.map((i) => {
          const d = sanitize(col, i);
          if (!d.id) d.id = newId();
          d._created = new Date().toISOString();
          return d;
        });
        if (docs.length) await coll.insertMany(docs);
        return respond(201, { success: true, count: docs.length });
      }
      if (action === 'delete') {
        await coll.deleteMany({ id: { $in: items.map(String) } });
        return respond(200, { success: true, count: items.length });
      }
      if (action === 'update') {
        for (const item of items) {
          const patch = sanitize(col, item);
          const docId = patch.id;
          delete patch.id;
          if (docId) await coll.updateOne({ id: docId }, { $set: patch });
        }
        return respond(200, { success: true, count: items.length });
      }
      return respond(400, { error: 'Unknown bulk action' });
    }

    // ---- STATS (admin only) / STATUS ----
    if (parts[0] === 'stats') {
      if (!session || session.role !== 'admin') return respond(403, { error: 'Admin only' });
      const stats = {};
      for (const col of COLLECTIONS) {
        try { stats[col] = await db.collection(col).countDocuments(); } catch { stats[col] = 0; }
      }
      return respond(200, { success: true, data: stats });
    }
    if (parts[0] === 'status') {
      if (!session) return respond(401, { error: 'Login required' });
      await db.command({ ping: 1 });
      return respond(200, { success: true, primary: true, overflow: !!uri2 });
    }

    return respond(404, { error: 'Not found' });
  } catch (err) {
    return respond(err.status || 500, { error: err.message });
  } finally {
    await client.close().catch(() => {});
  }
};
