/**
 * The Forge Relay Server
 * Handles: accounts, session discovery, player invites
 * Does NOT handle: game data, map data, character data — all that stays local
 */

const express  = require('express');
const http     = require('http');
const { Server } = require('socket.io');
const bcrypt   = require('bcryptjs');
const jwt      = require('jsonwebtoken');
const cors     = require('cors');
const crypto   = require('crypto');

const app    = express();
const server = http.createServer(app);
const io     = new Server(server, { cors: { origin: '*' } });

const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');
const PORT       = process.env.PORT || 4000;

app.use(cors());
app.use(express.json());

// ─── In-memory store (sufficient for relay — no game data stored here) ────────
// In production upgrade to a real DB by swapping these objects out
const users    = new Map(); // username → { id, username, passwordHash, createdAt }
const sessions = new Map(); // campaignId → { url, dmUsername, campaignName, startedAt }
const invites  = new Map(); // inviteId → { id, from, to, campaignId, campaignName, status, createdAt }
const online   = new Map(); // username → socketId

// ─── Auth middleware ───────────────────────────────────────────────────────────
function auth(req, res, next) {
  const header = req.headers.authorization;
  if (!header?.startsWith('Bearer ')) return res.status(401).json({ error: 'No token' });
  try {
    req.user = jwt.verify(header.slice(7), JWT_SECRET);
    next();
  } catch { res.status(401).json({ error: 'Invalid token' }); }
}

function makeToken(user) {
  return jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: '30d' });
}

// ─── Auth routes ───────────────────────────────────────────────────────────────
app.post('/api/auth/register', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password)         return res.status(400).json({ error: 'Username and password required' });
  if (username.length < 3)            return res.status(400).json({ error: 'Username must be at least 3 characters' });
  if (password.length < 6)            return res.status(400).json({ error: 'Password must be at least 6 characters' });
  if (!/^[a-zA-Z0-9_]+$/.test(username)) return res.status(400).json({ error: 'Username can only contain letters, numbers, and underscores' });
  if (users.has(username.toLowerCase())) return res.status(409).json({ error: 'Username already taken' });

  const passwordHash = await bcrypt.hash(password, 10);
  const user = { id: crypto.randomUUID(), username, passwordHash, createdAt: new Date().toISOString() };
  users.set(username.toLowerCase(), user);

  res.json({ token: makeToken(user), user: { id: user.id, username: user.username } });
});

app.post('/api/auth/login', async (req, res) => {
  const { username, password } = req.body;
  const user = users.get(username?.toLowerCase());
  if (!user) return res.status(401).json({ error: 'Invalid username or password' });

  const valid = await bcrypt.compare(password, user.passwordHash);
  if (!valid) return res.status(401).json({ error: 'Invalid username or password' });

  res.json({ token: makeToken(user), user: { id: user.id, username: user.username } });
});

app.get('/api/auth/verify', auth, (req, res) => {
  res.json({ user: req.user });
});

// ─── User search ───────────────────────────────────────────────────────────────
app.get('/api/users/search', auth, (req, res) => {
  const q = (req.query.q || '').toLowerCase();
  if (q.length < 2) return res.json({ users: [] });
  const results = [...users.values()]
    .filter(u => u.username.toLowerCase().includes(q) && u.username !== req.user.username)
    .slice(0, 10)
    .map(u => ({ id: u.id, username: u.username }));
  res.json({ users: results });
});

// ─── Session routes ────────────────────────────────────────────────────────────
app.post('/api/session/announce', auth, (req, res) => {
  const { campaignId, url, campaignName } = req.body;
  if (!campaignId || !url) return res.status(400).json({ error: 'campaignId and url required' });

  sessions.set(campaignId, {
    url, campaignId,
    campaignName: campaignName || 'Unnamed Campaign',
    dmUsername: req.user.username,
    startedAt: new Date().toISOString(),
  });

  // Notify any online players who have a pending invite for this campaign
  for (const invite of invites.values()) {
    if (invite.campaignId === campaignId && invite.status === 'accepted') {
      const playerSocket = online.get(invite.to);
      if (playerSocket) {
        io.to(playerSocket).emit('session:started', { campaignId, campaignName, url });
      }
    }
  }

  res.json({ ok: true });
});

app.get('/api/session/:campaignId', auth, (req, res) => {
  const session = sessions.get(req.params.campaignId);
  if (!session) return res.status(404).json({ error: 'Session not active' });
  res.json({ session });
});

app.delete('/api/session/:campaignId', auth, (req, res) => {
  sessions.delete(req.params.campaignId);
  res.json({ ok: true });
});

app.get('/api/session', auth, (req, res) => {
  // Return all active sessions this user is invited to
  const userSessions = [];
  for (const session of sessions.values()) {
    // Check if user has an accepted invite for this campaign
    const hasInvite = [...invites.values()].some(
      inv => inv.campaignId === session.campaignId &&
             inv.to === req.user.username &&
             inv.status === 'accepted'
    );
    if (hasInvite || session.dmUsername === req.user.username) {
      userSessions.push(session);
    }
  }
  res.json({ sessions: userSessions });
});

// ─── Invite routes ─────────────────────────────────────────────────────────────
app.post('/api/invite/send', auth, (req, res) => {
  const { toUsername, campaignId, campaignName } = req.body;
  if (!toUsername || !campaignId) return res.status(400).json({ error: 'toUsername and campaignId required' });

  const target = users.get(toUsername.toLowerCase());
  if (!target) return res.status(404).json({ error: 'User not found' });

  // Check for existing invite
  const existing = [...invites.values()].find(
    inv => inv.campaignId === campaignId && inv.to === toUsername && inv.status === 'pending'
  );
  if (existing) return res.status(409).json({ error: 'Invite already sent' });

  const invite = {
    id: crypto.randomUUID(),
    from: req.user.username,
    to: toUsername,
    campaignId,
    campaignName: campaignName || 'A Campaign',
    status: 'pending',
    createdAt: new Date().toISOString(),
  };
  invites.set(invite.id, invite);

  // Notify if online
  const playerSocket = online.get(toUsername.toLowerCase());
  if (playerSocket) io.to(playerSocket).emit('invite:received', invite);

  res.json({ ok: true, invite });
});

app.get('/api/invite/inbox', auth, (req, res) => {
  const inbox = [...invites.values()]
    .filter(inv => inv.to === req.user.username && inv.status === 'pending')
    .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
  res.json({ invites: inbox });
});

app.get('/api/invite/accepted', auth, (req, res) => {
  const accepted = [...invites.values()]
    .filter(inv => inv.to === req.user.username && inv.status === 'accepted');
  res.json({ campaigns: accepted });
});

app.post('/api/invite/:id/accept', auth, (req, res) => {
  const invite = invites.get(req.params.id);
  if (!invite || invite.to !== req.user.username) return res.status(404).json({ error: 'Invite not found' });
  invite.status = 'accepted';

  // Return session URL if session is already active
  const session = sessions.get(invite.campaignId);
  res.json({ ok: true, sessionUrl: session?.url || null, campaignId: invite.campaignId });
});

app.post('/api/invite/:id/decline', auth, (req, res) => {
  const invite = invites.get(req.params.id);
  if (!invite || invite.to !== req.user.username) return res.status(404).json({ error: 'Invite not found' });
  invite.status = 'declined';
  res.json({ ok: true });
});

// ─── Socket.io — presence tracking ────────────────────────────────────────────
io.use((socket, next) => {
  const token = socket.handshake.auth?.token;
  if (!token) return next(new Error('No token'));
  try {
    socket.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch { next(new Error('Invalid token')); }
});

io.on('connection', (socket) => {
  online.set(socket.user.username.toLowerCase(), socket.id);

  // Send any pending invites immediately on connect
  const pending = [...invites.values()].filter(
    inv => inv.to === socket.user.username && inv.status === 'pending'
  );
  if (pending.length) socket.emit('invite:pending', pending);

  // Send any active sessions for accepted campaigns
  const acceptedCampaigns = [...invites.values()]
    .filter(inv => inv.to === socket.user.username && inv.status === 'accepted')
    .map(inv => inv.campaignId);
  for (const campaignId of acceptedCampaigns) {
    const session = sessions.get(campaignId);
    if (session) socket.emit('session:started', session);
  }

  socket.on('disconnect', () => online.delete(socket.user.username.toLowerCase()));
});

// ─── Health check ──────────────────────────────────────────────────────────────
app.get('/health', (req, res) => res.json({ ok: true, users: users.size, sessions: sessions.size }));

server.listen(PORT, () => console.log(`The Forge Relay running on port ${PORT}`));
