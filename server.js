const express = require('express');
const crypto = require('crypto');
const cookieParser = require('cookie-parser');
const path = require('path');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const BOT_TOKEN = process.env.TELEGRAM_BOT_TOKEN || '';
const WEB_APP_URL = process.env.WEB_APP_URL || 'http://localhost:3000';

app.use(cookieParser());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

function verifyTelegram(input) {
  if (!BOT_TOKEN) return false;
  const receivedHash = input.hash;
  if (!receivedHash) return false;

  const checkString = Object.keys(input)
    .filter((key) => key !== 'hash')
    .sort()
    .map((key) => `${key}=${input[key]}`)
    .join('\n');

  const secretKey = crypto.createHash('sha256').update(BOT_TOKEN).digest();
  const hmac = crypto.createHmac('sha256', secretKey).update(checkString).digest('hex');

  return hmac === receivedHash;
}

const sessions = new Map();

function createSession(user) {
  const sessionToken = crypto.randomBytes(32).toString('hex');
  const expiresAt = Date.now() + 24 * 60 * 60 * 1000;
  sessions.set(sessionToken, { user, expiresAt, createdAt: Date.now() });
  return sessionToken;
}

function getSession(token) {
  if (!token) return null;
  const session = sessions.get(token);
  if (!session) return null;
  if (Date.now() > session.expiresAt) {
    sessions.delete(token);
    return null;
  }
  return session;
}

function requireAuth(req, res, next) {
  const token = req.cookies.session;
  const session = getSession(token);
  if (!session) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  req.user = session.user;
  next();
}

app.get('/auth/telegram/login', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'login.html'));
});

app.post('/auth/telegram/validate', (req, res) => {
  try {
    const input = req.body;

    if (!input || !input.hash) {
      return res.status(400).json({ error: 'Missing authentication data' });
    }

    if (!BOT_TOKEN) {
      return res.status(500).json({ error: 'TELEGRAM_BOT_TOKEN not configured' });
    }

    if (!verifyTelegram(input)) {
      return res.status(401).json({ error: 'Invalid signature' });
    }

    const user = {
      id: input.id,
      firstName: input.first_name,
      lastName: input.last_name || '',
      username: input.username || '',
      photoUrl: input.photo_url || '',
      authDate: input.auth_date,
    };

    const sessionToken = createSession(user);

    res.cookie('session', sessionToken, {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      sameSite: 'lax',
      maxAge: 24 * 60 * 60 * 1000,
    });

    res.json({ success: true, user: { id: user.id, name: `${user.firstName} ${user.lastName}`.trim(), username: user.username } });
  } catch (error) {
    console.error('Auth error:', error);
    res.status(500).json({ error: 'Authentication failed', message: error.message });
  }
});

app.get('/api/me', requireAuth, (req, res) => {
  res.json({ authenticated: true, user: req.user });
});

app.post('/api/logout', requireAuth, (req, res) => {
  const token = req.cookies.session;
  if (token) sessions.delete(token);
  res.clearCookie('session');
  res.json({ success: true });
});

app.get('/api/protected', requireAuth, (req, res) => {
  res.json({ message: 'Protected', user: req.user, timestamp: Date.now() });
});

app.get('/health', (req, res) => {
  res.json({ status: 'ok', timestamp: Date.now(), sessions: sessions.size });
});

app.listen(PORT, () => {
  console.log('Server running on http://localhost:' + PORT);
  if (!BOT_TOKEN) {
    console.log('WARNING: TELEGRAM_BOT_TOKEN belum di-set. Isi di file .env.');
  }
});
