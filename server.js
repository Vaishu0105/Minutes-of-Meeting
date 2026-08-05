// ═══════════════════════════════════════════════════════════════
//  NovaMind — Backend Server (server.js)
//  Express + JWT Auth + Groq Proxy + Rate Limiting
//
//  📌 API KEY SETUP INSTRUCTIONS:
//  1. Open this file
//  2. Find the section marked "🔑 PASTE YOUR API KEYS HERE"
//  3. Replace the placeholder strings with your real keys
//  4. Save and run: node server.js
// ═══════════════════════════════════════════════════════════════

const express    = require('express');
const cors       = require('cors');
const bcrypt     = require('bcryptjs');
const jwt        = require('jsonwebtoken');
const multer     = require('multer');
const fetch      = require('node-fetch');
const FormData   = require('form-data');
const path       = require('path');
const fs         = require('fs');

const app  = express();
const PORT = process.env.PORT || 3000;

// ─────────────────────────────────────────────
//  🔑 PASTE YOUR API KEYS HERE
// ─────────────────────────────────────────────
const CONFIG = {
  GROQ_API_KEY  : "PASTE_YOUR_GROQ_API_KEY_HERE",
  // Get free key → https://console.groq.com
  // Example      : "gsk_xxxxxxxxxxxxxxxxxxxxxxxxxxxx"

  JWT_SECRET    : "PASTE_ANY_LONG_RANDOM_STRING_HERE",
  // Just type anything long & random
  // Example      : "novamind_super_secret_2026_hackxtreme"

  EMAILJS_SERVICE_ID  : "PASTE_YOUR_EMAILJS_SERVICE_ID",
  EMAILJS_TEMPLATE_ID : "PASTE_YOUR_EMAILJS_TEMPLATE_ID",
  EMAILJS_PUBLIC_KEY  : "PASTE_YOUR_EMAILJS_PUBLIC_KEY",
  EMAILJS_PRIVATE_KEY : "PASTE_YOUR_EMAILJS_PRIVATE_KEY",
  // Get from → https://dashboard.emailjs.com/admin/account/security
};
// ─────────────────────────────────────────────

// Models
const LLM_MODEL = "llama-3.1-8b-instant";
const STT_MODEL = "whisper-large-v3";

// ── Middleware ──
app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public'))); // serves index.html & auth.html

// ── File upload (memory, max 25MB) ──
const upload = multer({
  storage: multer.memoryStorage(),
  limits : { fileSize: 25 * 1024 * 1024 }
});

// ── Simple in-memory user DB (replace with real DB for production) ──
// Structure: { email: { email, firstName, lastName, passwordHash, createdAt, role } }
const USERS_DB = {};

// ── Simple in-memory rate limiter ──
// Structure: { ip: { count, windowStart } }
const RATE_STORE = {};
function rateLimiter(maxReq, windowMs) {
  return (req, res, next) => {
    const ip  = req.ip || req.connection.remoteAddress;
    const now = Date.now();
    if (!RATE_STORE[ip] || now - RATE_STORE[ip].windowStart > windowMs) {
      RATE_STORE[ip] = { count: 1, windowStart: now };
    } else {
      RATE_STORE[ip].count++;
    }
    if (RATE_STORE[ip].count > maxReq) {
      return res.status(429).json({ error: 'Too many requests. Please wait and try again.' });
    }
    next();
  };
}

// ── JWT Auth Middleware ──
function requireAuth(req, res, next) {
  const header = req.headers['authorization'];
  if (!header || !header.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Unauthorized. Please log in.' });
  }
  const token = header.split(' ')[1];
  try {
    const payload = jwt.verify(token, CONFIG.JWT_SECRET);
    req.user = payload;
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Session expired. Please log in again.' });
  }
}

// ════════════════════════════════════════════
//  AUTH ROUTES
// ════════════════════════════════════════════

// ── POST /api/auth/signup ──
app.post('/api/auth/signup', rateLimiter(10, 15 * 60 * 1000), async (req, res) => {
  try {
    const { firstName, lastName, email, password } = req.body;

    // Validate
    if (!firstName || !lastName || !email || !password)
      return res.status(400).json({ error: 'All fields are required.' });
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email))
      return res.status(400).json({ error: 'Invalid email address.' });
    if (password.length < 8)
      return res.status(400).json({ error: 'Password must be at least 8 characters.' });

    const normalEmail = email.toLowerCase().trim();
    if (USERS_DB[normalEmail])
      return res.status(409).json({ error: 'This email is already registered.' });

    // Hash password
    const salt         = await bcrypt.genSalt(12);
    const passwordHash = await bcrypt.hash(password, salt);

    // Store user
    USERS_DB[normalEmail] = {
      email      : normalEmail,
      firstName,
      lastName,
      passwordHash,
      createdAt  : new Date().toISOString(),
      role       : 'user'
    };

    // Issue JWT (24hr)
    const token = jwt.sign(
      { sub: normalEmail, name: `${firstName} ${lastName}`, role: 'user' },
      CONFIG.JWT_SECRET,
      { expiresIn: '24h' }
    );

    res.status(201).json({
      message : 'Account created successfully!',
      token,
      user    : { email: normalEmail, firstName, lastName, role: 'user' }
    });

  } catch (err) {
    console.error('Signup error:', err);
    res.status(500).json({ error: 'Server error. Please try again.' });
  }
});

// ── POST /api/auth/signin ──
app.post('/api/auth/signin', rateLimiter(5, 15 * 60 * 1000), async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password)
      return res.status(400).json({ error: 'Email and password are required.' });

    const normalEmail = email.toLowerCase().trim();
    const user        = USERS_DB[normalEmail];

    if (!user)
      return res.status(401).json({ error: 'No account found with this email.' });

    const match = await bcrypt.compare(password, user.passwordHash);
    if (!match)
      return res.status(401).json({ error: 'Incorrect password.' });

    const token = jwt.sign(
      { sub: normalEmail, name: `${user.firstName} ${user.lastName}`, role: user.role },
      CONFIG.JWT_SECRET,
      { expiresIn: '24h' }
    );

    res.json({
      message : 'Signed in successfully!',
      token,
      user    : { email: normalEmail, firstName: user.firstName, lastName: user.lastName, role: user.role }
    });

  } catch (err) {
    console.error('Signin error:', err);
    res.status(500).json({ error: 'Server error. Please try again.' });
  }
});

// ── GET /api/auth/me ── (verify session)
app.get('/api/auth/me', requireAuth, (req, res) => {
  const user = USERS_DB[req.user.sub];
  if (!user) return res.status(404).json({ error: 'User not found.' });
  res.json({ email: user.email, firstName: user.firstName, lastName: user.lastName, role: user.role });
});

// ── POST /api/auth/forgot-password ──
app.post('/api/auth/forgot-password', rateLimiter(3, 60 * 60 * 1000), (req, res) => {
  const { email } = req.body;
  // In production: send real reset email
  // For hackathon: just confirm receipt
  res.json({ message: `If ${email} is registered, a reset link has been sent.` });
});

// ════════════════════════════════════════════
//  GROQ PROXY ROUTES (API key stays server-side)
// ════════════════════════════════════════════

// ── POST /api/transcribe ── (Whisper STT)
app.post('/api/transcribe', requireAuth, upload.single('file'), async (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ error: 'No audio file uploaded.' });

    const form = new FormData();
    form.append('file', req.file.buffer, {
      filename    : req.file.originalname || 'audio.mp3',
      contentType : req.file.mimetype
    });
    form.append('model', STT_MODEL);
    form.append('response_format', 'text');
    form.append('language', 'en');

    const groqRes = await fetch('https://api.groq.com/openai/v1/audio/transcriptions', {
      method  : 'POST',
      headers : { 'Authorization': `Bearer ${CONFIG.GROQ_API_KEY}`, ...form.getHeaders() },
      body    : form
    });

    if (!groqRes.ok) {
      const err = await groqRes.json();
      return res.status(groqRes.status).json({ error: err.error?.message || 'Whisper error.' });
    }

    const transcript = await groqRes.text();
    res.json({ transcript });

  } catch (err) {
    console.error('Transcribe error:', err);
    res.status(500).json({ error: 'Transcription failed.' });
  }
});

// ── POST /api/generate-mom ── (LLaMA 3 MoM)
app.post('/api/generate-mom', requireAuth, async (req, res) => {
  try {
    const { transcript } = req.body;
    if (!transcript || transcript.trim().length < 50)
      return res.status(400).json({ error: 'Transcript too short.' });

    const prompt = `You are an expert meeting analyst. Analyze this transcript and return ONLY a valid JSON object (no markdown, no extra text):
{
  "meeting_title":"string",
  "date":"string",
  "attendees":["name"],
  "agenda":["item"],
  "discussion_points":["point"],
  "decisions":["decision"],
  "action_items":[{"task":"desc","owner":"name","deadline":"date","priority":"High/Medium/Low"}],
  "next_meeting":"date or null"
}

TRANSCRIPT:
${transcript}`;

    const groqRes = await fetch('https://api.groq.com/openai/v1/chat/completions', {
      method  : 'POST',
      headers : { 'Content-Type': 'application/json', 'Authorization': `Bearer ${CONFIG.GROQ_API_KEY}` },
      body    : JSON.stringify({
        model       : LLM_MODEL,
        max_tokens  : 2000,
        temperature : 0.3,
        messages    : [{ role: 'user', content: prompt }]
      })
    });

    if (!groqRes.ok) {
      const err = await groqRes.json();
      return res.status(groqRes.status).json({ error: err.error?.message || 'LLM error.' });
    }

    const data  = await groqRes.json();
    const raw   = data.choices[0].message.content.trim();
    const clean = raw.replace(/```json|```/g, '').trim();
    const mom   = JSON.parse(clean);

    res.json({ mom });

  } catch (err) {
    console.error('Generate MoM error:', err);
    res.status(500).json({ error: 'MoM generation failed.' });
  }
});

// ── POST /api/send-email ──
app.post('/api/send-email', requireAuth, async (req, res) => {
  try {
    const { to, subject, body } = req.body;
    if (!to || !body) return res.status(400).json({ error: 'Missing recipient or body.' });

    // Call EmailJS REST API from server side
    const ejRes = await fetch('https://api.emailjs.com/api/v1.0/email/send', {
      method  : 'POST',
      headers : { 'Content-Type': 'application/json' },
      body    : JSON.stringify({
        service_id  : CONFIG.EMAILJS_SERVICE_ID,
        template_id : CONFIG.EMAILJS_TEMPLATE_ID,
        user_id     : CONFIG.EMAILJS_PUBLIC_KEY,
        accessToken : CONFIG.EMAILJS_PRIVATE_KEY,
        template_params: { to_email: to, subject, message: body }
      })
    });

    if (ejRes.status === 200) {
      res.json({ message: 'Email sent successfully!' });
    } else {
      const txt = await ejRes.text();
      res.status(500).json({ error: 'Email failed: ' + txt });
    }
  } catch (err) {
    console.error('Email error:', err);
    res.status(500).json({ error: 'Email send failed.' });
  }
});

// ── Health check ──
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', time: new Date().toISOString(), version: '1.0.0' });
});

// ── Catch-all: serve frontend ──
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// ── Start ──
app.listen(PORT, () => {
  console.log(`\n🚀 NovaMind server running at http://localhost:${PORT}`);
  console.log(`📋 Auth    → http://localhost:${PORT}/auth.html`);
  console.log(`📋 App     → http://localhost:${PORT}/index.html`);
  console.log(`🔑 Health  → http://localhost:${PORT}/api/health\n`);
});
