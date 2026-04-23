require('dotenv').config();
const express = require('express');
const path = require('path');
const fs = require('fs');
const multer = require('multer');
const Razorpay = require('razorpay');
const crypto = require('crypto');
const nodemailer = require('nodemailer');
const QRCode = require('qrcode');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');
const bcrypt = require('bcryptjs');

// Import defaults
const {
  defaultSpeakers,
  defaultSchedule,
  defaultSettings,
  defaultSiteContent
} = require('./data/defaults');

// ── CONFIGURATION ──
const PORT = process.env.PORT || 3001;
const JWT_SECRET = process.env.JWT_SECRET || 'magudam_2026_district_awards_secret_key';
const DATA_DIR = path.join(__dirname, 'data');
const UPLOADS_DIR = path.join(__dirname, 'public', 'uploads');

// Ensure directories exist
[DATA_DIR, UPLOADS_DIR].forEach(dir => {
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
});

// ── SELF-HEALING & CRASH PREVENTION ──
process.on('uncaughtException', (err) => console.error('[Fatal] Uncaught Exception:', err));
process.on('unhandledRejection', (reason) => console.error('[Fatal] Unhandled Rejection:', reason));

const app = express();

// ── SECURITY & MIDDLEWARE ──
app.use(helmet({
  contentSecurityPolicy: false,
  crossOriginEmbedderPolicy: false
}));
app.use(cookieParser());
app.use(express.json({ limit: '10mb' }));

// Static files with caching in production
const isProd = process.env.NODE_ENV === 'production';
app.use(express.static(path.join(__dirname, 'public'), {
  maxAge: isProd ? '1d' : '0',
  etag: true,
  lastModified: true
}));

// Rate Limiters
const apiLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 200 });
const authLimiter = rateLimit({ windowMs: 60 * 60 * 1000, max: 20 });
app.use('/api/', apiLimiter);

// ── DATA PERSISTENCE HELPERS ──
const load = (file, fallback) => {
  const fp = path.join(DATA_DIR, file);
  if (!fs.existsSync(fp)) return fallback;
  try {
    return JSON.parse(fs.readFileSync(fp, 'utf8'));
  } catch (e) {
    console.error(`[Data] Error loading ${file}, using fallback.`);
    return fallback;
  }
};

const save = (file, data) => {
  try {
    fs.writeFileSync(path.join(DATA_DIR, file), JSON.stringify(data, null, 2));
  } catch (e) {
    console.error(`[Data] Error saving ${file}:`, e);
  }
};

// ── AUTH MIDDLEWARE ──
const protect = (req, res, next) => {
  const token = req.cookies.token;
  if (!token) return res.status(401).json({ success: false, message: 'Unauthorized' });
  try {
    req.admin = jwt.verify(token, JWT_SECRET);
    next();
  } catch (e) {
    res.status(401).json({ success: false, message: 'Invalid Session' });
  }
};

// ── UPLOAD CONFIG ──
const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, UPLOADS_DIR),
  filename: (req, file, cb) => {
    const ext = path.extname(file.originalname);
    const name = file.originalname.replace(ext, '').replace(/[^a-zA-Z0-9]/g, '_').toLowerCase();
    cb(null, `${name}_${Date.now()}${ext}`);
  }
});
const upload = multer({ 
  storage, 
  limits: { fileSize: 50 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const allowed = /jpeg|jpg|png|gif|svg|webp|ico|mp4|webm|mov/;
    const ok = allowed.test(path.extname(file.originalname).toLowerCase()) || file.mimetype.startsWith('video/') || file.mimetype.startsWith('image/');
    cb(null, ok);
  }
});

// ── AUTH ROUTES ──
app.post('/api/admin/login', authLimiter, (req, res) => {
  const { email, password } = req.body;
  const settings = load('settings.json', defaultSettings);
  
  const isEmailValid = email === (process.env.ADMIN_EMAIL || settings.adminEmail);
  const isPassValid = password === (process.env.ADMIN_PASSWORD || settings.adminPassword);

  if (isEmailValid && isPassValid) {
    const token = jwt.sign({ email }, JWT_SECRET, { expiresIn: '24h' });
    res.cookie('token', token, { 
      httpOnly: true, 
      secure: process.env.NODE_ENV === 'production', 
      maxAge: 24 * 60 * 60 * 1000 
    });
    return res.json({ success: true });
  }
  res.status(401).json({ success: false, message: 'Invalid credentials' });
});

app.post('/api/admin/logout', (req, res) => {
  res.clearCookie('token').json({ success: true });
});

app.get('/api/admin/check-auth', (req, res) => {
  const token = req.cookies.token;
  if (!token) return res.json({ authenticated: false });
  try {
    jwt.verify(token, JWT_SECRET);
    res.json({ authenticated: true });
  } catch(e) {
    res.json({ authenticated: false });
  }
});

// ── PUBLIC API ROUTES ──
app.get('/api/site-content', (req, res) => res.json(load('site-content.json', defaultSiteContent)));
app.get('/api/speakers', (req, res) => res.json(load('speakers.json', defaultSpeakers)));
app.get('/api/schedule', (req, res) => res.json(load('schedule.json', defaultSchedule)));
app.get('/api/settings', (req, res) => res.json(load('settings.json', defaultSettings)));

app.post('/api/contact', (req, res) => {
  const msgs = load('messages.json', []);
  msgs.push({ ...req.body, id: Date.now(), read: false, createdAt: new Date().toISOString() });
  save('messages.json', msgs);
  res.json({ success: true, message: "Message received! We'll respond shortly." });
});

app.post('/api/newsletter', (req, res) => {
  const subs = load('newsletter.json', []);
  if (subs.find(s => s.email === req.body.email)) return res.json({ success: true, message: "Already subscribed!" });
  subs.push({ email: req.body.email, id: Date.now(), createdAt: new Date().toISOString() });
  save('newsletter.json', subs);
  res.json({ success: true, message: 'Subscribed successfully!' });
});

// ── REGISTRATIONS & PAYMENTS ──
const razorpay = new Razorpay({
  key_id: process.env.RAZORPAY_KEY_ID || 'rzp_test_dummykey123',
  key_secret: process.env.RAZORPAY_SECRET || 'dummy_secret'
});

app.post('/api/create-payment', async (req, res) => {
  const { ticketType } = req.body;
  const settings = load('settings.json', defaultSettings);
  let price = settings.ticketBasic;
  if (ticketType?.includes('Pro')) price = settings.ticketPro;
  if (ticketType?.includes('VIP')) price = settings.ticketVIP;
  
  const options = { amount: price * 100, currency: 'INR', receipt: `rcpt_${Date.now()}` };
  
  if (process.env.RAZORPAY_KEY_ID) {
    try {
      const order = await razorpay.orders.create(options);
      res.json({ success: true, orderId: order.id, amount: options.amount, keyId: process.env.RAZORPAY_KEY_ID });
    } catch (err) {
      res.status(500).json({ success: false, message: 'Payment gateway error' });
    }
  } else {
    res.json({ success: true, isMock: true, orderId: `mock_${Date.now()}`, amount: options.amount });
  }
});

app.post('/api/register', async (req, res) => {
  const regs = load('registrations.json', []);
  const entry = { ...req.body, id: Date.now(), status: 'confirmed', createdAt: new Date().toISOString() };
  
  try {
    const qrData = JSON.stringify({ id: entry.id, email: entry.email, action: 'checkin' });
    entry.qrCode = await QRCode.toDataURL(qrData);
  } catch(e) { console.error('QR Gen failed'); }

  regs.push(entry);
  save('registrations.json', regs);
  res.json({ success: true, message: 'Registration successful!' });
});

// ── ADMIN PROTECTED ROUTES ──
app.get('/api/stats', protect, (req, res) => {
  const regs = load('registrations.json', []);
  const msgs = load('messages.json', []);
  const subs = load('newsletter.json', []);
  const speakers = load('speakers.json', defaultSpeakers);
  const basic = regs.filter(r => r.ticketType?.includes('Basic')).length;
  const pro = regs.filter(r => r.ticketType?.includes('Pro')).length;
  const vip = regs.filter(r => r.ticketType?.includes('VIP')).length;
  const settings = load('settings.json', defaultSettings);
  const revenue = basic * settings.ticketBasic + pro * settings.ticketPro + vip * settings.ticketVIP;

  res.json({
    totalRegistrations: regs.length, totalMessages: msgs.length, unreadMessages: msgs.filter(m => !m.read).length,
    totalSubscribers: subs.length, totalSpeakers: speakers.length, ticketBreakdown: { basic, pro, vip },
    revenue, recentRegistrations: regs.slice(-5).reverse(), recentMessages: msgs.slice(-5).reverse()
  });
});

app.put('/api/site-content', protect, (req, res) => {
  save('site-content.json', req.body);
  res.json({ success: true, message: 'Site updated!' });
});

app.put('/api/settings', protect, (req, res) => {
  const settings = load('settings.json', defaultSettings);
  Object.assign(settings, req.body);
  save('settings.json', settings);
  res.json({ success: true });
});

app.get('/api/registrations', protect, (req, res) => res.json(load('registrations.json', [])));
app.delete('/api/registrations/:id', protect, (req, res) => {
  let regs = load('registrations.json', []);
  regs = regs.filter(r => r.id !== parseInt(req.params.id));
  save('registrations.json', regs);
  res.json({ success: true });
});

// Speakers Admin
app.post('/api/speakers', protect, (req, res) => {
  const s = load('speakers.json', defaultSpeakers);
  const entry = { ...req.body, id: Date.now() };
  s.push(entry); save('speakers.json', s);
  res.json({ success: true, speaker: entry });
});
app.put('/api/speakers/:id', protect, (req, res) => {
  const s = load('speakers.json', defaultSpeakers);
  const idx = s.findIndex(x => x.id === parseInt(req.params.id));
  if (idx !== -1) { s[idx] = { ...s[idx], ...req.body }; save('speakers.json', s); res.json({ success: true }); }
  else res.status(404).json({ success: false });
});
app.delete('/api/speakers/:id', protect, (req, res) => {
  let s = load('speakers.json', defaultSpeakers);
  s = s.filter(x => x.id !== parseInt(req.params.id));
  save('speakers.json', s); res.json({ success: true });
});

// Schedule Admin
app.post('/api/schedule/:day', protect, (req, res) => {
  const sch = load('schedule.json', defaultSchedule);
  if (!sch[req.params.day]) return res.status(404).json({ success: false });
  const entry = { ...req.body, id: Date.now() };
  sch[req.params.day].sessions.push(entry); save('schedule.json', sch);
  res.json({ success: true });
});
app.delete('/api/schedule/:day/:id', protect, (req, res) => {
  const sch = load('schedule.json', defaultSchedule);
  if (sch[req.params.day]) {
    sch[req.params.day].sessions = sch[req.params.day].sessions.filter(s => s.id !== parseInt(req.params.id));
    save('schedule.json', sch);
  }
  res.json({ success: true });
});

// Messages Admin
app.get('/api/messages', protect, (req, res) => res.json(load('messages.json', [])));
app.patch('/api/messages/:id', protect, (req, res) => {
  const msgs = load('messages.json', []);
  const m = msgs.find(x => x.id === parseInt(req.params.id));
  if (m) { Object.assign(m, req.body); save('messages.json', msgs); }
  res.json({ success: true });
});
app.delete('/api/messages/:id', protect, (req, res) => {
  let msgs = load('messages.json', []);
  msgs = msgs.filter(x => x.id !== parseInt(req.params.id));
  save('messages.json', msgs); res.json({ success: true });
});

// Media Admin
app.post('/api/upload', protect, upload.single('image'), (req, res) => {
  if (!req.file) return res.status(400).json({ success: false });
  res.json({ success: true, url: '/uploads/' + req.file.filename });
});
app.get('/api/uploads', protect, (req, res) => {
  const files = fs.readdirSync(UPLOADS_DIR).filter(f => /\.(jpg|jpeg|png|gif|svg|webp|ico)$/i.test(f));
  res.json(files.map(f => ({ filename: f, url: '/uploads/' + f })));
});
app.delete('/api/uploads/:filename', protect, (req, res) => {
  const fp = path.join(UPLOADS_DIR, req.params.filename);
  if (fs.existsSync(fp)) fs.unlinkSync(fp);
  res.json({ success: true });
});

// Check-in Admin
app.post('/api/admin/checkin', protect, (req, res) => {
  const { id, email } = req.body;
  const regs = load('registrations.json', []);
  const idx = regs.findIndex(r => r.id == id && r.email == email);
  if (idx === -1) return res.status(404).json({ success: false, message: 'Invalid ticket' });
  if (regs[idx].checkedIn) return res.status(400).json({ success: false, message: 'Already checked in' });
  regs[idx].checkedIn = true; regs[idx].checkInTime = new Date().toISOString();
  save('registrations.json', regs);
  res.json({ success: true, message: 'Success!', attendee: regs[idx] });
});

// ── SEO & SYSTEM ROUTES ──
app.get('/robots.txt', (req, res) => {
  res.type('text/plain');
  res.send("User-agent: *\nAllow: /\nDisallow: /admin/\nSitemap: /sitemap.xml");
});

app.get('/sitemap.xml', (req, res) => {
  res.type('application/xml');
  res.send(`<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>${req.protocol}://${req.get('host')}/</loc><priority>1.0</priority></url>
</urlset>`);
});

// ── CATCH-ALL & ERROR HANDLING ──
app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

// Global Error Handler
app.use((err, req, res, next) => {
  console.error('[Server Error]', err);
  res.status(500).json({ success: false, message: 'Internal Server Error' });
});

app.listen(PORT, () => {
  console.log(`\n\x1b[32m🚀 MAGUDAM 2026 server running at http://localhost:${PORT}\x1b[0m`);
  console.log(`\x1b[36m📋 Admin Panel: http://localhost:${PORT}/admin/\x1b[0m`);
  console.log(`\x1b[33m🌍 Mode: ${isProd ? 'Production' : 'Development'}\x1b[0m\n`);
});
