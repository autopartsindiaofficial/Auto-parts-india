import express from 'express';
import crypto from 'crypto';
import path from 'path';
import fs from 'fs';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);

const PORT = Number(process.env.PORT) || 3000;
const HOST = '0.0.0.0';

const RAZORPAY_ORDERS_API = 'https://api.razorpay.com/v1/orders';
const MAX_STORED_ORDERS = 5000;

// Authoritative server-side payment plans (amounts strictly enforced server-side)
const PAYMENT_PLANS = Object.freeze({
  inquiry_booking: Object.freeze({
    id: 'inquiry_booking',
    code: '01',
    name: 'Parts & Salvage Inquiry Booking',
    amountInr: 99,
    amountPaise: 9900,
    type: 'fixed',
    badge: null,
    description: 'Priority sourcing assistance for OEM, used spare parts, and salvage vehicle inquiries.'
  }),
  dealer_pass: Object.freeze({
    id: 'dealer_pass',
    code: '02',
    name: 'Dealer Access Pass',
    amountInr: 199,
    amountPaise: 19900,
    type: 'fixed',
    badge: null,
    description: 'Direct access to verified salvage yards, dismantlers, and active auto parts listings.'
  }),
  dealer_pro_299: Object.freeze({
    id: 'dealer_pro_299',
    code: '03',
    name: 'Annual Pro Dealer Pass (1 Year)',
    amountInr: 299,
    amountPaise: 29900,
    type: 'fixed',
    badge: 'Popular · 1 Year',
    description: 'Full 1-year Pro Dealer membership with priority leads, unlimited inquiries, and verified status.'
  }),
  featured_listing: Object.freeze({
    id: 'featured_listing',
    code: '04',
    name: 'Featured Vehicle / Parts Listing',
    amountInr: 499,
    amountPaise: 49900,
    type: 'fixed',
    badge: null,
    description: 'Boost your damaged vehicle or spare parts inventory to top marketplace visibility across India.'
  }),
  custom: Object.freeze({
    id: 'custom',
    code: '05',
    name: 'Custom Order / Invoice Payment',
    amountInr: null,
    amountPaise: null,
    minInr: 1,
    maxInr: 500000,
    type: 'custom',
    badge: 'Custom ₹',
    description: 'Pay an agreed booking token, spare parts order, or custom invoice (₹1 to ₹5,00,000).'
  })
});

// Bounded in-memory order store for authoritative receipt & webhook state
const orderStore = new Map();

function saveOrderRecord(orderId, record) {
  if (orderStore.size >= MAX_STORED_ORDERS) {
    const oldestKey = orderStore.keys().next().value;
    if (oldestKey) orderStore.delete(oldestKey);
  }
  orderStore.set(orderId, record);
}

function getRazorpayCredentials() {
  const keyId = (process.env.RAZORPAY_KEY_ID || '').trim();
  const keySecret = (process.env.RAZORPAY_KEY_SECRET || '').trim();
  const webhookSecret = (process.env.RAZORPAY_WEBHOOK_SECRET || '').trim();
  return {
    keyId,
    keySecret,
    webhookSecret,
    configured: Boolean(keyId && keySecret)
  };
}

function parseConfiguredAllowedOrigins() {
  const raw = process.env.ALLOWED_ORIGINS || '';
  const origins = new Set(['https://autoparts-india.ai.studio']);
  for (const entry of raw.split(',')) {
    const trimmed = entry.trim();
    if (!trimmed) continue;
    try {
      const parsed = new URL(trimmed);
      if ((parsed.protocol === 'https:' || parsed.protocol === 'http:') && !parsed.username && !parsed.password) {
        origins.add(parsed.origin);
      }
    } catch {
      // Ignore malformed origin entries
    }
  }
  return origins;
}

function isAllowedRazorpayOrigin(origin, req) {
  if (!origin) return true;
  let parsed;
  try {
    parsed = new URL(origin);
  } catch {
    return false;
  }

  if (parsed.origin !== origin || parsed.username || parsed.password) {
    return false;
  }

  // Allow HTTPS *.github.io (including https://autopartsindiaofficial.github.io)
  if (
    parsed.protocol === 'https:' &&
    parsed.port === '' &&
    (parsed.hostname === 'github.io' || parsed.hostname.endsWith('.github.io'))
  ) {
    return true;
  }

  // Allow https://autoparts-india.ai.studio and any origins listed in ALLOWED_ORIGINS
  const allowedOrigins = parseConfiguredAllowedOrigins();
  if (allowedOrigins.has(parsed.origin)) {
    return true;
  }

  // Allow same-origin requests (e.g., Cloud Run / AI Studio preview / local dev)
  const forwardedHost = (req.headers['x-forwarded-host'] || '').toString().split(',')[0].trim();
  const requestHost = forwardedHost || (req.headers.host || '').toString().trim();
  if (requestHost && parsed.host.toLowerCase() === requestHost.toLowerCase()) {
    return true;
  }

  return false;
}

function timingSafeHexEqual(expectedHex, providedHex) {
  if (typeof expectedHex !== 'string' || typeof providedHex !== 'string') {
    return false;
  }
  if (!/^[a-fA-F0-9]+$/.test(expectedHex) || !/^[a-fA-F0-9]+$/.test(providedHex)) {
    return false;
  }
  if (expectedHex.length !== providedHex.length || expectedHex.length % 2 !== 0) {
    return false;
  }
  const expectedBuf = Buffer.from(expectedHex, 'hex');
  const providedBuf = Buffer.from(providedHex, 'hex');
  if (expectedBuf.length !== providedBuf.length) {
    return false;
  }
  return crypto.timingSafeEqual(expectedBuf, providedBuf);
}

// Strict CORS middleware for /api/razorpay/* (never uses wildcard *)
app.use('/api/razorpay', (req, res, next) => {
  res.setHeader('Vary', 'Origin');

  // Webhook is server-to-server authenticated via HMAC-SHA256 signature
  if (req.path === '/webhook') {
    return next();
  }

  const origin = req.headers.origin;
  if (origin) {
    if (!isAllowedRazorpayOrigin(origin, req)) {
      return res.status(403).json({ error: 'Origin not allowed' });
    }
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    res.setHeader('Access-Control-Max-Age', '600');
  }

  if (req.method === 'OPTIONS') {
    return res.status(204).end();
  }

  return next();
});

// e) POST /api/razorpay/webhook — MUST read raw JSON body before express.json()
app.post(
  '/api/razorpay/webhook',
  express.raw({ type: 'application/json', limit: '256kb' }),
  (req, res) => {
    const { webhookSecret } = getRazorpayCredentials();
    if (!webhookSecret) {
      return res.status(503).json({ error: 'Razorpay webhook secret is not configured.' });
    }

    const signature = (req.headers['x-razorpay-signature'] || '').toString().trim();
    if (!signature || !/^[a-fA-F0-9]{64}$/.test(signature)) {
      return res.status(400).json({ error: 'Missing or invalid webhook signature header.' });
    }

    if (!Buffer.isBuffer(req.body) || req.body.length === 0) {
      return res.status(400).json({ error: 'Empty webhook payload.' });
    }

    const expectedSignature = crypto
      .createHmac('sha256', webhookSecret)
      .update(req.body)
      .digest('hex');

    if (!timingSafeHexEqual(expectedSignature, signature)) {
      return res.status(400).json({ error: 'Invalid webhook signature.' });
    }

    let payload;
    try {
      payload = JSON.parse(req.body.toString('utf8'));
    } catch {
      return res.status(400).json({ error: 'Malformed webhook JSON.' });
    }

    const eventType = typeof payload?.event === 'string' ? payload.event : 'unknown';

    if (eventType === 'payment.captured') {
      const paymentEntity = payload?.payload?.payment?.entity;
      const orderId = typeof paymentEntity?.order_id === 'string' ? paymentEntity.order_id : null;
      const paymentId = typeof paymentEntity?.id === 'string' ? paymentEntity.id : null;
      const amountPaise = Number.isInteger(paymentEntity?.amount) ? paymentEntity.amount : null;

      if (orderId) {
        const existing = orderStore.get(orderId);
        if (existing) {
          existing.status = 'captured';
          existing.paymentId = paymentId || existing.paymentId;
          existing.capturedAt = new Date().toISOString();
          if (amountPaise !== null) {
            existing.amountPaise = amountPaise;
            existing.amountInr = amountPaise / 100;
          }
          orderStore.set(orderId, existing);
        } else {
          saveOrderRecord(orderId, {
            orderId,
            paymentId,
            service: paymentEntity?.notes?.service || 'AutoParts India Service',
            planId: paymentEntity?.notes?.planId || 'unknown',
            amountPaise,
            amountInr: amountPaise !== null ? amountPaise / 100 : null,
            currency: paymentEntity?.currency || 'INR',
            receipt: orderId,
            status: 'captured',
            capturedAt: new Date().toISOString()
          });
        }
      }

      console.log(`[Razorpay Webhook] payment.captured processed for order=${orderId || 'n/a'} payment=${paymentId || 'n/a'}`);
    }

    return res.status(200).json({ received: true, event: eventType });
  }
);

// JSON parser for remaining Razorpay API routes
const razorpayJsonParser = express.json({ limit: '32kb' });

// a) GET /api/razorpay/config — never exposes RAZORPAY_KEY_SECRET
app.get('/api/razorpay/config', (_req, res) => {
  const { configured, keyId } = getRazorpayCredentials();
  res.setHeader('Cache-Control', 'no-store');
  return res.json({
    configured,
    keyId: configured ? keyId : null
  });
});

// b) GET /api/razorpay/plans — returns authoritative server-side plans
app.get('/api/razorpay/plans', (_req, res) => {
  res.setHeader('Cache-Control', 'public, max-age=300');
  return res.json({
    currency: 'INR',
    plans: Object.values(PAYMENT_PLANS)
  });
});

// c) POST /api/razorpay/create-order
app.post('/api/razorpay/create-order', razorpayJsonParser, async (req, res) => {
  const { configured, keyId, keySecret } = getRazorpayCredentials();
  if (!configured) {
    return res.status(503).json({
      error: 'Online payments are currently being activated. Please contact autopartsindia7@gmail.com for immediate assistance.'
    });
  }

  const body = req.body && typeof req.body === 'object' ? req.body : {};
  const fullName = typeof body.fullName === 'string' ? body.fullName.trim() : '';
  const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
  const rawPhone = typeof body.phone === 'string' ? body.phone.replace(/[\s-]/g, '') : '';
  const planId = typeof body.planId === 'string' ? body.planId.trim() : '';
  const reference = typeof body.reference === 'string' ? body.reference.trim() : '';

  if (fullName.length < 2 || fullName.length > 100) {
    return res.status(400).json({ error: 'Please enter your full name (2 to 100 characters).' });
  }

  if (!email || email.length > 120 || !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) {
    return res.status(400).json({ error: 'Please enter a valid email address.' });
  }

  if (!/^[6-9]\d{9}$/.test(rawPhone)) {
    return res.status(400).json({ error: 'Please enter a valid 10-digit Indian mobile number.' });
  }

  if (!Object.prototype.hasOwnProperty.call(PAYMENT_PLANS, planId)) {
    return res.status(400).json({ error: 'Please select a valid AutoParts India service plan.' });
  }

  if (reference.length > 140) {
    return res.status(400).json({ error: 'Vehicle / Part Reference must be 140 characters or fewer.' });
  }

  const plan = PAYMENT_PLANS[planId];
  let amountInr;
  let amountPaise;

  if (plan.type === 'custom') {
    const rawCustom = body.customAmount;
    const isStringInt = typeof rawCustom === 'string' && /^\d+$/.test(rawCustom.trim());
    const isNumInt = typeof rawCustom === 'number' && Number.isInteger(rawCustom);
    if (!isStringInt && !isNumInt) {
      return res.status(400).json({ error: 'Custom amount must be a whole rupee amount between ₹1 and ₹5,00,000.' });
    }
    const parsedRupees = isNumInt ? rawCustom : Number.parseInt(rawCustom.trim(), 10);
    if (!Number.isInteger(parsedRupees) || parsedRupees < 1 || parsedRupees > 500000) {
      return res.status(400).json({ error: 'Custom amount must be between ₹1 and ₹5,00,000.' });
    }
    amountInr = parsedRupees;
    amountPaise = parsedRupees * 100;
  } else {
    amountInr = plan.amountInr;
    amountPaise = plan.amountPaise;
  }

  const receipt = `ap_${Date.now().toString(36)}_${crypto.randomBytes(4).toString('hex')}`;
  const authHeader = `Basic ${Buffer.from(`${keyId}:${keySecret}`).toString('base64')}`;

  try {
    const rzpResponse = await fetch(RAZORPAY_ORDERS_API, {
      method: 'POST',
      headers: {
        Authorization: authHeader,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        amount: amountPaise,
        currency: 'INR',
        receipt,
        notes: {
          planId: plan.id,
          service: plan.name,
          customerName: fullName,
          email,
          phone: rawPhone,
          reference: reference || 'None'
        }
      })
    });

    const rzpData = await rzpResponse.json().catch(() => ({}));
    if (!rzpResponse.ok || !rzpData?.id) {
      const gatewayMessage =
        typeof rzpData?.error?.description === 'string'
          ? rzpData.error.description
          : 'Unable to initialize Razorpay order. Please try again.';
      return res.status(502).json({ error: gatewayMessage });
    }

    const orderRecord = {
      orderId: rzpData.id,
      planId: plan.id,
      service: plan.name,
      amountPaise: rzpData.amount,
      amountInr: rzpData.amount / 100,
      currency: rzpData.currency || 'INR',
      receipt: rzpData.receipt || receipt,
      customerName: fullName,
      email,
      phone: rawPhone,
      reference,
      status: 'created',
      createdAt: new Date().toISOString()
    };

    saveOrderRecord(rzpData.id, orderRecord);

    return res.status(201).json({
      orderId: orderRecord.orderId,
      amount: orderRecord.amountPaise,
      amountInr: orderRecord.amountInr,
      currency: orderRecord.currency,
      keyId,
      receipt: orderRecord.receipt,
      planId: orderRecord.planId,
      service: orderRecord.service,
      prefill: {
        name: fullName,
        email,
        contact: rawPhone
      }
    });
  } catch (err) {
    console.error('[Razorpay Create Order] Network error:', err?.message || 'Unknown error');
    return res.status(502).json({
      error: 'Could not reach Razorpay servers right now. Please try again in a moment.'
    });
  }
});

// d) POST /api/razorpay/verify-payment
app.post('/api/razorpay/verify-payment', razorpayJsonParser, (req, res) => {
  const { configured, keySecret } = getRazorpayCredentials();
  if (!configured) {
    return res.status(503).json({
      verified: false,
      error: 'Payment verification is not configured on the server.'
    });
  }

  const body = req.body && typeof req.body === 'object' ? req.body : {};
  const orderId = typeof body.razorpay_order_id === 'string' ? body.razorpay_order_id.trim() : '';
  const paymentId = typeof body.razorpay_payment_id === 'string' ? body.razorpay_payment_id.trim() : '';
  const signature = typeof body.razorpay_signature === 'string' ? body.razorpay_signature.trim() : '';

  if (!/^order_[A-Za-z0-9]+$/.test(orderId)) {
    return res.status(400).json({ verified: false, error: 'Invalid Razorpay order ID.' });
  }
  if (!/^pay_[A-Za-z0-9]+$/.test(paymentId)) {
    return res.status(400).json({ verified: false, error: 'Invalid Razorpay payment ID.' });
  }
  if (!/^[a-fA-F0-9]{64}$/.test(signature)) {
    return res.status(400).json({ verified: false, error: 'Invalid payment signature format.' });
  }

  const expectedSignature = crypto
    .createHmac('sha256', keySecret)
    .update(`${orderId}|${paymentId}`)
    .digest('hex');

  if (!timingSafeHexEqual(expectedSignature, signature)) {
    return res.status(400).json({
      verified: false,
      error: 'Payment signature verification failed. Please contact autopartsindia7@gmail.com with your payment reference.'
    });
  }

  const verifiedAt = new Date().toISOString();
  const stored = orderStore.get(orderId);
  if (stored) {
    stored.status = 'verified';
    stored.paymentId = paymentId;
    stored.verifiedAt = verifiedAt;
    orderStore.set(orderId, stored);
  }

  return res.status(200).json({
    verified: true,
    service: stored?.service || 'AutoParts India Service',
    paymentId,
    orderId,
    amountPaise: stored?.amountPaise ?? null,
    amountInr: stored?.amountInr ?? null,
    currency: stored?.currency || 'INR',
    receipt: stored?.receipt || orderId,
    verifiedAt
  });
});

// Case-insensitive URL normalization for /Auto-parts-india/ variants (301 permanent redirect)
app.use((req, res, next) => {
  const match = req.path.match(/^\/auto-parts-india(\/.*)?$/i);
  if (match) {
    const suffix = match[1] || '/';
    const safeSuffix = '/' + suffix.replace(/^\/+/, '');
    const expectedPath = '/Auto-parts-india' + safeSuffix;
    if (req.path !== expectedPath) {
      const qIdx = req.originalUrl.indexOf('?');
      const query = qIdx >= 0 ? req.originalUrl.slice(qIdx) : '';
      return res.redirect(301, expectedPath + query);
    }
  }
  return next();
});

// Register APK mime type
express.static.mime.define({ 'application/vnd.android.package-archive': ['apk'] });

// Robust chunked streaming with HTTP 206 Range support for mobile Chrome
app.get(['/Auto_Parts_India.apk', '/download', '/download-apk'], (req, res) => {
  const apkPath = path.join(__dirname, 'Auto_Parts_India.apk');
  if (!fs.existsSync(apkPath)) {
    return res.status(404).send('APK file not found');
  }

  const stat = fs.statSync(apkPath);
  const fileSize = stat.size;
  const range = req.headers.range;

  if (range) {
    const parts = range.replace(/bytes=/, '').split('-');
    const start = Number.parseInt(parts[0], 10);
    const end = parts[1] ? Number.parseInt(parts[1], 10) : fileSize - 1;
    if (Number.isNaN(start) || Number.isNaN(end) || start < 0 || end >= fileSize || start > end) {
      res.setHeader('Content-Range', `bytes */${fileSize}`);
      return res.status(416).end();
    }
    const chunksize = end - start + 1;
    const file = fs.createReadStream(apkPath, { start, end });
    res.writeHead(206, {
      'Content-Range': `bytes ${start}-${end}/${fileSize}`,
      'Accept-Ranges': 'bytes',
      'Content-Length': chunksize,
      'Content-Type': 'application/vnd.android.package-archive',
      'Content-Disposition': 'attachment; filename="Auto_Parts_India.apk"'
    });
    return file.pipe(res);
  }

  res.writeHead(200, {
    'Content-Length': fileSize,
    'Content-Type': 'application/vnd.android.package-archive',
    'Content-Disposition': 'attachment; filename="Auto_Parts_India.apk"',
    'Accept-Ranges': 'bytes'
  });
  return fs.createReadStream(apkPath).pipe(res);
});

// Safe static serving: ONLY /assets, /favicon.ico, /privacy.html, and /index.html (never server.js, package.json, or .env)
const assetsStaticMiddleware = express.static(path.join(__dirname, 'assets'), {
  dotfiles: 'ignore',
  index: false,
  maxAge: '1h'
});

app.use('/assets', assetsStaticMiddleware);
app.use('/Auto-parts-india/assets', assetsStaticMiddleware);

app.get(['/favicon.ico', '/Auto-parts-india/favicon.ico'], (_req, res) => {
  const faviconPath = path.join(__dirname, 'favicon.ico');
  if (!fs.existsSync(faviconPath)) {
    return res.status(404).end();
  }
  res.setHeader('Content-Type', 'image/x-icon');
  res.setHeader('Cache-Control', 'public, max-age=86400');
  return res.sendFile(faviconPath);
});

app.get(['/privacy.html', '/Auto-parts-india/privacy.html'], (_req, res) => {
  return res.sendFile(path.join(__dirname, 'privacy.html'));
});

app.get(['/', '/index.html', '/Auto-parts-india/', '/Auto-parts-india/index.html'], (_req, res) => {
  return res.sendFile(path.join(__dirname, 'index.html'));
});

// Reject all other paths so sensitive server/project files can never be read
app.use((_req, res) => {
  return res.status(404).send('Not Found');
});

app.listen(PORT, HOST, () => {
  console.log(`AutoParts India server running on http://${HOST}:${PORT}`);
});
