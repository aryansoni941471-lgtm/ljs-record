const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const path = require('path');
const cron = require('node-cron');
const nodemailer = require('nodemailer');
const multer = require('multer');
const fs = require('fs');
const os = require('os');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
require('dotenv').config();
const { db, supabase, fixAllSequences } = require('./supabase-db');

// ============================================
// SECURITY #1: BRUTE-FORCE PROTECTION (In-Memory, Vercel-safe)
// ============================================
const loginAttempts = new Map(); // key: ip -> { count, lockedUntil }

function checkBruteForce(ip) {
    const now = Date.now();
    const rec = loginAttempts.get(ip) || { count: 0, lockedUntil: 0 };
    if (rec.lockedUntil > now) {
        const mins = Math.ceil((rec.lockedUntil - now) / 60000);
        return { blocked: true, mins };
    }
    return { blocked: false };
}

function recordFailedLogin(ip) {
    const rec = loginAttempts.get(ip) || { count: 0, lockedUntil: 0 };
    rec.count += 1;
    if (rec.count >= 5) {
        rec.lockedUntil = Date.now() + 15 * 60 * 1000; // 15 min lockout
        rec.count = 0;
        console.warn(`[Security] IP ${ip} locked for 15 min after 5 failed login attempts.`);
    }
    loginAttempts.set(ip, rec);
}

function clearFailedLogin(ip) {
    loginAttempts.delete(ip);
}

// Session & Auth Token Configuration
const AUTH_SECRET = process.env.AUTH_SECRET || 'ljs_jewellers_secret_key_2026';

function generateAuthToken(role) {
    const expiresAt = Date.now() + (24 * 60 * 60 * 1000); // 24 hours validity
    const payload = `${role}:${expiresAt}`;
    const signature = crypto.createHmac('sha256', AUTH_SECRET).update(payload).digest('hex');
    return `${Buffer.from(payload).toString('base64')}.${signature}`;
}

function verifyAuthToken(token) {
    if (!token || typeof token !== 'string' || !token.includes('.')) return null;
    try {
        const [payloadB64, signature] = token.split('.');
        const payload = Buffer.from(payloadB64, 'base64').toString('utf8');
        const expectedSig = crypto.createHmac('sha256', AUTH_SECRET).update(payload).digest('hex');
        if (signature !== expectedSig) return null;
        const [role, expiresAtStr] = payload.split(':');
        const expiresAt = parseInt(expiresAtStr, 10);
        if (Date.now() > expiresAt) return null;
        return { role, expiresAt };
    } catch(e) {
        return null;
    }
}

// --- Security: Visual CAPTCHA Generator & Verifier ---
function generateCaptchaSvg() {
    const chars = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ';
    let text = '';
    for (let i = 0; i < 5; i++) {
        text += chars.charAt(Math.floor(Math.random() * chars.length));
    }
    const width = 160;
    const height = 48;
    let svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" style="background:#0f172a; border-radius:8px; border:1px solid #d4af37; user-select:none;">`;
    
    // Background noise lines
    for (let i = 0; i < 4; i++) {
        const x1 = Math.floor(Math.random() * width);
        const y1 = Math.floor(Math.random() * height);
        const x2 = Math.floor(Math.random() * width);
        const y2 = Math.floor(Math.random() * height);
        svg += `<line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" stroke="rgba(212,175,55,0.3)" stroke-width="1.5" />`;
    }
    
    // Wavy rotated characters with contrasting colors
    const colors = ['#f59e0b', '#fbbf24', '#d4af37', '#38bdf8', '#a78bfa'];
    for (let i = 0; i < text.length; i++) {
        const char = text[i];
        const x = 20 + i * 26;
        const y = 32 + (Math.random() * 6 - 3);
        const rot = Math.floor(Math.random() * 24 - 12);
        const col = colors[i % colors.length];
        svg += `<text x="${x}" y="${y}" fill="${col}" font-size="24" font-family="'Courier New', monospace" font-weight="900" transform="rotate(${rot} ${x} ${y})">${char}</text>`;
    }
    svg += '</svg>';

    const exp = Date.now() + 10 * 60 * 1000; // 10 minutes
    const tokenData = `${exp}:${text.toUpperCase()}`;
    const sig = crypto.createHmac('sha256', AUTH_SECRET).update(tokenData).digest('hex');
    const token = `${exp}:${sig}`;

    return { svg, token, text };
}

function verifyCaptcha(token, inputCode) {
    if (!token || !inputCode) return false;
    const parts = token.split(':');
    if (parts.length !== 2) return false;
    const [expStr, sig] = parts;
    const exp = parseInt(expStr, 10);
    if (isNaN(exp) || Date.now() > exp) return false;

    const expectedSig = crypto.createHmac('sha256', AUTH_SECRET).update(`${exp}:${String(inputCode).trim().toUpperCase()}`).digest('hex');
    return sig === expectedSig;
}

// --- Security: Stateless MFA (Multi-Factor Authentication) Challenge Tokens ---
function signMfaChallenge({ customerId, otp, phone, email, name }) {
    const expiresAt = Date.now() + 10 * 60 * 1000; // 10 minutes
    const otpHash = crypto.createHmac('sha256', AUTH_SECRET).update(`${customerId}:${otp}:${expiresAt}`).digest('hex');
    const payload = JSON.stringify({
        cid: customerId,
        exp: expiresAt,
        h: otpHash,
        p: phone ? phone.slice(-4) : '',
        e: email ? email.replace(/(.{2})(.*)(@.*)/, '$1***$3') : '',
        n: name
    });
    const b64 = Buffer.from(payload).toString('base64url');
    const sig = crypto.createHmac('sha256', AUTH_SECRET).update(b64).digest('base64url');
    return `${b64}.${sig}`;
}

function verifyMfaChallenge(mfaToken, inputOtp) {
    if (!mfaToken || typeof mfaToken !== 'string') return { valid: false, error: 'Missing security token. Please log in again.' };
    const parts = mfaToken.split('.');
    if (parts.length !== 2) return { valid: false, error: 'Invalid security token format.' };

    const [b64, sig] = parts;
    const expectedSig = crypto.createHmac('sha256', AUTH_SECRET).update(b64).digest('base64url');
    if (sig !== expectedSig) {
        return { valid: false, error: 'Security token signature mismatch. Please log in again.' };
    }

    let payload;
    try {
        payload = JSON.parse(Buffer.from(b64, 'base64url').toString('utf8'));
    } catch (e) {
        return { valid: false, error: 'Malformed security token. Please log in again.' };
    }

    if (!payload.cid || !payload.exp || !payload.h) {
        return { valid: false, error: 'Incomplete security token data.' };
    }

    if (Date.now() > payload.exp) {
        return { valid: false, error: 'OTP has expired. Please click Resend OTP or log in again.' };
    }

    const expectedHash = crypto.createHmac('sha256', AUTH_SECRET).update(`${payload.cid}:${String(inputOtp).trim()}:${payload.exp}`).digest('hex');
    if (payload.h !== expectedHash) {
        return { valid: false, error: 'Incorrect OTP code. Please enter the correct 6-digit code.' };
    }

    return { valid: true, customerId: payload.cid, payload };
}


// Password security helpers
function isBcryptHash(str) {
    return typeof str === 'string' && (str.startsWith('$2a$') || str.startsWith('$2b$') || str.startsWith('$2y$'));
}

function hashPassword(password) {
    if (!password) return '';
    if (isBcryptHash(password)) return password;
    return bcrypt.hashSync(password.toString().trim(), 10);
}

function verifyPassword(inputPassword, storedPassword) {
    if (!inputPassword || !storedPassword) return false;
    const cleanInput = inputPassword.toString().trim();
    if (isBcryptHash(storedPassword)) {
        return bcrypt.compareSync(cleanInput, storedPassword);
    }
    return cleanInput === storedPassword.toString().trim();
}

function migrateLegacyPasswords() {
    db.all('SELECT id, password FROM customers', [], (err, rows) => {
        if (err || !rows) return;
        rows.forEach(cust => {
            if (cust.password && !isBcryptHash(cust.password)) {
                const hashed = hashPassword(cust.password);
                db.run('UPDATE customers SET password = ? WHERE id = ?', [hashed, cust.id]);
            }
        });
    });
}

const app = express();
const PORT = process.env.PORT || 3001;

function getLocalIpAddress() {
    const interfaces = os.networkInterfaces();
    for (const name of Object.keys(interfaces)) {
        for (const iface of interfaces[name]) {
            if (iface.family === 'IPv4' && !iface.internal) {
                return iface.address;
            }
        }
    }
    return 'localhost';
}

// Multer Setup for Photo Uploads (local temp storage)
const storage = multer.memoryStorage(); // Use memory storage, upload to Supabase Storage
const upload = multer({ storage: storage });

// ============================================
// SECURITY #3: HELMET — HTTP Security Headers
// ============================================
app.use(helmet({
    contentSecurityPolicy: false,       // Disabled: app uses inline scripts/styles
    crossOriginEmbedderPolicy: false,   // Disabled: needed for external fonts/images
}));

// ============================================
// SECURITY #2: RATE LIMITING
// ============================================
// General API: 150 requests per minute per IP
app.use('/api/', rateLimit({
    windowMs: 60 * 1000,
    max: 150,
    standardHeaders: true,
    legacyHeaders: false,
    message: { success: false, error: 'Too many requests. Please slow down and try again in a minute.' }
}));

// Auth endpoints: max 10 attempts per 15 minutes per IP
const authRateLimit = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 10,
    standardHeaders: true,
    legacyHeaders: false,
    message: { success: false, error: 'Too many login attempts. Please try again after 15 minutes.' }
});
app.use('/api/auth/login', authRateLimit);
app.use('/api/portal/login', authRateLimit);
app.use('/api/portal/verify-otp', authRateLimit);
app.use('/api/portal/resend-otp', authRateLimit);

// Middleware
app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname)));
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));

// Serve Landing Page (index.html) on root route
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'index.html'));
});

// Direct Page Route Aliases
app.get('/admin', (req, res) => {
    res.sendFile(path.join(__dirname, 'admin.html'));
});

app.get('/portal', (req, res) => {
    res.sendFile(path.join(__dirname, 'portal.html'));
});

app.get('/passbook', (req, res) => {
    res.sendFile(path.join(__dirname, 'passbook.html'));
});

app.get('/ledger', (req, res) => {
    res.sendFile(path.join(__dirname, 'interest-ledger.html'));
});

app.get('/orders', (req, res) => {
    res.sendFile(path.join(__dirname, 'orders.html'));
});

app.get('/audit-log', (req, res) => {
    res.sendFile(path.join(__dirname, 'audit-log.html'));
});

// ============================================
// ADMIN SECURITY ACTIVITY / AUDIT LOG ENGINE
// ============================================
const AUDIT_LOGS_KEY = 'admin_audit_logs_json';
const AUDIT_LOGS_MAX = 500;
let cachedAuditLogs = [];

async function getAuditLogsFromDB() {
    try {
        const rows = await dbAllPromise(`SELECT key, value FROM settings WHERE key IN ('admin_audit_logs_json')`, []);
        if (rows && rows.length > 0 && rows[0].value) {
            const parsed = JSON.parse(rows[0].value);
            if (Array.isArray(parsed)) {
                cachedAuditLogs = parsed;
                return parsed;
            }
        }
    } catch (e) {
        console.error('[Audit Log Load Error]:', e.message);
    }
    return cachedAuditLogs;
}

async function saveAuditLogsToDB(logs) {
    const trimmed = Array.isArray(logs) ? logs.slice(0, AUDIT_LOGS_MAX) : [];
    const jsonVal = JSON.stringify(trimmed);
    await dbRunPromise(
        `INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = ?`,
        [AUDIT_LOGS_KEY, jsonVal, jsonVal]
    );
    cachedAuditLogs = trimmed;
    return trimmed;
}

function getClientIp(req) {
    const xff = req.headers['x-forwarded-for'];
    if (xff) return String(xff).split(',')[0].trim();
    return (req.ip || req.socket?.remoteAddress || 'unknown').replace('::ffff:', '');
}

function sanitizeAuditDetails(obj) {
    if (!obj || typeof obj !== 'object') return '';
    const sensitive = /password|pin|otp|token|secret|captcha|aadhar|card/i;
    const parts = [];
    for (const [k, v] of Object.entries(obj)) {
        if (sensitive.test(k)) continue;
        if (v === undefined || v === null || v === '') continue;
        let valStr = '';
        if (Array.isArray(v)) {
            valStr = `${v.length} item(s)`;
        } else if (typeof v === 'object') {
            continue;
        } else {
            valStr = String(v).trim().slice(0, 80);
        }
        parts.push(`${k}: ${valStr}`);
        if (parts.length >= 6) break;
    }
    return parts.join(' | ');
}

function describeAuditEvent(method, pathOnly, reqBody, resBody) {
    const m = method.toUpperCase();
    const p = pathOnly;
    const b = reqBody || {};
    const r = resBody && typeof resBody === 'object' ? resBody : {};

    // Skip read-only / noisy / internal endpoints
    if (m === 'GET' || m === 'HEAD' || m === 'OPTIONS') return null;
    if (p.startsWith('/api/audit-logs') && p !== '/api/audit-logs/clear') return null;
    if (p === '/api/auth/verify' || p === '/api/admin/assistant') return null;
    if (p === '/api/portal/resend-otp' || p === '/api/portal/verify-otp') return null;

    if (p === '/api/auth/login') {
        return { category: 'Security', action: 'Admin / Staff Login', severity: 'info', actorOverride: r.role || 'admin', details: `Role: ${r.role || 'unknown'}` };
    }
    if (p === '/api/portal/change-password') {
        return { category: 'Security', action: 'Customer Changed Portal Password', severity: 'warning', actorOverride: 'customer', details: `Customer ID: #${b.customer_id || '?'}` };
    }
    if (p === '/api/daily-rates' && m === 'POST') {
        return {
            category: 'Rate Change',
            action: 'Gold & Silver Rate Updated',
            severity: 'warning',
            details: `24K: ₹${b.gold24k || b.gold_24k || '-'} | 22K: ₹${b.gold22k || b.gold_22k || '-'} | 20K: ₹${b.gold20k || b.gold_20k || '-'} | 18K: ₹${b.gold18k || b.gold_18k || '-'} | Silver: ₹${b.silver || '-'}`
        };
    }
    if (p === '/api/daily-rates/broadcast') {
        return { category: 'Rate Change', action: 'Daily Rate Email Broadcast Sent', severity: 'info', details: r.message || 'Broadcast sent to registered customers' };
    }
    if (p === '/api/settings/rate') {
        return { category: 'Rate Change', action: 'Default Interest Rate Updated', severity: 'warning', details: `New Rate: ${b.rate || b.interest_rate || '-'}%` };
    }
    if (p === '/api/shop-status' && m === 'POST') {
        return {
            category: 'Shop Status',
            action: b.is_open ? 'Shop Marked OPEN' : 'Shop Marked CLOSED',
            severity: 'info',
            details: b.custom_message ? `Msg: "${String(b.custom_message).slice(0, 90)}"` : 'Status toggled'
        };
    }
    if (p === '/api/online-pay-settings' && m === 'POST') {
        return {
            category: 'Portal/Pay Control',
            action: 'Global Online Pay Mode Changed',
            severity: 'warning',
            details: `Mode: ${String(b.mode || (r.settings && r.settings.mode) || '-').toUpperCase()}${b.max_online_amount !== undefined ? ` | Max Limit: ₹${b.max_online_amount}` : ''}`
        };
    }
    let match;
    if ((match = p.match(/^\/api\/customers\/(\d+)\/online-pay$/))) {
        return {
            category: 'Portal/Pay Control',
            action: b.allowed ? 'Customer Online Pay ON' : 'Customer Online Pay OFF',
            severity: 'info',
            details: `Customer ID: #${match[1]}`
        };
    }
    if (p === '/api/portal-access-settings' && m === 'POST') {
        return {
            category: 'Portal/Pay Control',
            action: 'Global Portal Access Mode Changed',
            severity: 'warning',
            details: `Mode: ${String(b.mode || (r.settings && r.settings.mode) || '-').toUpperCase()}`
        };
    }
    if ((match = p.match(/^\/api\/customers\/(\d+)\/portal-access$/))) {
        return {
            category: 'Portal/Pay Control',
            action: b.allowed ? 'Customer Portal Access ON' : 'Customer Portal Access OFF',
            severity: 'warning',
            details: `Customer ID: #${match[1]}`
        };
    }
    if ((match = p.match(/^\/api\/customers\/(\d+)\/portal-status$/))) {
        const isOn = b.portal_active === 1 || b.portal_active === true;
        return {
            category: 'Portal/Pay Control',
            action: isOn ? 'Customer Portal Activated' : 'Customer Portal Deactivated',
            severity: 'warning',
            details: `Customer ID: #${match[1]}`
        };
    }
    if ((match = p.match(/^\/api\/customers\/(\d+)\/reset-pin$/))) {
        return { category: 'Security', action: 'Customer Login PIN Reset', severity: 'warning', details: `Customer ID: #${match[1]}` };
    }
    if (p === '/api/customers' && m === 'POST') {
        return { category: 'Customers', action: 'New Customer Added', severity: 'info', details: `${b.name || 'Customer'} (${b.phone || 'N/A'})` };
    }
    if ((match = p.match(/^\/api\/customers\/(\d+)$/)) && m === 'DELETE') {
        return { category: 'Customers', action: 'Customer Record Deleted', severity: 'critical', details: `Deleted Customer ID: #${match[1]}` };
    }
    if ((match = p.match(/^\/api\/customers\/(\d+)\/pawn$/)) && m === 'POST') {
        return {
            category: 'Girvi / Pawns',
            action: 'New Girvi (Pawn) Added',
            severity: 'info',
            details: `Customer #${match[1]} | Item: ${b.description || b.item_name || '-'} | ₹${b.amount || b.principal_amount || '-'}`
        };
    }
    if ((match = p.match(/^\/api\/customers\/(\d+)\/pawn\/(\d+)\/release$/))) {
        return {
            category: 'Girvi / Pawns',
            action: 'Girvi Item Released',
            severity: 'warning',
            details: `Customer #${match[1]} | Pawn #${match[2]}${b.interestPaid ? ` | Interest: ₹${b.interestPaid}` : ''}`
        };
    }
    if ((match = p.match(/^\/api\/customers\/(\d+)\/pawn\/(\d+)\/melt$/))) {
        return {
            category: 'Girvi / Pawns',
            action: 'Girvi Item Marked Melted',
            severity: 'critical',
            details: `Customer #${match[1]} | Pawn #${match[2]}`
        };
    }
    if ((match = p.match(/^\/api\/customers\/(\d+)\/pawn\/(\d+)\/renew$/))) {
        return {
            category: 'Girvi / Pawns',
            action: 'Girvi Pawn Renewed',
            severity: 'warning',
            details: `Customer #${match[1]} | Pawn #${match[2]}`
        };
    }
    if ((match = p.match(/^\/api\/pawns\/(\d+)\/portal-visibility$/))) {
        return {
            category: 'Girvi / Pawns',
            action: 'Pawn Portal Visibility Changed',
            severity: 'info',
            details: `Pawn #${match[1]} | ${sanitizeAuditDetails(b)}`
        };
    }
    if ((match = p.match(/^\/api\/pawns\/(\d+)\/payments$/)) && m === 'POST') {
        return {
            category: 'Payments',
            action: 'Girvi Payment Recorded',
            severity: 'info',
            details: `Pawn #${match[1]} | Amount: ₹${b.amount || b.payment_amount || '-'} | Type: ${b.payment_type || b.type || '-'}`
        };
    }
    if (p === '/api/bills' && m === 'POST') {
        return {
            category: 'Bills',
            action: 'New Jewellery Bill Created',
            severity: 'info',
            details: `Customer: ${b.customer_name || '-'} | Total: ₹${b.grand_total || b.total_amount || '-'}`
        };
    }
    if ((match = p.match(/^\/api\/bills\/(\d+)$/)) && m === 'DELETE') {
        return { category: 'Bills', action: 'Jewellery Bill Deleted', severity: 'critical', details: `Deleted Bill ID: #${match[1]}` };
    }
    if (p === '/api/orders' && m === 'POST') {
        return {
            category: 'Shaadi Orders',
            action: 'New Shaadi / Advance Order Created',
            severity: 'info',
            details: `Customer: ${b.customer_name || '-'} | Est: ₹${b.estimated_total || '-'} | Adv: ₹${b.advance_paid || 0}`
        };
    }
    if ((match = p.match(/^\/api\/orders\/(\d+)$/)) && m === 'PUT') {
        return { category: 'Shaadi Orders', action: 'Shaadi Order Updated', severity: 'info', details: `Order #${match[1]} | ${sanitizeAuditDetails(b)}` };
    }
    if ((match = p.match(/^\/api\/orders\/(\d+)$/)) && m === 'DELETE') {
        return { category: 'Shaadi Orders', action: 'Shaadi Order Deleted', severity: 'critical', details: `Deleted Order #${match[1]}` };
    }
    if ((match = p.match(/^\/api\/orders\/(\d+)\/payments$/)) && m === 'POST') {
        return { category: 'Shaadi Orders', action: 'Order Jama Payment Added', severity: 'info', details: `Order #${match[1]} | Amount: ₹${b.amount || '-'}` };
    }
    if ((match = p.match(/^\/api\/orders\/(\d+)\/payments\/(\d+)$/)) && m === 'DELETE') {
        return { category: 'Shaadi Orders', action: 'Order Jama Payment Deleted', severity: 'critical', details: `Order #${match[1]} | Payment #${match[2]}` };
    }
    if (p === '/api/staff/submit') {
        return { category: 'Staff Approvals', action: 'Staff Submitted Entry for Approval', severity: 'info', details: sanitizeAuditDetails(b) };
    }
    if ((match = p.match(/^\/api\/admin\/approve\/(\d+)$/))) {
        return { category: 'Staff Approvals', action: 'Admin Approved Staff Entry', severity: 'info', details: `Approval ID: #${match[1]}` };
    }
    if ((match = p.match(/^\/api\/admin\/reject\/(\d+)$/))) {
        return { category: 'Staff Approvals', action: 'Admin Rejected Staff Entry', severity: 'warning', details: `Approval ID: #${match[1]}` };
    }
    return null;
}

async function appendAuditLog(entry) {
    try {
        const logs = await getAuditLogsFromDB();
        const item = {
            id: Date.now() + '-' + Math.floor(Math.random() * 1000),
            ts: new Date().toISOString(),
            actor: entry.actor || 'admin',
            category: entry.category || 'General',
            action: entry.action || 'Action',
            severity: entry.severity || 'info',
            details: String(entry.details || '').slice(0, 260),
            method: entry.method || '',
            path: entry.path || '',
            ip: entry.ip || ''
        };
        const next = [item, ...logs].slice(0, AUDIT_LOGS_MAX);
        await saveAuditLogsToDB(next);
        return item;
    } catch (e) {
        console.error('[Audit Log Write Error]:', e.message);
        return null;
    }
}

// Middleware: automatically log all key mutating API actions (only on success)
app.use((req, res, next) => {
    const method = req.method.toUpperCase();
    if (!['POST', 'PUT', 'DELETE'].includes(method)) return next();
    const pathOnly = (req.originalUrl || req.url || '').split('?')[0];
    if (!pathOnly.startsWith('/api/')) return next();
    if (pathOnly.startsWith('/api/audit-logs')) return next();

    const origJson = res.json.bind(res);
    let logged = false;
    res.json = function (body) {
        const statusCode = res.statusCode || 200;
        if (!logged && statusCode < 400) {
            const desc = describeAuditEvent(method, pathOnly, req.body, body);
            if (desc) {
                logged = true;
                const headerRole = String(req.headers['x-actor-role'] || '').toLowerCase();
                const actor = desc.actorOverride || (headerRole === 'staff' ? 'staff' : (headerRole === 'customer' ? 'customer' : 'admin'));
                const writePromise = appendAuditLog({
                    actor,
                    category: desc.category,
                    action: desc.action,
                    severity: desc.severity,
                    details: desc.details,
                    method,
                    path: pathOnly,
                    ip: getClientIp(req)
                });
                const timeoutPromise = new Promise(resolve => setTimeout(resolve, 1200));
                Promise.race([writePromise, timeoutPromise]).finally(() => {
                    origJson(body);
                });
                return res;
            }
        }
        return origJson(body);
    };
    next();
});

function getAdminTokenFromReq(req) {
    const authHdr = String(req.headers['authorization'] || '');
    if (authHdr.toLowerCase().startsWith('bearer ')) {
        return authHdr.slice(7).trim();
    }
    return String(req.headers['x-admin-token'] || '').trim();
}

function verifyAdminOwnerReq(req) {
    const token = getAdminTokenFromReq(req);
    const verified = verifyAuthToken(token);
    return !!(verified && verified.role === 'admin');
}

// GET /api/audit-logs (STRICTLY Admin Owner Only)
app.get('/api/audit-logs', async (req, res) => {
    if (!verifyAdminOwnerReq(req)) {
        return res.status(403).json({
            success: false,
            error: '🔒 Access Denied: Security Activity & Audit Log sirf Admin Owner ke liye hai.'
        });
    }
    try {
        const all = await getAuditLogsFromDB();
        const limit = Math.min(Math.max(parseInt(req.query.limit || '200', 10) || 200, 1), AUDIT_LOGS_MAX);
        const category = String(req.query.category || '').trim();
        const actor = String(req.query.actor || '').trim().toLowerCase();
        const search = String(req.query.search || '').trim().toLowerCase();

        let filtered = all;
        if (category && category !== 'all') {
            filtered = filtered.filter(l => String(l.category || '').toLowerCase() === category.toLowerCase());
        }
        if (actor && actor !== 'all') {
            filtered = filtered.filter(l => String(l.actor || '').toLowerCase() === actor);
        }
        if (search) {
            filtered = filtered.filter(l =>
                String(l.action || '').toLowerCase().includes(search) ||
                String(l.details || '').toLowerCase().includes(search) ||
                String(l.category || '').toLowerCase().includes(search) ||
                String(l.actor || '').toLowerCase().includes(search)
            );
        }

        const todayStr = new Date().toLocaleDateString('en-CA', { timeZone: 'Asia/Kolkata' });
        const stats = {
            total: all.length,
            today: all.filter(l => {
                try { return new Date(l.ts).toLocaleDateString('en-CA', { timeZone: 'Asia/Kolkata' }) === todayStr; }
                catch { return false; }
            }).length,
            critical: all.filter(l => l.severity === 'critical').length,
            staff: all.filter(l => l.actor === 'staff').length
        };

        res.json({ success: true, stats, logs: filtered.slice(0, limit) });
    } catch (err) {
        res.status(500).json({ success: false, error: err.message });
    }
});

// POST /api/audit-logs/clear (Owner Token + Master Admin PIN REQUIRED!)
app.post('/api/audit-logs/clear', async (req, res) => {
    if (!verifyAdminOwnerReq(req)) {
        return res.status(403).json({
            success: false,
            error: '🔒 Sirf Admin Owner hi Audit Log clear kar sakte hain.'
        });
    }
    const submittedPin = String((req.body && req.body.pin) || '').trim();
    const adminPass = String(process.env.ADMIN_PASS || '121965').trim();
    if (!submittedPin || submittedPin !== adminPass) {
        return res.status(401).json({
            success: false,
            error: '❌ Galat Master Admin PIN! Audit Log history clear nahi ki gayi.'
        });
    }
    try {
        const entry = {
            id: Date.now() + '-' + Math.floor(Math.random() * 1000),
            ts: new Date().toISOString(),
            actor: 'admin',
            category: 'Security',
            action: 'Audit Log Cleared by Admin Owner (PIN Verified)',
            severity: 'critical',
            details: 'Previous activity logs were cleared after Master PIN verification',
            method: 'POST',
            path: '/api/audit-logs/clear',
            ip: getClientIp(req)
        };
        await saveAuditLogsToDB([entry]);
        res.json({ success: true, logs: [entry] });
    } catch (err) {
        res.status(500).json({ success: false, error: err.message });
    }
});

// ============================================
// AUTHENTICATION & ACCESS CONTROL ENDPOINTS
// ============================================

// POST /api/auth/login - Staff & Admin Authentication
app.post('/api/auth/login', (req, res) => {
    // SECURITY: Brute-force check
    const ip = (req.headers['x-forwarded-for'] || req.ip || 'unknown').split(',')[0].trim();
    const bf = checkBruteForce(ip);
    if (bf.blocked) {
        console.warn(`[Security] Blocked login attempt from ${ip} — locked for ${bf.mins} more min.`);
        return res.status(429).json({
            success: false,
            error: `Too many failed attempts. Try again in ${bf.mins} minute${bf.mins > 1 ? 's' : ''}.`
        });
    }

    const { pin, username, password, role } = req.body;
    const adminPass = String(process.env.ADMIN_PASS || '121965').trim();
    const staffPin = String(process.env.STAFF_PIN || '1234').trim();
    const configuredAdmin = String(process.env.ADMIN_USER || 'jitendra').trim().toLowerCase();

    // 1. PIN-based Login (Touch/Keypad & Quick Entry)
    if (pin !== undefined && pin !== null && String(pin).trim() !== '') {
        const cleanPin = String(pin).trim();
        if (cleanPin === adminPass) {
            clearFailedLogin(ip);
            const token = generateAuthToken('admin');
            return res.json({ success: true, role: 'admin', name: 'Admin Owner', token });
        }
        if (cleanPin === staffPin) {
            clearFailedLogin(ip);
            const token = generateAuthToken('staff');
            return res.json({ success: true, role: 'staff', name: 'Staff Counter', token });
        }
        // Wrong PIN — record failure
        recordFailedLogin(ip);
        const rec = loginAttempts.get(ip) || { count: 0 };
        const remaining = Math.max(0, 5 - (rec.count || 0));
        return res.status(401).json({
            success: false,
            error: remaining > 0
                ? `Incorrect Security PIN! ${remaining} attempt${remaining !== 1 ? 's' : ''} remaining before lockout.`
                : 'Too many failed attempts. Account locked for 15 minutes.'
        });
    }

    // 2. Username/Password Login
    if (username && password) {
        const cleanUser = String(username).trim().toLowerCase();
        const cleanPass = String(password).trim();

        if (['admin', 'jitendra', 'owner', configuredAdmin].includes(cleanUser) && cleanPass === adminPass) {
            clearFailedLogin(ip);
            const token = generateAuthToken('admin');
            return res.json({ success: true, role: 'admin', name: 'Admin Owner', token });
        }
        if (cleanUser === 'staff' && cleanPass === staffPin) {
            clearFailedLogin(ip);
            const token = generateAuthToken('staff');
            return res.json({ success: true, role: 'staff', name: 'Staff Counter', token });
        }
        // Wrong credentials — record failure
        recordFailedLogin(ip);
        const rec2 = loginAttempts.get(ip) || { count: 0 };
        const remaining2 = Math.max(0, 5 - (rec2.count || 0));
        return res.status(401).json({
            success: false,
            error: remaining2 > 0
                ? `Invalid credentials. ${remaining2} attempt${remaining2 !== 1 ? 's' : ''} remaining before lockout.`
                : 'Too many failed attempts. Account locked for 15 minutes.'
        });
    }

    return res.status(400).json({
        success: false,
        error: 'Please enter a valid security PIN or credentials.'
    });
});

// POST /api/auth/verify - Validate Active Token/Session
app.post('/api/auth/verify', (req, res) => {
    const authHeader = req.headers.authorization;
    let token = req.body && req.body.token;
    if (!token && authHeader && authHeader.startsWith('Bearer ')) {
        token = authHeader.substring(7);
    }
    const verified = verifyAuthToken(token);
    if (!verified) {
        return res.status(401).json({ success: false, valid: false, error: 'Session expired or invalid.' });
    }
    return res.json({ success: true, valid: true, role: verified.role, expiresAt: verified.expiresAt });
});

// ============================================
// LIVE METAL RATES & HOMEPAGE TICKER ENDPOINT
// ============================================

// GET /api/rates - Public Metal Rates Endpoint for Website & Calculators
app.get('/api/rates', (req, res) => {
    db.all(`SELECT key, value FROM settings WHERE key IN ('gold_rate', 'silver_rate', 'rates_updated_at', 'daily_rates_json')`, [], (err, rows) => {
        let goldRate = 7200; // fallback ₹7,200/g
        let silverRate = 92;  // fallback ₹92/g
        let updatedAt = currentDailyRates.updated_at || new Date().toISOString();
        let persistedDaily = null;

        if (!err && rows && rows.length > 0) {
            rows.forEach(r => {
                if (r.key === 'gold_rate' && parseFloat(r.value)) goldRate = parseFloat(r.value);
                if (r.key === 'silver_rate' && parseFloat(r.value)) silverRate = parseFloat(r.value);
                if (r.key === 'rates_updated_at' && r.value) updatedAt = r.value;
                if (r.key === 'daily_rates_json' && r.value) {
                    try { persistedDaily = JSON.parse(r.value); } catch (e) {}
                }
            });
        }

        const effectiveDaily = Object.assign({}, currentDailyRates, persistedDaily || {});
        // Keep in-memory synced if DB has persisted daily rates
        if (persistedDaily) {
            currentDailyRates = Object.assign(currentDailyRates, persistedDaily);
        }

        // Derive per-gram rates cleanly (daily_rates stores per 10g for gold, per 1kg / 10g for silver)
        const gold24k = effectiveDaily.gold_24k ? Math.round(effectiveDaily.gold_24k / 10) : goldRate;
        const gold22k = effectiveDaily.gold_22k ? Math.round(effectiveDaily.gold_22k / 10) : Math.round(gold24k * 0.916);
        const gold20k = effectiveDaily.gold_20k ? Math.round(effectiveDaily.gold_20k / 10) : Math.round(gold24k * 0.833);
        const gold18k = effectiveDaily.gold_18k ? Math.round(effectiveDaily.gold_18k / 10) : Math.round(gold24k * 0.750);
        const silver10g = effectiveDaily.silver_10g || (effectiveDaily.silver_1kg ? Math.round(effectiveDaily.silver_1kg / 100) : Math.round(silverRate * 10));
        const silver1g = Math.round(silver10g / 10) || silverRate;

        res.json({
            success: true,
            gold_rate: goldRate,
            silver_rate: silver1g,
            gold_rate_24k: gold24k,
            gold_rate_22k: gold22k,
            gold_rate_20k: gold20k,
            gold_rate_18k: gold18k,
            silver_rate_10g: silver10g,
            silver_rate_kg: effectiveDaily.silver_1kg || Math.round(silver10g * 100),
            daily_rates: effectiveDaily,
            updated_at: effectiveDaily.updated_at || updatedAt
        });
    });
});

// ============================================
// LIVE SHOP OPEN / CLOSED STATUS & TIMINGS
// ============================================
let currentShopStatus = {
    is_open: true,
    custom_message: '',
    mon_sat_hours: '09:00 AM - 08:00 PM',
    sunday_hours: '09:00 AM - 07:00 PM',
    updated_at: null
};

// GET /api/shop-status - Public live shop status for website, portal & admin
app.get('/api/shop-status', (req, res) => {
    db.all(`SELECT key, value FROM settings WHERE key IN ('shop_status_json')`, [], (err, rows) => {
        if (!err && rows && rows.length > 0) {
            const row = rows.find(r => r.key === 'shop_status_json' && r.value);
            if (row) {
                try {
                    const parsed = JSON.parse(row.value);
                    currentShopStatus = Object.assign({}, currentShopStatus, parsed);
                } catch (e) {}
            }
        }
        res.json({
            success: true,
            status: currentShopStatus
        });
    });
});

// POST /api/shop-status - Manual ON/OFF switch, custom message & standard timings
app.post('/api/shop-status', (req, res) => {
    const body = req.body || {};
    const nextStatus = {
        is_open: typeof body.is_open === 'boolean'
            ? body.is_open
            : (body.is_open !== undefined ? String(body.is_open).toLowerCase() === 'true' : currentShopStatus.is_open),
        custom_message: body.custom_message !== undefined
            ? String(body.custom_message).trim().slice(0, 180)
            : (currentShopStatus.custom_message || ''),
        mon_sat_hours: body.mon_sat_hours !== undefined && String(body.mon_sat_hours).trim()
            ? String(body.mon_sat_hours).trim().slice(0, 60)
            : (currentShopStatus.mon_sat_hours || '09:00 AM - 08:00 PM'),
        sunday_hours: body.sunday_hours !== undefined && String(body.sunday_hours).trim()
            ? String(body.sunday_hours).trim().slice(0, 60)
            : (currentShopStatus.sunday_hours || '09:00 AM - 07:00 PM'),
        updated_at: new Date().toISOString()
    };

    const jsonVal = JSON.stringify(nextStatus);
    db.run(
        `INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = ?`,
        ['shop_status_json', jsonVal, jsonVal],
        function (err) {
            if (err) {
                console.error('[Shop Status Save Error]:', err);
                return res.status(500).json({ success: false, error: 'Failed to save shop status.' });
            }
            currentShopStatus = nextStatus;
            res.json({
                success: true,
                status: currentShopStatus,
                message: currentShopStatus.is_open ? 'Shop marked OPEN' : 'Shop marked CLOSED'
            });
        }
    );
});

console.log('Connected to Supabase Cloud Database.');

// Initialize interest_ledger table for permanent audit tracking
db.run(`CREATE TABLE IF NOT EXISTS interest_ledger (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    pawn_id INTEGER,
    customer_name TEXT,
    customer_phone TEXT,
    item_description TEXT,
    principal_amount REAL,
    interest_amount REAL,
    payment_date TEXT,
    payment_type TEXT,
    notes TEXT,
    created_at TEXT
)`);

// Auto-release any paid-off pawns (amount <= 0)
db.run(`UPDATE pawn_records SET status = 'Released', release_date = '${new Date().toISOString()}' WHERE amount <= 0 AND status = 'Active'`);

// Ensure pawn_records has is_portal_visible column in local SQLite
if (!process.env.VERCEL) {
    try {
        db.run('ALTER TABLE pawn_records ADD COLUMN is_portal_visible INTEGER DEFAULT 1', () => {});
    } catch (e) {}
}

// Standard Pawn Interest Calculation Function (Matches shop rules: minimum 1 full month, slab based)
function calculateInterest(amount, rate, dateAdded, status, releaseDate) {
    rate = parseFloat(rate || 0);
    amount = parseFloat(amount || 0);
    if (rate === 0 || amount === 0) return 0;

    const start = new Date(dateAdded);
    const end = status === 'Released' && releaseDate ? new Date(releaseDate) : new Date();
    
    const diffTime = Math.abs(end - start);
    const diffDays = Math.ceil(diffTime / (1000 * 60 * 60 * 24));
    
    const months = Math.floor(diffDays / 30);
    const extraDays = diffDays % 30;
    
    let chargeableMonths = months;
    
    if (extraDays > 0 && extraDays <= 5) {
        chargeableMonths += 1; // 1-5 din extra = 1 full month interest
    } else if (extraDays > 5 && extraDays <= 15) {
        chargeableMonths += 0.5; // 5-15 din = half month interest
    } else if (extraDays > 15) {
        chargeableMonths += (extraDays / 30); // >15 din = day-wise interest
    } else if (months === 0 && extraDays === 0) {
        chargeableMonths = 1; // same day = 1 full month interest
    }

    return Math.round(amount * (rate / 100) * chargeableMonths);
}

// Run legacy password migration once database initializes
setTimeout(migrateLegacyPasswords, 2000);

// ============================================
// EMAIL NOTIFICATION SERVICE & RECEIPT HELPERS
// ============================================
const transporter = nodemailer.createTransport({
    service: 'gmail',
    auth: {
        user: process.env.EMAIL_USER,
        pass: process.env.EMAIL_PASS
    },
    connectionTimeout: 10000, // 10s timeout for serverless
    greetingTimeout: 10000,
    socketTimeout: 15000
});

function formatCurrency(val) {
    return '₹' + Number(val || 0).toLocaleString('en-IN');
}

function formatReceiptDate(dateStr) {
    try {
        const d = dateStr ? new Date(dateStr) : new Date();
        return d.toLocaleDateString('en-IN', {
            day: '2-digit',
            month: 'short',
            year: 'numeric',
            hour: '2-digit',
            minute: '2-digit',
            hour12: true
        });
    } catch(e) {
        return new Date().toLocaleString('en-IN');
    }
}

// 1. Send Payment Transaction Approval Receipt Email
async function sendPaymentApprovalEmail({
    customerEmail,
    customerName,
    customerPhone,
    itemDescription,
    amount,
    paymentType,
    utrNumber,
    actualInterest,
    extraTowardsPrincipal,
    newPrincipal,
    isReleased,
    approvalDate
}) {
    if (!customerEmail || !customerEmail.includes('@') || customerEmail === 'N/A') {
        console.log(`[Email] Customer email missing or invalid (${customerEmail}), skipping transaction email.`);
        return false;
    }
    if (!process.env.EMAIL_USER || !process.env.EMAIL_PASS) {
        console.log('[Email] EMAIL_USER or EMAIL_PASS not configured in .env, skipping email.');
        return false;
    }

    const receiptNo = 'LJS-TXN-' + Date.now().toString().slice(-6);
    const dateFormatted = formatReceiptDate(approvalDate);
    const paidAmt = parseFloat(amount || 0);
    const byaajAmt = parseFloat(actualInterest || 0);
    const moolAmt = parseFloat(extraTowardsPrincipal || 0);
    const bakiMool = parseFloat(newPrincipal || 0);

    const statusBadge = isReleased
        ? `<div style="background-color: #d1fae5; color: #065f46; border: 1px solid #10b981; padding: 12px 16px; border-radius: 8px; font-weight: bold; text-align: center; margin: 16px 0;">
             🎉 LOAN FULLY SETTLED &bull; GEHNA RELEASED (गहना छूट गया)
           </div>`
        : `<div style="background-color: #eff6ff; color: #1e40af; border: 1px solid #3b82f6; padding: 12px 16px; border-radius: 8px; font-weight: bold; text-align: center; margin: 16px 0;">
             ✅ TRANSACTION APPROVED &amp; VERIFIED (भुगतान स्वीकृत)
           </div>`;

    const statusRow = isReleased
        ? `<tr>
             <td style="padding: 10px 0; color: #475569; font-size: 14px;"><strong>Account Status:</strong></td>
             <td style="padding: 10px 0; color: #059669; text-align: right; font-weight: bold; font-size: 15px;">Loan Fully Cleared (Closed)</td>
           </tr>`
        : `<tr>
             <td style="padding: 10px 0; color: #475569; font-size: 14px;"><strong>Remaining Principal (बाकी मूल):</strong></td>
             <td style="padding: 10px 0; color: #dc2626; text-align: right; font-weight: bold; font-size: 16px;">${formatCurrency(bakiMool)}</td>
           </tr>`;

    const mailOptions = {
        from: `"LJS Jewellers" <${process.env.EMAIL_USER}>`,
        to: customerEmail,
        subject: `Payment Approved - Receipt #${receiptNo} | LJS Jewellers`,
        html: `
        <!DOCTYPE html>
        <html>
        <head>
          <meta charset="utf-8">
          <meta name="viewport" content="width=device-width, initial-scale=1.0">
        </head>
        <body style="margin: 0; padding: 20px; background-color: #f1f5f9; font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; color: #1e293b;">
          <div style="max-width: 600px; margin: 0 auto; background-color: #ffffff; border-radius: 14px; overflow: hidden; box-shadow: 0 10px 25px rgba(0,0,0,0.08); border: 1px solid #e2e8f0;">
            
            <!-- Luxury Header -->
            <div style="background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%); color: #ffffff; padding: 28px 24px; text-align: center; border-bottom: 3px solid #d4af37;">
              <div style="display: inline-block; background: linear-gradient(135deg, #d4af37, #f59e0b); color: #0f172a; width: 44px; height: 44px; line-height: 44px; border-radius: 10px; font-size: 22px; font-weight: bold; margin-bottom: 8px;">✨</div>
              <h1 style="margin: 0; font-size: 24px; letter-spacing: 1.5px; font-weight: 800; color: #ffffff; text-transform: uppercase;">LJS JEWELLERS</h1>
              <p style="margin: 4px 0 0 0; font-size: 12px; color: #d4af37; letter-spacing: 2px; text-transform: uppercase; font-weight: 600;">Gold &amp; Silver Pawn Brokerage &bull; Official Receipt</p>
            </div>

            <!-- Main Content -->
            <div style="padding: 26px 24px;">
              <div style="display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #f1f5f9; padding-bottom: 12px; margin-bottom: 16px;">
                <div>
                  <span style="font-size: 11px; text-transform: uppercase; letter-spacing: 1px; color: #64748b; font-weight: bold;">Receipt No.</span>
                  <div style="font-size: 15px; font-weight: 800; color: #0f172a;">${receiptNo}</div>
                </div>
                <div style="text-align: right;">
                  <span style="font-size: 11px; text-transform: uppercase; letter-spacing: 1px; color: #64748b; font-weight: bold;">Approval Date</span>
                  <div style="font-size: 13px; font-weight: 600; color: #334155;">${dateFormatted}</div>
                </div>
              </div>

              ${statusBadge}

              <p style="font-size: 15px; line-height: 1.6; color: #334155; margin: 16px 0 20px 0;">
                Namaste <strong>${customerName}</strong> ji, aapka transaction approve aur verify ho gaya hai. Niche aapke transaction aur khate ka pura vivaran (receipt breakdown) diya gaya hai:
              </p>

              <!-- Payment Breakdown Card -->
              <div style="background-color: #f8fafc; border: 1px solid #e2e8f0; border-radius: 10px; padding: 18px 20px; margin-bottom: 22px;">
                <table style="width: 100%; border-collapse: collapse;">
                  <tr>
                    <td style="padding: 8px 0; color: #64748b; font-size: 13px;">Customer Name:</td>
                    <td style="padding: 8px 0; color: #0f172a; text-align: right; font-weight: 700; font-size: 14px;">${customerName} ${customerPhone ? `(${customerPhone})` : ''}</td>
                  </tr>
                  <tr>
                    <td style="padding: 8px 0; color: #64748b; font-size: 13px;">Item Pledged (गिरवी गहना):</td>
                    <td style="padding: 8px 0; color: #0f172a; text-align: right; font-weight: 600; font-size: 14px;">${itemDescription}</td>
                  </tr>
                  <tr>
                    <td style="padding: 8px 0; color: #64748b; font-size: 13px;">Payment Mode:</td>
                    <td style="padding: 8px 0; color: #0f172a; text-align: right; font-weight: 600; font-size: 13px;">
                      ${paymentType} ${utrNumber ? `<br><span style="font-size: 11px; color: #64748b;">(UTR: ${utrNumber})</span>` : ''}
                    </td>
                  </tr>
                  
                  <tr style="border-top: 1px dashed #cbd5e1;">
                    <td style="padding: 12px 0 6px 0; color: #0f172a; font-size: 15px; font-weight: 700;">Amount Paid (कुल जमा राशि):</td>
                    <td style="padding: 12px 0 6px 0; color: #059669; text-align: right; font-size: 18px; font-weight: 800;">${formatCurrency(paidAmt)}</td>
                  </tr>

                  <tr>
                    <td style="padding: 4px 0 4px 12px; color: #64748b; font-size: 12px;">&bull; Byaaj me jama (Interest Settled):</td>
                    <td style="padding: 4px 0 4px 0; color: #b45309; text-align: right; font-size: 13px; font-weight: 600;">${formatCurrency(byaajAmt)}</td>
                  </tr>
                  <tr>
                    <td style="padding: 4px 0 8px 12px; color: #64748b; font-size: 12px;">&bull; Mool me jama (Principal Paid):</td>
                    <td style="padding: 4px 0 8px 0; color: #2563eb; text-align: right; font-size: 13px; font-weight: 600;">${formatCurrency(moolAmt)}</td>
                  </tr>

                  <tr style="border-top: 1px solid #cbd5e1;">
                    ${statusRow}
                  </tr>
                </table>
              </div>

              <!-- Notice Box -->
              <div style="background-color: #fffbeb; border-left: 4px solid #f59e0b; padding: 12px 16px; border-radius: 4px; margin-bottom: 20px;">
                <p style="margin: 0; font-size: 12px; color: #92400e; line-height: 1.5;">
                  <strong>Note:</strong> Aapka payment interest ledger aur passbook me update ho gaya hai. Loan date approval ki date se reset ho chuki hai. Aap apne online Customer Portal par login karke passbook aur live balance check kar sakte hain.
                </p>
              </div>

              <div style="text-align: center; margin-top: 24px;">
                <a href="https://laxminarayanjwellers.vercel.app/portal" style="display: inline-block; background: linear-gradient(135deg, #0f172a, #1e293b); color: #d4af37; text-decoration: none; padding: 10px 24px; border-radius: 8px; font-weight: bold; font-size: 13px; border: 1px solid #d4af37;">
                  View Online Passbook &rarr;
                </a>
              </div>
            </div>

            <!-- Footer -->
            <div style="background-color: #0f172a; color: #94a3b8; text-align: center; padding: 18px 20px; font-size: 11px; border-top: 1px solid #334155;">
              <p style="margin: 0; color: #cbd5e1; font-weight: 600;">LJS Jewellers (Laxmi Narayan Jewellers)</p>
              <p style="margin: 4px 0 0 0;">This is an automated system-generated electronic receipt sent upon transaction approval.</p>
              <p style="margin: 6px 0 0 0; color: #64748b;">&copy; ${new Date().getFullYear()} LJS Jewellers. All rights reserved.</p>
            </div>
          </div>
        </body>
        </html>
        `
    };

    return new Promise((resolve) => {
        transporter.sendMail(mailOptions, (error, info) => {
            if (error) {
                console.error(`[Email Error] Failed to send payment receipt to ${customerEmail}:`, error.message);
                return resolve(false);
            }
            console.log(`[Email Success] Payment approval receipt sent to ${customerEmail} (ID: ${info.messageId})`);
            resolve(true);
        });
    });
}

// 2. Send Pawn Creation Approval Receipt Email
async function sendPawnCreationEmail({
    customerEmail,
    customerName,
    customerPhone,
    description,
    amount,
    interestRate,
    itemWeightGrams,
    itemMetalType,
    dateAdded
}) {
    const cleanEmail = (customerEmail || '').trim();
    if (!cleanEmail || !cleanEmail.includes('@') || cleanEmail.toUpperCase() === 'N/A') {
        console.log(`[Email] Skipping pawn creation email - invalid or missing email (${customerEmail})`);
        return false;
    }
    if (!process.env.EMAIL_USER || !process.env.EMAIL_PASS) {
        console.log('[Email] EMAIL_USER or EMAIL_PASS not configured in .env, skipping email.');
        return false;
    }

    const receiptNo = 'LJS-PAWN-' + Date.now().toString().slice(-6);
    const dateFormatted = formatReceiptDate(dateAdded);
    const loanAmt = parseFloat(amount || 0);
    const rate = parseFloat(interestRate || 0);

    const mailOptions = {
        from: `"LJS Jewellers" <${process.env.EMAIL_USER}>`,
        to: cleanEmail,
        subject: `New Pawn Receipt #${receiptNo} - Approved | LJS Jewellers`,
        html: `
        <!DOCTYPE html>
        <html>
        <head><meta charset="utf-8"></head>
        <body style="margin: 0; padding: 20px; background-color: #f1f5f9; font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; color: #1e293b;">
          <div style="max-width: 600px; margin: 0 auto; background-color: #ffffff; border-radius: 14px; overflow: hidden; box-shadow: 0 10px 25px rgba(0,0,0,0.08); border: 1px solid #e2e8f0;">
            <div style="background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%); color: #ffffff; padding: 28px 24px; text-align: center; border-bottom: 3px solid #d4af37;">
              <div style="display: inline-block; background: linear-gradient(135deg, #d4af37, #f59e0b); color: #0f172a; width: 44px; height: 44px; line-height: 44px; border-radius: 10px; font-size: 22px; font-weight: bold; margin-bottom: 8px;">🪙</div>
              <h1 style="margin: 0; font-size: 24px; letter-spacing: 1.5px; font-weight: 800; color: #ffffff; text-transform: uppercase;">LJS JEWELLERS</h1>
              <p style="margin: 4px 0 0 0; font-size: 12px; color: #d4af37; letter-spacing: 2px; text-transform: uppercase; font-weight: 600;">Gold &amp; Silver Pawn Loan Receipt</p>
            </div>
            <div style="padding: 26px 24px;">
              <div style="display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #f1f5f9; padding-bottom: 12px; margin-bottom: 16px;">
                <div>
                  <span style="font-size: 11px; text-transform: uppercase; letter-spacing: 1px; color: #64748b; font-weight: bold;">Receipt No.</span>
                  <div style="font-size: 15px; font-weight: 800; color: #0f172a;">${receiptNo}</div>
                </div>
                <div style="text-align: right;">
                  <span style="font-size: 11px; text-transform: uppercase; letter-spacing: 1px; color: #64748b; font-weight: bold;">Date</span>
                  <div style="font-size: 13px; font-weight: 600; color: #334155;">${dateFormatted}</div>
                </div>
              </div>

              <div style="background-color: #f0fdf4; color: #166534; border: 1px solid #86efac; padding: 12px 16px; border-radius: 8px; font-weight: bold; text-align: center; margin: 16px 0;">
                ✅ GIRVI RECORD APPROVED &amp; SAFELY STORED (गिरवी रसीद स्वीकृत)
              </div>

              <p style="font-size: 15px; line-height: 1.6; color: #334155; margin: 16px 0 20px 0;">
                Dear <strong>${customerName}</strong>, aapka naya girvi record safal roop se darz kar liya gaya hai:
              </p>

              <div style="background-color: #f8fafc; border: 1px solid #e2e8f0; border-radius: 10px; padding: 18px 20px; margin-bottom: 22px;">
                <table style="width: 100%; border-collapse: collapse;">
                  <tr>
                    <td style="padding: 8px 0; color: #64748b; font-size: 13px;">Item Pledged:</td>
                    <td style="padding: 8px 0; color: #0f172a; text-align: right; font-weight: 700; font-size: 14px;">${description}</td>
                  </tr>
                  <tr>
                    <td style="padding: 8px 0; color: #64748b; font-size: 13px;">Metal &amp; Weight:</td>
                    <td style="padding: 8px 0; color: #0f172a; text-align: right; font-weight: 600; font-size: 14px;">${itemMetalType || 'Gold'} &bull; ${itemWeightGrams ? itemWeightGrams + 'g' : 'N/A'}</td>
                  </tr>
                  <tr>
                    <td style="padding: 8px 0; color: #64748b; font-size: 13px;">Interest Rate:</td>
                    <td style="padding: 8px 0; color: #0f172a; text-align: right; font-weight: 600; font-size: 14px;">${rate}% / Month</td>
                  </tr>
                  <tr style="border-top: 1px dashed #cbd5e1;">
                    <td style="padding: 12px 0 6px 0; color: #0f172a; font-size: 15px; font-weight: 700;">Loan Amount Given:</td>
                    <td style="padding: 12px 0 6px 0; color: #d4af37; text-align: right; font-size: 18px; font-weight: 800;">${formatCurrency(loanAmt)}</td>
                  </tr>
                </table>
              </div>

              <div style="background-color: #fffbeb; border-left: 4px solid #f59e0b; padding: 12px 16px; border-radius: 4px; margin-bottom: 20px;">
                <p style="margin: 0; font-size: 12px; color: #92400e; line-height: 1.4;">
                  <strong>Rule:</strong> Minimum 1 month interest applies if returned within 1-5 days. Half month interest applies if returned within 6-15 days. Day-wise interest applies thereafter.
                </p>
              </div>
            </div>
            <div style="background-color: #0f172a; color: #94a3b8; text-align: center; padding: 18px 20px; font-size: 11px;">
              <p style="margin: 0; color: #cbd5e1;">LJS Jewellers &bull; Trusted Since Generations</p>
            </div>
          </div>
        </body>
        </html>
        `
    };

    return new Promise((resolve) => {
        transporter.sendMail(mailOptions, (error, info) => {
            if (error) {
                console.error(`[Email Error] Failed to send pawn receipt to ${cleanEmail}:`, error.message);
                return resolve(false);
            }
            console.log(`[Email Success] Pawn creation receipt sent to ${cleanEmail} (ID: ${info.messageId})`);
            resolve(true);
        });
    });
}

// 3. Send Customer Account Welcome & Credentials Email
async function sendCustomerWelcomeEmail({
    customerEmail,
    customerName,
    phone,
    username,
    password
}) {
    if (!customerEmail || !customerEmail.includes('@') || customerEmail === 'N/A') return false;
    if (!process.env.EMAIL_USER || !process.env.EMAIL_PASS) return false;

    const mailOptions = {
        from: `"LJS Jewellers" <${process.env.EMAIL_USER}>`,
        to: customerEmail,
        subject: `Welcome to LJS Jewellers - Your Customer Portal Login`,
        html: `
        <!DOCTYPE html>
        <html>
        <head><meta charset="utf-8"></head>
        <body style="margin: 0; padding: 20px; background-color: #f1f5f9; font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; color: #1e293b;">
          <div style="max-width: 600px; margin: 0 auto; background-color: #ffffff; border-radius: 14px; overflow: hidden; box-shadow: 0 10px 25px rgba(0,0,0,0.08); border: 1px solid #e2e8f0;">
            <div style="background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%); color: #ffffff; padding: 28px 24px; text-align: center; border-bottom: 3px solid #d4af37;">
              <h1 style="margin: 0; font-size: 24px; letter-spacing: 1.5px; font-weight: 800; color: #ffffff;">LJS JEWELLERS</h1>
              <p style="margin: 4px 0 0 0; font-size: 12px; color: #d4af37; letter-spacing: 2px;">Welcome to Digital Customer Portal</p>
            </div>
            <div style="padding: 26px 24px;">
              <p style="font-size: 15px; line-height: 1.6; color: #334155;">
                Namaste <strong>${customerName}</strong> ji, LJS Jewellers me aapka swagat hai! Aapka customer account approve aur create ho chuka hai.
              </p>
              <div style="background-color: #f8fafc; border: 1px solid #e2e8f0; border-radius: 10px; padding: 18px 20px; margin: 20px 0;">
                <h3 style="margin-top: 0; color: #0f172a; font-size: 15px; border-bottom: 1px solid #e2e8f0; padding-bottom: 8px;">Aapke Login Credentials:</h3>
                <p style="margin: 8px 0; font-size: 14px;"><strong>Username / Mobile:</strong> <code style="background: #e2e8f0; padding: 2px 6px; border-radius: 4px;">${username || phone}</code></p>
                <p style="margin: 8px 0; font-size: 14px;"><strong>Portal Security PIN:</strong> <code style="background: #e2e8f0; padding: 2px 6px; border-radius: 4px; font-size: 16px; font-weight: bold; color: #2563eb;">${password}</code></p>
              </div>
              <p style="font-size: 13px; color: #64748b;">
                Aap is PIN ke dwara apne customer portal par login karke apni passbook, active loan, interest breakdown, aur online payment kar sakte hain.
              </p>
              <div style="text-align: center; margin-top: 24px;">
                <a href="https://laxminarayanjwellers.vercel.app/portal" style="display: inline-block; background: linear-gradient(135deg, #0f172a, #1e293b); color: #d4af37; text-decoration: none; padding: 10px 24px; border-radius: 8px; font-weight: bold; font-size: 13px; border: 1px solid #d4af37;">
                  Login to Customer Portal &rarr;
                </a>
              </div>
            </div>
          </div>
        </body>
        </html>
        `
    };

    return new Promise((resolve) => {
        transporter.sendMail(mailOptions, (error, info) => {
            if (error) {
                console.error(`[Email Error] Failed to send welcome email to ${customerEmail}:`, error.message);
                return resolve(false);
            }
            console.log(`[Email Success] Welcome email sent to ${customerEmail}`);
            resolve(true);
        });
    });
}

// Send Customer MFA Login OTP Email
async function sendCustomerOtpEmail({ customerEmail, customerName, otp, expiresInMinutes = 10 }) {
    if (!customerEmail || !customerEmail.includes('@') || customerEmail === 'N/A') return false;
    if (!process.env.EMAIL_USER || !process.env.EMAIL_PASS) {
        console.log(`[MFA] Email credentials not configured, skipping OTP email. OTP was: ${otp}`);
        return false;
    }

    const mailOptions = {
        from: `"LJS Jewellers Security" <${process.env.EMAIL_USER}>`,
        to: customerEmail,
        subject: `🔐 Your Login OTP Code: ${otp} - LJS Jewellers Customer Portal`,
        html: `
        <!DOCTYPE html>
        <html>
        <head><meta charset="utf-8"></head>
        <body style="margin: 0; padding: 20px; background-color: #f1f5f9; font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; color: #1e293b;">
          <div style="max-width: 520px; margin: 0 auto; background-color: #ffffff; border-radius: 14px; overflow: hidden; box-shadow: 0 10px 25px rgba(0,0,0,0.08); border: 1px solid #e2e8f0;">
            <div style="background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%); color: #ffffff; padding: 26px 20px; text-align: center; border-bottom: 3px solid #d4af37;">
              <h1 style="margin: 0; font-size: 22px; letter-spacing: 1.5px; font-weight: 800; color: #ffffff;">LJS JEWELLERS</h1>
              <p style="margin: 4px 0 0 0; font-size: 11px; color: #d4af37; letter-spacing: 2px; text-transform: uppercase;">Customer Portal Security Verification</p>
            </div>
            <div style="padding: 26px 22px; text-align: center;">
              <p style="font-size: 15px; line-height: 1.5; color: #334155; margin-bottom: 8px;">
                Namaste <strong>${customerName}</strong> ji,
              </p>
              <p style="font-size: 14px; color: #64748b; margin-top: 0;">
                Use the One-Time Password (OTP) below to securely login to your Customer Portal:
              </p>
              
              <div style="margin: 24px auto; max-width: 280px; background: #fffbeb; border: 2px dashed #d4af37; border-radius: 12px; padding: 14px 20px;">
                <div style="font-size: 11px; color: #b45309; font-weight: 700; text-transform: uppercase; letter-spacing: 1px; margin-bottom: 4px;">Your 6-Digit OTP</div>
                <div style="font-size: 34px; font-weight: 900; letter-spacing: 8px; color: #0f172a; font-family: 'Courier New', monospace;">${otp}</div>
              </div>

              <p style="font-size: 12px; color: #dc2626; font-weight: 600; margin: 12px 0;">
                ⏱️ This OTP code is valid for ${expiresInMinutes} minutes only.
              </p>
              <p style="font-size: 12px; color: #94a3b8; margin: 18px 0 0 0; line-height: 1.5;">
                ⚠️ <em>Security Warning:</em> Do not share this OTP with anyone, including LJS Jewellers staff. If you did not attempt to login, please ignore this email or contact us immediately.
              </p>
            </div>
            <div style="background-color: #f8fafc; border-top: 1px solid #e2e8f0; padding: 14px 20px; text-align: center; font-size: 11px; color: #94a3b8;">
              &copy; ${new Date().getFullYear()} LJS Jewellers. All rights reserved. Secure Digital Ledger Portal.
            </div>
          </div>
        </body>
        </html>
        `
    };

    return new Promise((resolve) => {
        transporter.sendMail(mailOptions, (error, info) => {
            if (error) {
                console.error(`[MFA Email Error] Failed to send OTP to ${customerEmail}:`, error.message);
                return resolve(false);
            }
            console.log(`[MFA Email Success] OTP sent to ${customerEmail}`);
            resolve(true);
        });
    });
}

// ============================================
// DAILY BULLION RATES (24K, 22K, 20K, 18K, Silver)
// ============================================
let currentDailyRates = {
    gold_24k: 78500,
    gold_22k: 72000,
    gold_20k: 65500,
    gold_18k: 59000,
    silver_1kg: 92000,
    silver_10g: 920,
    updated_at: new Date().toISOString(),
    notes: 'Sarafa Bazaar Opening Rates'
};

// Load saved rates from daily-rates.json if available
try {
    const ratesFilePath = path.join(__dirname, 'daily-rates.json');
    if (fs.existsSync(ratesFilePath)) {
        const raw = fs.readFileSync(ratesFilePath, 'utf8');
        currentDailyRates = Object.assign(currentDailyRates, JSON.parse(raw));
    }
} catch (e) {
    console.warn('[Rates] Using default in-memory rates:', e.message);
}

function saveDailyRatesToFile(rates) {
    try {
        const ratesFilePath = path.join(__dirname, 'daily-rates.json');
        fs.writeFileSync(ratesFilePath, JSON.stringify(rates, null, 2), 'utf8');
    } catch (e) {
        try {
            const tmpPath = path.join(os.tmpdir(), 'daily-rates.json');
            fs.writeFileSync(tmpPath, JSON.stringify(rates, null, 2), 'utf8');
        } catch(err) {}
    }
}

async function sendDailyRatesEmailToCustomer(customer, rates) {
    if (!customer.email || !customer.email.includes('@') || customer.email === 'N/A') return false;
    if (!process.env.EMAIL_USER || !process.env.EMAIL_PASS) return false;

    const todayStr = new Date().toLocaleDateString('en-IN', {
        weekday: 'long',
        day: 'numeric',
        month: 'short',
        year: 'numeric'
    });

    const formatINR = (n) => '₹' + Number(n || 0).toLocaleString('en-IN');

    const mailOptions = {
        from: `"LJS Jewellers" <${process.env.EMAIL_USER}>`,
        to: customer.email,
        subject: `🪙 Today's Gold & Silver Rates (24K, 22K, 20K, 18K) - LJS Jewellers`,
        html: `
        <!DOCTYPE html>
        <html>
        <head><meta charset="utf-8"></head>
        <body style="margin:0; padding:16px; background-color:#f8fafc; font-family:'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; color:#0f172a;">
          <div style="max-width:560px; margin:0 auto; background:#ffffff; border-radius:16px; overflow:hidden; box-shadow:0 8px 30px rgba(0,0,0,0.08); border:1px solid #e2e8f0;">
            
            <!-- Royal Header -->
            <div style="background:linear-gradient(135deg, #0b1329 0%, #1e293b 100%); color:#ffffff; padding:28px 20px; text-align:center; border-bottom:3px solid #d4af37;">
              <div style="font-size:28px; line-height:1; margin-bottom:6px;">👑</div>
              <h1 style="margin:0; font-size:24px; letter-spacing:2px; font-weight:800; color:#ffffff;">LAXMI NARAYAN JEWELLERS</h1>
              <p style="margin:4px 0 0; font-size:11px; color:#d4af37; letter-spacing:2.5px; text-transform:uppercase; font-weight:700;">Daily Bullion Market Rates</p>
              <div style="display:inline-block; margin-top:10px; background:rgba(212,175,55,0.15); border:1px solid rgba(212,175,55,0.4); border-radius:20px; padding:4px 14px; font-size:11px; color:#fde68a; font-weight:600;">
                📅 ${todayStr} • 10:00 AM Update
              </div>
            </div>

            <!-- Body Greeting -->
            <div style="padding:24px 22px 10px;">
              <p style="font-size:15px; margin:0 0 6px; color:#334155;">
                Namaste <strong>${customer.name || 'Valued Customer'}</strong> ji,
              </p>
              <p style="font-size:13px; margin:0; color:#64748b; line-height:1.5;">
                Here are today's Sarafa Bazaar opening gold and silver rates from LJS Jewellers:
              </p>
            </div>

            <!-- Rates Grid / Cards -->
            <div style="padding:10px 20px 20px;">
              <table style="width:100%; border-collapse:separate; border-spacing:0 8px;">
                
                <!-- 24K -->
                <tr style="background:#fffbeb; border-radius:10px; border:1px solid #fde68a;">
                  <td style="padding:12px 16px; border-radius:10px 0 0 10px; border-left:4px solid #d4af37;">
                    <strong style="font-size:14px; color:#92400e;">🟡 24K Pure Gold</strong>
                    <div style="font-size:11px; color:#b45309;">99.9% Pure (Fine Gold) • per 10g</div>
                  </td>
                  <td style="padding:12px 16px; text-align:right; border-radius:0 10px 10px 0;">
                    <span style="font-size:17px; font-weight:800; color:#0f172a; font-family:monospace;">${formatINR(rates.gold_24k)}</span>
                  </td>
                </tr>

                <!-- 22K -->
                <tr style="background:#fefce8; border-radius:10px; border:1px solid #fef08a;">
                  <td style="padding:12px 16px; border-radius:10px 0 0 10px; border-left:4px solid #eab308;">
                    <strong style="font-size:14px; color:#854d0e;">🟡 22K Hallmarked (916)</strong>
                    <div style="font-size:11px; color:#a16207;">Standard Jewellery Gold • per 10g</div>
                  </td>
                  <td style="padding:12px 16px; text-align:right; border-radius:0 10px 10px 0;">
                    <span style="font-size:17px; font-weight:800; color:#0f172a; font-family:monospace;">${formatINR(rates.gold_22k)}</span>
                  </td>
                </tr>

                <!-- 20K (User requested) -->
                <tr style="background:#fdfcf0; border-radius:10px; border:1px solid #fef9c3;">
                  <td style="padding:12px 16px; border-radius:10px 0 0 10px; border-left:4px solid #ca8a04;">
                    <strong style="font-size:14px; color:#713f12;">🟡 20K Gold (Traditional)</strong>
                    <div style="font-size:11px; color:#854d0e;">83.3% Purity • per 10g</div>
                  </td>
                  <td style="padding:12px 16px; text-align:right; border-radius:0 10px 10px 0;">
                    <span style="font-size:17px; font-weight:800; color:#0f172a; font-family:monospace;">${formatINR(rates.gold_20k)}</span>
                  </td>
                </tr>

                <!-- 18K -->
                <tr style="background:#f8fafc; border-radius:10px; border:1px solid #e2e8f0;">
                  <td style="padding:12px 16px; border-radius:10px 0 0 10px; border-left:4px solid #94a3b8;">
                    <strong style="font-size:14px; color:#334155;">🟡 18K Gold (750)</strong>
                    <div style="font-size:11px; color:#64748b;">Diamond & Modern Jewellery • per 10g</div>
                  </td>
                  <td style="padding:12px 16px; text-align:right; border-radius:0 10px 10px 0;">
                    <span style="font-size:17px; font-weight:800; color:#0f172a; font-family:monospace;">${formatINR(rates.gold_18k)}</span>
                  </td>
                </tr>

                <!-- Silver -->
                <tr style="background:#f1f5f9; border-radius:10px; border:1px solid #cbd5e1;">
                  <td style="padding:12px 16px; border-radius:10px 0 0 10px; border-left:4px solid #64748b;">
                    <strong style="font-size:14px; color:#1e293b;">⚪ Pure Silver (Chandi)</strong>
                    <div style="font-size:11px; color:#475569;">${formatINR(rates.silver_10g)} / 10g • per 1 kg</div>
                  </td>
                  <td style="padding:12px 16px; text-align:right; border-radius:0 10px 10px 0;">
                    <span style="font-size:17px; font-weight:800; color:#0f172a; font-family:monospace;">${formatINR(rates.silver_1kg)}</span>
                  </td>
                </tr>

              </table>

              <!-- Notice note -->
              <p style="font-size:11px; color:#94a3b8; margin:14px 0 0; line-height:1.4; text-align:center;">
                * Rates are indicative bullion market opening rates. Making charges and 3% GST applicable on jewellery purchase.
              </p>

              <!-- CTA Button -->
              <div style="text-align:center; margin-top:22px;">
                <a href="https://laxminarayanjwellers.vercel.app/portal" style="display:inline-block; background:linear-gradient(135deg, #d4af37 0%, #b8972e 100%); color:#0f172a; font-weight:800; font-size:13px; text-decoration:none; padding:12px 24px; border-radius:24px; box-shadow:0 4px 14px rgba(212,175,55,0.4); text-transform:uppercase; letter-spacing:0.5px;">
                  🔐 Access My Customer Portal
                </a>
              </div>
            </div>

            <!-- Footer -->
            <div style="background:#f8fafc; border-top:1px solid #e2e8f0; padding:16px 20px; text-align:center;">
              <p style="margin:0 0 4px; font-size:12px; font-weight:700; color:#334155;">Laxmi Narayan Jewellers (LJS)</p>
              <p style="margin:0; font-size:11px; color:#64748b;">Near PNB (Main Market), Kumher, Deeg • Call / WhatsApp: +91 92169 53892 / +91 94147 13892</p>
              <p style="margin:6px 0 0; font-size:10px; color:#94a3b8;">&copy; ${new Date().getFullYear()} LJS Jewellers. All rights reserved.</p>
            </div>

          </div>
        </body>
        </html>
        `
    };

    return new Promise((resolve) => {
        transporter.sendMail(mailOptions, (error, info) => {
            if (error) {
                console.error(`[Rates Email Error] Failed for ${customer.email}:`, error.message);
                return resolve(false);
            }
            console.log(`[Rates Email Success] Sent to ${customer.email}`);
            resolve(true);
        });
    });
}

async function broadcastDailyRatesToAllCustomers() {
    return new Promise((resolve) => {
        // Refresh daily rates from DB settings first (important for Vercel cold starts)
        db.all(`SELECT key, value FROM settings WHERE key IN ('daily_rates_json')`, [], (sErr, sRows) => {
            if (!sErr && sRows && sRows.length > 0) {
                const row = sRows.find(r => r.key === 'daily_rates_json' && r.value);
                if (row) {
                    try {
                        currentDailyRates = Object.assign(currentDailyRates, JSON.parse(row.value));
                    } catch (e) {}
                }
            }
            db.all('SELECT * FROM customers ORDER BY id DESC', [], async (err, customers) => {
                if (err || !customers) {
                    console.error('[Rates Broadcast] Error fetching customers:', err);
                    return resolve({ success: false, sentCount: 0, error: 'Database fetch error' });
                }

                const validRecipients = customers.filter(c => c.email && c.email.includes('@') && c.email !== 'N/A');
                console.log(`[Rates Broadcast] Found ${validRecipients.length} customers with valid email addresses.`);

                let sentCount = 0;
                for (const cust of validRecipients) {
                    try {
                        const sent = await sendDailyRatesEmailToCustomer(cust, currentDailyRates);
                        if (sent) sentCount++;
                        // 150ms gentle throttle between dispatches
                        await new Promise(r => setTimeout(r, 150));
                    } catch (e) {
                        console.error(`[Rates Broadcast] Failed for ${cust.email}:`, e.message);
                    }
                }

                console.log(`[Rates Broadcast Complete] Successfully sent to ${sentCount}/${validRecipients.length} customers.`);
                resolve({ success: true, sentCount, totalEligible: validRecipients.length });
            });
        });
    });
}

// Local cron trigger at 10:00 AM (skipped on Vercel where Vercel Crons handle it)
if (!process.env.VERCEL) {
    cron.schedule('0 10 * * *', () => {
        console.log('[Daily Cron] Triggering 10:00 AM Daily Bullion Rates broadcast...');
        broadcastDailyRatesToAllCustomers().catch(e => console.error('[Daily Cron Error]:', e));
    });
}

// ============================================
// DAILY RATES API ENDPOINTS
// ============================================

// GET Current Daily Rates
app.get('/api/daily-rates', (req, res) => {
    db.all(`SELECT key, value FROM settings WHERE key IN ('daily_rates_json')`, [], (err, rows) => {
        if (!err && rows && rows.length > 0) {
            const row = rows.find(r => r.key === 'daily_rates_json' && r.value);
            if (row) {
                try {
                    currentDailyRates = Object.assign(currentDailyRates, JSON.parse(row.value));
                } catch (e) {}
            }
        }
        res.json({
            success: true,
            rates: currentDailyRates
        });
    });
});

// POST Update Daily Rates (Admin/Staff)
app.post('/api/daily-rates', (req, res) => {
    const { gold_24k, gold_22k, gold_20k, gold_18k, silver_1kg, silver_10g, notes } = req.body;
    
    if (gold_24k !== undefined) currentDailyRates.gold_24k = parseFloat(gold_24k) || currentDailyRates.gold_24k;
    if (gold_22k !== undefined) currentDailyRates.gold_22k = parseFloat(gold_22k) || currentDailyRates.gold_22k;
    if (gold_20k !== undefined) currentDailyRates.gold_20k = parseFloat(gold_20k) || currentDailyRates.gold_20k;
    if (gold_18k !== undefined) currentDailyRates.gold_18k = parseFloat(gold_18k) || currentDailyRates.gold_18k;
    if (silver_1kg !== undefined) {
        currentDailyRates.silver_1kg = parseFloat(silver_1kg) || currentDailyRates.silver_1kg;
        currentDailyRates.silver_10g = Math.round(currentDailyRates.silver_1kg / 100);
    }
    if (silver_10g !== undefined && silver_1kg === undefined) {
        currentDailyRates.silver_10g = parseFloat(silver_10g) || currentDailyRates.silver_10g;
        currentDailyRates.silver_1kg = currentDailyRates.silver_10g * 100;
    }
    if (notes) currentDailyRates.notes = String(notes);
    currentDailyRates.updated_at = new Date().toISOString();

    saveDailyRatesToFile(currentDailyRates);
    const jsonVal = JSON.stringify(currentDailyRates);
    db.run(
        `INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = ?`,
        ['daily_rates_json', jsonVal, jsonVal],
        () => {}
    );
    // Keep per-gram counter rates synced seamlessly for pawn risk & billing defaults
    const goldPg = Math.round((currentDailyRates.gold_22k || currentDailyRates.gold_24k || 0) / 10);
    const silverPg = Math.round((currentDailyRates.silver_1kg || 0) / 1000);
    if (goldPg > 0) {
        db.run(`INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = ?`, ['gold_rate', String(goldPg), String(goldPg)], () => {});
    }
    if (silverPg > 0) {
        db.run(`INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = ?`, ['silver_rate', String(silverPg), String(silverPg)], () => {});
    }
    console.log('[Rates Updated & Persisted]:', currentDailyRates);

    res.json({
        success: true,
        message: "Today's gold & silver rates updated successfully!",
        rates: currentDailyRates
    });
});

// POST Manual Broadcast Daily Rates Email to All Customers
app.post('/api/daily-rates/broadcast', async (req, res) => {
    try {
        console.log('[Manual Broadcast] Admin initiated Daily Rates email broadcast...');
        const result = await broadcastDailyRatesToAllCustomers();
        res.json({
            success: true,
            sentCount: result.sentCount,
            totalEligible: result.totalEligible,
            message: `Rates broadcast successfully sent to ${result.sentCount} customer${result.sentCount !== 1 ? 's' : ''}!`
        });
    } catch (err) {
        console.error('Error during rates broadcast:', err);
        res.status(500).json({ success: false, error: 'Failed to broadcast daily rates email.' });
    }
});

// GET /api/cron/daily-rates (Target for Vercel Cron at 10:00 AM IST)
app.get('/api/cron/daily-rates', async (req, res) => {
    try {
        console.log('[Vercel Cron 10:00 AM] Triggering automatic Daily Rates broadcast...');
        const result = await broadcastDailyRatesToAllCustomers();
        res.json({
            success: true,
            timestamp: new Date().toISOString(),
            sentCount: result.sentCount,
            totalEligible: result.totalEligible
        });
    } catch (err) {
        console.error('Error during cron rates broadcast:', err);
        res.status(500).json({ success: false, error: err.message });
    }
});

// API Routes

// Staff Submission API (Queues entries for Admin Approval)
app.post('/api/staff/submit', (req, res) => {
    const { type, staff_name, data } = req.body;
    if (!type || !data) {
        return res.status(400).json({ error: 'Missing type or data payload' });
    }
    const createdAt = new Date().toISOString();
    db.run(
        `INSERT INTO pending_approvals (type, staff_name, data_json, status, created_at) VALUES (?, ?, ?, 'Pending', ?)`,
        [type, staff_name || 'Staff Counter', JSON.stringify(data), createdAt],
        function (err) {
            if (err) return res.status(500).json({ error: err.message });
            res.json({ message: 'Submitted for Admin Approval! Database will update once approved.', id: this.lastID });
        }
    );
});

// Admin Pending Approvals List API
app.get('/api/admin/pending', (req, res) => {
    db.all("SELECT * FROM pending_approvals WHERE status = 'Pending' ORDER BY id DESC", [], (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        const formatted = rows.map(r => ({
            ...r,
            data: JSON.parse(r.data_json || '{}')
        }));
        res.json({ pending: formatted });
    });
});

// Admin Approve Action API
app.post('/api/admin/approve/:id', (req, res) => {
    const { id } = req.params;
    db.get("SELECT * FROM pending_approvals WHERE id = ? AND status = 'Pending'", [id], (err, row) => {
        if (err || !row) return res.status(404).json({ error: 'Pending request not found or already processed' });
        
        const data = JSON.parse(row.data_json || '{}');
        
        if (row.type === 'NEW_CUSTOMER') {
            const { name, phone, email, dob } = data;
            const username = phone ? phone.trim() : 'cust_' + Date.now();
            const rawPassword = Math.floor(100000 + Math.random() * 900000).toString();
            const passwordHash = hashPassword(rawPassword);
            
            db.run(
                `INSERT INTO customers (name, phone, email, dob, username, password) VALUES (?, ?, ?, ?, ?, ?)`,
                [name, phone, email || null, dob || null, username, passwordHash],
                function (err2) {
                    if (err2) return res.status(500).json({ error: err2.message });
                    db.run("UPDATE pending_approvals SET status = 'Approved' WHERE id = ?", [id]);
                    
                    if (email && email.includes('@')) {
                        sendCustomerWelcomeEmail({
                            customerEmail: email,
                            customerName: name,
                            phone: phone,
                            username: username,
                            password: rawPassword
                        }).catch(e => console.error('Welcome email error:', e));
                    }

                    res.json({ message: 'Customer approved & added to database successfully!' });
                }
            );
        } else if (row.type === 'ADD_PAWN') {
            const { customer_id, amount, description, interest_rate, item_weight_grams, item_metal_type, is_udhari } = data;
            const dateAdded = new Date().toISOString();
            db.run(
                `INSERT INTO pawn_records (customer_id, amount, description, date_added, interest_rate, status, item_weight_grams, item_metal_type, is_udhari) VALUES (?, ?, ?, ?, ?, 'Active', ?, ?, ?)`,
                [customer_id, amount, description, dateAdded, interest_rate || 0, item_weight_grams || 0, item_metal_type || 'Gold', is_udhari ? 1 : 0],
                function (err2) {
                    if (err2) return res.status(500).json({ error: err2.message });
                    db.run("UPDATE pending_approvals SET status = 'Approved' WHERE id = ?", [id]);

                    db.get("SELECT * FROM customers WHERE id = ?", [customer_id], (cErr, cust) => {
                        if (cErr) {
                            console.error('[Email] Error fetching customer for pawn email:', cErr);
                        } else if (!cust) {
                            console.log(`[Email] Customer not found for id=${customer_id}, skipping email.`);
                        } else if (!cust.email || !cust.email.includes('@')) {
                            console.log(`[Email] Customer email missing/invalid (${cust.email}), skipping pawn email.`);
                        } else {
                            console.log(`[Email] Sending pawn approval receipt to ${cust.email}...`);
                            sendPawnCreationEmail({
                                customerEmail: cust.email,
                                customerName: cust.name,
                                customerPhone: cust.phone,
                                description,
                                amount,
                                interestRate: interest_rate || 0,
                                itemWeightGrams: item_weight_grams || 0,
                                itemMetalType: item_metal_type || 'Gold',
                                dateAdded
                            }).then(sent => {
                                console.log(`[Email] Pawn creation email ${sent ? 'sent ✅' : 'FAILED ❌'} to ${cust.email}`);
                            }).catch(e => console.error('[Email] Pawn creation email error:', e));
                        }
                    });

                    res.json({ message: 'Pawn record approved & saved!' });
                }
            );
        } else if (row.type === 'RECEIVE_PAYMENT') {
            const { pawn_id, customer_id, amount, payment_type, utr_number, notes } = data;
            const paymentDate = new Date().toISOString();
            const paidAmt = parseFloat(amount || 0);

            db.get(
                `SELECT p.*, c.name as customer_name, c.phone as customer_phone, c.email as customer_email 
                 FROM pawn_records p 
                 LEFT JOIN customers c ON p.customer_id = c.id 
                 WHERE p.id = ?`,
                [pawn_id],
                (pErr, pawn) => {
                    db.run(
                        `INSERT INTO pawn_payments (pawn_id, amount, payment_type, payment_date) VALUES (?, ?, ?, ?)`,
                        [pawn_id, paidAmt, payment_type || 'Online UPI Payment', paymentDate],
                        function (err2) {
                            if (err2) return res.status(500).json({ error: err2.message });

                            let newPrincipal = 0;
                            let actualInterest = 0;
                            let extraTowardsPrincipal = 0;

                            if (pawn) {
                                // 1. Calculate interest up to today using standard shop rule
                                const calculatedInterest = calculateInterest(pawn.amount, pawn.interest_rate, pawn.date_added, pawn.status, null);

                                // Actual interest collected is only up to the due interest, rest goes to principal
                                actualInterest = Math.min(paidAmt, calculatedInterest);
                                extraTowardsPrincipal = Math.max(0, paidAmt - calculatedInterest);
                                newPrincipal = Math.max(0, Math.round(pawn.amount - extraTowardsPrincipal));

                                const ledgerNote = extraTowardsPrincipal > 0 
                                    ? `Byaaj: ₹${actualInterest}, Mool Jama: ₹${extraTowardsPrincipal}`
                                    : (payment_type || 'Online UPI Payment');

                                db.run(
                                    `INSERT INTO interest_ledger (pawn_id, customer_name, customer_phone, item_description, principal_amount, interest_amount, payment_date, payment_type, notes) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
                                    [
                                        pawn_id,
                                        pawn.customer_name || 'Customer Record',
                                        pawn.customer_phone || '',
                                        pawn.description || '',
                                        pawn.amount || 0,
                                        actualInterest,
                                        paymentDate,
                                        payment_type || 'Online UPI Payment',
                                        ledgerNote
                                    ]
                                );

                                // If loan is fully cleared (newPrincipal <= 0), auto-release gehna!
                                if (newPrincipal <= 0) {
                                    db.run(
                                        `UPDATE pawn_records SET status = 'Released', release_date = ?, amount = 0 WHERE id = ?`,
                                        [paymentDate, pawn_id]
                                    );
                                } else if (paidAmt >= calculatedInterest) {
                                    db.run(
                                        `UPDATE pawn_records SET date_added = ?, amount = ? WHERE id = ?`,
                                        [paymentDate, newPrincipal, pawn_id]
                                    );
                                }

                                // Auto-send Payment Approval Receipt Email to Customer
                                const sendReceipt = (email, name, phone) => {
                                    if (email && email.includes('@') && email !== 'N/A') {
                                        sendPaymentApprovalEmail({
                                            customerEmail: email,
                                            customerName: name || 'Customer',
                                            customerPhone: phone || '',
                                            itemDescription: pawn.description || 'Pledged Item',
                                            amount: paidAmt,
                                            paymentType: payment_type || 'Online UPI Payment',
                                            utrNumber: utr_number || data.utr || null,
                                            actualInterest: actualInterest,
                                            extraTowardsPrincipal: extraTowardsPrincipal,
                                            newPrincipal: newPrincipal,
                                            isReleased: newPrincipal <= 0,
                                            approvalDate: paymentDate
                                        }).catch(e => console.error('Payment receipt email error:', e));
                                    }
                                };

                                if (pawn.customer_email) {
                                    sendReceipt(pawn.customer_email, pawn.customer_name, pawn.customer_phone);
                                } else if (pawn.customer_id || customer_id) {
                                    const targetCustId = pawn.customer_id || customer_id;
                                    db.get("SELECT * FROM customers WHERE id = ?", [targetCustId], (cErr, cust) => {
                                        if (!cErr && cust) {
                                            sendReceipt(cust.email, cust.name, cust.phone);
                                        }
                                    });
                                }
                            }

                            db.run("UPDATE pending_approvals SET status = 'Approved' WHERE id = ?", [id]);
                            res.json({ message: (pawn && newPrincipal <= 0) ? 'Loan fully cleared! Gehna marked as Released & receipt emailed to customer.' : 'Payment approved & receipt emailed to customer!' });
                        }
                    );
                }
            );
        } else {
            db.run("UPDATE pending_approvals SET status = 'Approved' WHERE id = ?", [id]);
            res.json({ message: 'Approved successfully!' });
        }
    });
});

// Admin Reject Action API
app.post('/api/admin/reject/:id', (req, res) => {
    const { id } = req.params;
    db.run("UPDATE pending_approvals SET status = 'Rejected' WHERE id = ?", [id], function (err) {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ message: 'Request rejected' });
    });
});

// Get all customers with calculated credit score
app.get('/api/customers', (req, res) => {
    db.all('SELECT * FROM customers ORDER BY id DESC', [], (err, customers) => {
        if (err) {
            console.error('Error fetching customers:', err);
            return res.status(500).json({ error: err.message });
        }
        if (!customers || customers.length === 0) {
            return res.json({ customers: [] });
        }

        db.all('SELECT * FROM pawn_records', [], (err, pawns) => {
            const pawnsByCustomer = {};
            (pawns || []).forEach(p => {
                if (!pawnsByCustomer[p.customer_id]) pawnsByCustomer[p.customer_id] = [];
                pawnsByCustomer[p.customer_id].push(p);
            });

            const now = new Date();
            const formatted = (customers || []).map(c => {
                const customerPawns = pawnsByCustomer[c.id] || [];
                let releasedCount = 0;
                let overdueCount = 0;
                let meltedCount = 0;
                let activeNormalCount = 0;

                customerPawns.forEach(p => {
                    if (p.status === 'Released' || p.status === 'Renewed') {
                        releasedCount++;
                    } else if (p.status === 'Melted') {
                        meltedCount++;
                    } else if (p.status === 'Active') {
                        const startDate = new Date(p.date_added);
                        const diffDays = Math.ceil(Math.abs(now - startDate) / (1000 * 60 * 60 * 24));
                        if (diffDays > 180) overdueCount++;
                        else activeNormalCount++;
                    }
                });

                let score = 700 + (releasedCount * 30) + (activeNormalCount * 10) - (overdueCount * 50) - (meltedCount * 150);
                score = Math.min(900, Math.max(300, score));

                return {
                    ...c,
                    password: '[PROTECTED]',
                    credit_score: score
                };
            });

            res.json({ customers: formatted });
        });
    });
});

// Add a new customer
app.post('/api/customers', upload.single('aadhar_photo'), async (req, res) => {
    const { name, phone, email, dob, username, password } = req.body;
    const dateAdded = new Date().toISOString();
    const finalUsername = (username && username.trim()) ? username.trim() : phone.trim();
    const finalPassword = (password && password.trim()) ? password.trim() : Math.floor(100000 + Math.random() * 900000).toString();
    const hashedPassword = hashPassword(finalPassword);
    const qrToken = 'ljs_' + Date.now() + '_' + Math.random().toString(36).substring(2, 8);

    // Upload aadhar photo to Supabase Storage if provided
    let aadharPhoto = null;
    if (req.file) {
        const ext = path.extname(req.file.originalname) || '.jpg';
        const fileName = `aadhar_${Date.now()}${ext}`;
        const { data: uploadData, error: uploadErr } = await supabase.storage
            .from('uploads')
            .upload(fileName, req.file.buffer, { contentType: req.file.mimetype, upsert: false });
        if (!uploadErr) {
            const { data: urlData } = supabase.storage.from('uploads').getPublicUrl(fileName);
            aadharPhoto = urlData.publicUrl;
        } else {
            console.error('Aadhar photo upload error:', uploadErr);
        }
    }

    db.run(
        `INSERT INTO customers (name, phone, email, dob, dateAdded, aadhar_photo, username, password, qr_token, qr_active, portal_active) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 1)`,
        [name, phone, email, dob, dateAdded, aadharPhoto, finalUsername, hashedPassword, qrToken],
        function (err) {
            if (err) {
                res.status(500).json({ error: err.message });
                return;
            }
            if (email && email.trim() && email.includes('@')) {
                sendCustomerWelcomeEmail({
                    customerEmail: email.trim(),
                    customerName: name,
                    phone: phone,
                    username: finalUsername,
                    password: finalPassword
                }).catch(e => console.error('[Email] Customer welcome email error:', e));
            }

            res.json({
                message: 'Customer added successfully',
                id: this.lastID,
                username: finalUsername,
                password: finalPassword
            });
        }
    );
});

// Reset Customer PIN API Endpoint
app.post('/api/customers/:id/reset-pin', (req, res) => {
    const { id } = req.params;
    const newPin = Math.floor(100000 + Math.random() * 900000).toString();
    const hashedPassword = hashPassword(newPin);
    db.run('UPDATE customers SET password = ? WHERE id = ?', [hashedPassword, id], function (err) {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ message: 'PIN reset successfully', newPin: newPin });
    });
});

// Delete a customer (Protected by Master Security PIN)
app.delete('/api/customers/:id', (req, res) => {
    const { id } = req.params;
    const providedPin = (req.headers['x-delete-pin'] || '').toString().trim();
    const expectedPin = String(process.env.ADMIN_PASS || '121965').trim();

    if (!providedPin || providedPin !== expectedPin) {
        return res.status(401).json({ error: 'Galat Security PIN! Record delete nahi hua.' });
    }

    db.run('DELETE FROM customers WHERE id = ?', [id], function (err) {
        if (err) {
            console.error('[Delete] Customer delete error:', err);
            res.status(500).json({ error: err.message || 'Delete failed' });
            return;
        }
        console.log(`[Delete] Customer id=${id} deleted successfully.`);
        res.json({ message: 'Customer deleted successfully' });
    });
});

// Add a pawn receipt for a customer
app.post('/api/customers/:id/pawn', upload.single('item_photo'), async (req, res) => {
    const { id } = req.params;
    const { amount, description, interest_rate, item_weight_grams, item_metal_type, is_udhari, locker_location, is_portal_visible } = req.body;
    const dateAdded = new Date().toISOString();
    const rate = interest_rate || 0;
    const weight = item_weight_grams || 0;
    const metal = item_metal_type || 'Gold';
    const udhariFlag = is_udhari === 'true' ? 1 : 0;
    const locker = (locker_location && locker_location.trim()) ? locker_location.trim() : 'Safe Vault';
    const portalVisible = (is_portal_visible === 0 || is_portal_visible === '0' || is_portal_visible === false || is_portal_visible === 'false') ? 0 : 1;

    // Upload item photo to Supabase Storage if provided
    let itemPhoto = null;
    if (req.file) {
        const ext = path.extname(req.file.originalname) || '.jpg';
        const fileName = `item_${Date.now()}${ext}`;
        const { data: uploadData, error: uploadErr } = await supabase.storage
            .from('uploads')
            .upload(fileName, req.file.buffer, { contentType: req.file.mimetype, upsert: false });
        if (!uploadErr) {
            const { data: urlData } = supabase.storage.from('uploads').getPublicUrl(fileName);
            itemPhoto = urlData.publicUrl;
        } else {
            console.error('Item photo upload error:', uploadErr);
        }
    }

    db.run(
        `INSERT INTO pawn_records (customer_id, amount, description, date_added, interest_rate, status, item_photo, item_weight_grams, item_metal_type, is_udhari, locker_location, is_portal_visible) VALUES (?, ?, ?, ?, ?, 'Active', ?, ?, ?, ?, ?, ?)`,
        [id, amount, description, dateAdded, rate, itemPhoto, weight, metal, udhariFlag, locker, portalVisible],
        function (err) {
            if (err) {
                res.status(500).json({ error: err.message });
                return;
            }

            const newPawnId = this.lastID;

            // Send Pawn Creation Receipt Email to Customer
            db.get('SELECT * FROM customers WHERE id = ?', [id], (cErr, cust) => {
                const targetEmail = (cust && cust.email) ? cust.email.trim() : '';
                if (!cErr && targetEmail && targetEmail.includes('@') && targetEmail.toUpperCase() !== 'N/A') {
                    console.log(`[Email] Sending pawn creation receipt to ${targetEmail}...`);
                    sendPawnCreationEmail({
                        customerEmail: targetEmail,
                        customerName: cust.name,
                        customerPhone: cust.phone,
                        description: description,
                        amount: amount,
                        interestRate: rate,
                        itemWeightGrams: weight,
                        itemMetalType: metal,
                        dateAdded: dateAdded
                    }).then(sent => {
                        if (sent) console.log(`[Email] Pawn receipt sent successfully to ${targetEmail}`);
                    }).catch(e => console.error('[Email] Pawn creation email error:', e));
                } else {
                    console.log(`[Email] Skipping pawn email - customer email missing or invalid (id=${id}, email=${cust ? cust.email : 'not found'})`);
                }
            });

            res.json({
                message: 'Pawn receipt added successfully',
                id: newPawnId
            });
        }
    );
});

// Get all pawn receipts for a customer
app.get('/api/customers/:id/pawn', (req, res) => {
    const { id } = req.params;
    db.all(`
        SELECT p.*,
               COALESCE((SELECT SUM(amount) FROM pawn_payments WHERE pawn_id = p.id), 0) as total_jama
        FROM pawn_records p 
        WHERE p.customer_id = ? 
        ORDER BY p.id DESC
    `, [id], (err, rows) => {
        if (err) {
            res.status(500).json({ error: err.message });
            return;
        }
        res.json({ pawn_records: rows });
    });
});

// Toggle/update pawn portal visibility
app.put('/api/pawns/:pawnId/portal-visibility', (req, res) => {
    const { pawnId } = req.params;
    const { is_portal_visible } = req.body;
    const visibleVal = (is_portal_visible === 0 || is_portal_visible === '0' || is_portal_visible === false || is_portal_visible === 'false') ? 0 : 1;

    db.run('UPDATE pawn_records SET is_portal_visible = ? WHERE id = ?', [visibleVal, pawnId], function(err) {
        if (err) {
            console.error('[Pawn Visibility] Update error:', err);
            return res.status(500).json({ error: err.message });
        }
        console.log(`[Pawn Visibility] Pawn id=${pawnId} portal visibility updated to ${visibleVal}`);
        res.json({ message: 'Portal visibility updated successfully', is_portal_visible: visibleVal });
    });
});

// Get all active pawns for Recovery Time calculation (sorted oldest date_added first)
app.get('/api/recovery-pawns', (req, res) => {
    db.all(`
        SELECT p.*, c.name as customer_name, c.phone as customer_phone,
               COALESCE((SELECT SUM(amount) FROM pawn_payments WHERE pawn_id = p.id), 0) as total_jama
        FROM pawn_records p
        JOIN customers c ON p.customer_id = c.id
        WHERE p.status = 'Active'
        ORDER BY p.date_added ASC
    `, [], (err, rows) => {
        if (err) {
            res.status(500).json({ error: err.message });
            return;
        }
        res.json({ pawns: rows || [] });
    });
});

// Release a pawn receipt
app.put('/api/customers/:id/pawn/:pawnId/release', (req, res) => {
    const { pawnId } = req.params;
    const releaseDate = new Date().toISOString();

    db.get(
        `SELECT p.*, c.name as customer_name, c.phone as customer_phone 
         FROM pawn_records p 
         LEFT JOIN customers c ON p.customer_id = c.id 
         WHERE p.id = ?`,
        [pawnId],
        (pErr, pawn) => {
            db.run(
                `UPDATE pawn_records SET status = 'Released', release_date = ? WHERE id = ?`,
                [releaseDate, pawnId],
                function (err) {
                    if (err) {
                        res.status(500).json({ error: err.message });
                        return;
                    }

                    if (pawn) {
                        const calculatedInterest = calcServerPawnInterest(pawn.amount, pawn.interest_rate, pawn.date_added, 'Released', releaseDate);
                        db.run(
                            `INSERT INTO interest_ledger (pawn_id, customer_name, customer_phone, item_description, principal_amount, interest_amount, payment_date, payment_type, notes) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
                            [
                                pawn.id,
                                pawn.customer_name || 'Customer Record',
                                pawn.customer_phone || '',
                                pawn.description || '',
                                pawn.amount || 0,
                                calculatedInterest,
                                releaseDate,
                                'Release Interest Collection',
                                'Pawn Released'
                            ]
                        );
                    }

                    res.json({ message: 'Pawn released successfully' });
                }
            );
        }
    );
});

// Melt a pawn
app.put('/api/customers/:id/pawn/:pawnId/melt', (req, res) => {
    const { pawnId } = req.params;
    const { melt_pure_weight, melt_notes } = req.body;
    const meltDate = new Date().toISOString();

    db.run(
        `UPDATE pawn_records SET status = 'Melted', melt_date = ?, melt_pure_weight = ?, melt_notes = ? WHERE id = ?`,
        [meltDate, melt_pure_weight || 0, melt_notes || '', pawnId],
        function (err) {
            if (err) {
                res.status(500).json({ error: err.message });
                return;
            }
            res.json({ message: 'Pawn marked as melted' });
        }
    );
});

// Renew a pawn receipt (Byaaj Closing & Auto Issue Fresh Receipt)
app.post('/api/customers/:id/pawn/:pawnId/renew', (req, res) => {
    const { id: customerId, pawnId } = req.params;
    const {
        interest_collected,
        new_principal_amount,
        new_interest_rate,
        new_locker_location,
        notes
    } = req.body;

    const renewDate = new Date().toISOString();

    db.get(
        `SELECT p.*, c.name as customer_name, c.phone as customer_phone 
         FROM pawn_records p 
         LEFT JOIN customers c ON p.customer_id = c.id 
         WHERE p.id = ? AND p.customer_id = ?`,
        [pawnId, customerId],
        (pErr, oldPawn) => {
            if (pErr || !oldPawn) {
                return res.status(404).json({ error: 'Original pawn receipt not found' });
            }

            const settledInterest = parseFloat(interest_collected) || 0;
            const newPrincipal = parseFloat(new_principal_amount) || oldPawn.amount;
            const newRate = parseFloat(new_interest_rate) || oldPawn.interest_rate || 2;
            const locker = (new_locker_location && new_locker_location.trim()) ? new_locker_location.trim() : (oldPawn.locker_location || 'Safe Vault');
            const renewNotes = notes || `Renewed on ${new Date().toLocaleDateString('en-IN')}`;

            // 1. Update Old Pawn to 'Renewed' status
            db.run(
                `UPDATE pawn_records SET status = 'Renewed', release_date = ? WHERE id = ?`,
                [renewDate, pawnId],
                function (err) {
                    if (err) return res.status(500).json({ error: err.message });

                    // 2. Record interest collection payment
                    if (settledInterest > 0) {
                        db.run(
                            `INSERT INTO pawn_payments (pawn_id, amount, payment_type, payment_date) VALUES (?, ?, ?, ?)`,
                            [pawnId, settledInterest, 'Byaaj Closing Interest Settlement', renewDate]
                        );

                        db.run(
                            `INSERT INTO interest_ledger (pawn_id, customer_name, customer_phone, item_description, principal_amount, interest_amount, payment_date, payment_type, notes) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
                            [
                                oldPawn.id,
                                oldPawn.customer_name || 'Customer Record',
                                oldPawn.customer_phone || '',
                                oldPawn.description || '',
                                oldPawn.amount || 0,
                                settledInterest,
                                renewDate,
                                'Byaaj Closing Interest Collection',
                                renewNotes
                            ]
                        );
                    }

                    // 3. Issue new Active Pawn Receipt starting today
                    const newDescription = oldPawn.description.includes('(Renewed)') 
                        ? oldPawn.description 
                        : `${oldPawn.description} (Renewed)`;
                    const renewVisibility = (oldPawn.is_portal_visible === 0 || oldPawn.is_portal_visible === '0' || oldPawn.is_portal_visible === false) ? 0 : 1;

                    db.run(
                        `INSERT INTO pawn_records (customer_id, amount, description, date_added, interest_rate, status, item_photo, item_weight_grams, item_metal_type, is_udhari, locker_location, is_portal_visible) VALUES (?, ?, ?, ?, ?, 'Active', ?, ?, ?, ?, ?, ?)`,
                        [
                            customerId,
                            newPrincipal,
                            newDescription,
                            renewDate,
                            newRate,
                            oldPawn.item_photo || null,
                            oldPawn.item_weight_grams || 0,
                            oldPawn.item_metal_type || 'Gold',
                            oldPawn.is_udhari || 0,
                            locker,
                            renewVisibility
                        ],
                        function (insErr) {
                            if (insErr) return res.status(500).json({ error: insErr.message });
                            
                            const newId = this.lastID;
                            
                            // Send Pawn Renewal Receipt Email
                            db.get('SELECT * FROM customers WHERE id = ?', [customerId], (cErr, cust) => {
                                const targetEmail = (cust && cust.email) ? cust.email.trim() : '';
                                if (!cErr && targetEmail && targetEmail.includes('@') && targetEmail.toUpperCase() !== 'N/A') {
                                    console.log(`[Email] Sending renewed pawn receipt to ${targetEmail}...`);
                                    sendPawnCreationEmail({
                                        customerEmail: targetEmail,
                                        customerName: cust.name,
                                        customerPhone: cust.phone,
                                        description: newDescription,
                                        amount: newPrincipal,
                                        interestRate: newRate,
                                        itemWeightGrams: oldPawn.item_weight_grams || 0,
                                        itemMetalType: oldPawn.item_metal_type || 'Gold',
                                        dateAdded: renewDate
                                    }).catch(e => console.error('[Email] Pawn renew email error:', e));
                                }
                            });

                            res.json({
                                message: 'Pawn successfully renewed! Fresh receipt created.',
                                newPawnId: newId
                            });
                        }
                    );
                }
            );
        }
    );
});

// Add partial payment
app.post('/api/pawns/:pawnId/payments', (req, res) => {
    const { pawnId } = req.params;
    const { amount, payment_type } = req.body;
    const paymentDate = new Date().toISOString();

    db.get(
        `SELECT p.*, c.name as customer_name, c.phone as customer_phone, c.email as customer_email 
         FROM pawn_records p 
         LEFT JOIN customers c ON p.customer_id = c.id 
         WHERE p.id = ?`,
        [pawnId],
        (pErr, pawn) => {
            db.run(
                `INSERT INTO pawn_payments (pawn_id, amount, payment_type, payment_date) VALUES (?, ?, ?, ?)`,
                [pawnId, amount, payment_type, paymentDate],
                function (err) {
                    if (err) {
                        res.status(500).json({ error: err.message });
                        return;
                    }

                    if (pawn) {
                        const paidAmt = parseFloat(amount || 0);

                        // 1. Calculate interest up to today using standard shop rule
                        const calculatedInterest = calculateInterest(pawn.amount, pawn.interest_rate, pawn.date_added, pawn.status, null);

                        const actualInterest = Math.min(paidAmt, calculatedInterest);
                        const extraTowardsPrincipal = Math.max(0, paidAmt - calculatedInterest);
                        const newPrincipal = Math.max(0, Math.round(pawn.amount - extraTowardsPrincipal));

                        const ledgerNote = extraTowardsPrincipal > 0 
                            ? `Byaaj: ₹${actualInterest}, Mool Jama: ₹${extraTowardsPrincipal}`
                            : (payment_type || 'Payment Received & Date Reset');

                        db.run(
                            `INSERT INTO interest_ledger (pawn_id, customer_name, customer_phone, item_description, principal_amount, interest_amount, payment_date, payment_type, notes) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
                            [
                                pawnId,
                                pawn.customer_name || 'Customer Record',
                                pawn.customer_phone || '',
                                pawn.description || '',
                                pawn.amount || 0,
                                actualInterest,
                                paymentDate,
                                payment_type || 'Partial Interest Payment',
                                ledgerNote
                            ]
                        );

                        // If loan is fully cleared (newPrincipal <= 0), auto-release gehna!
                        if (newPrincipal <= 0) {
                            db.run(
                                `UPDATE pawn_records SET status = 'Released', release_date = ?, amount = 0 WHERE id = ?`,
                                [paymentDate, pawnId]
                            );
                        } else if (paidAmt >= calculatedInterest) {
                            db.run(
                                `UPDATE pawn_records SET date_added = ?, amount = ? WHERE id = ?`,
                                [paymentDate, newPrincipal, pawnId]
                            );
                        }

                        // Send Receipt Email to Customer
                        const sendReceipt = (email, name, phone) => {
                            if (email && email.includes('@') && email !== 'N/A') {
                                sendPaymentApprovalEmail({
                                    customerEmail: email,
                                    customerName: name || 'Customer',
                                    customerPhone: phone || '',
                                    itemDescription: pawn.description || 'Pledged Item',
                                    amount: paidAmt,
                                    paymentType: payment_type || 'Cash / Counter Payment',
                                    utrNumber: null,
                                    actualInterest: actualInterest,
                                    extraTowardsPrincipal: extraTowardsPrincipal,
                                    newPrincipal: newPrincipal,
                                    isReleased: newPrincipal <= 0,
                                    approvalDate: paymentDate
                                }).catch(e => console.error('Payment receipt email error:', e));
                            }
                        };

                        if (pawn.customer_email) {
                            sendReceipt(pawn.customer_email, pawn.customer_name, pawn.customer_phone);
                        } else if (pawn.customer_id) {
                            db.get("SELECT * FROM customers WHERE id = ?", [pawn.customer_id], (cErr, cust) => {
                                if (!cErr && cust) {
                                    sendReceipt(cust.email, cust.name, cust.phone);
                                }
                            });
                        }
                    }

                    res.json({ message: 'Payment added successfully & record updated', id: this.lastID });
                }
            );
        }
    );
});

// Get partial payments for a pawn
app.get('/api/pawns/:pawnId/payments', (req, res) => {
    const { pawnId } = req.params;
    db.all('SELECT * FROM pawn_payments WHERE pawn_id = ? ORDER BY id DESC', [pawnId], (err, rows) => {
        if (err) {
            res.status(500).json({ error: err.message });
            return;
        }
        res.json({ payments: rows });
    });
});

// Get Dashboard Analytics
app.get('/api/reports/dashboard', async (req, res) => {
    try {
        const data = {
            totalActivePrincipal: 0,
            totalInterestCollected: 0,
            totalReleasedItems: 0,
            overdueAccounts: [],
            highRiskAccounts: [],
            goldRate: 0,
            silverRate: 0
        };

        // Helper to promisify db.get
        const dbGet = (sql, params) => new Promise((resolve, reject) => {
            db.get(sql, params, (err, row) => err ? reject(err) : resolve(row));
        });
        const dbAll = (sql, params) => new Promise((resolve, reject) => {
            db.all(sql, params, (err, rows) => err ? reject(err) : resolve(rows || []));
        });

        // 1. Total Active Principal
        const principalRow = await dbGet(`SELECT SUM(amount) as total FROM pawn_records WHERE status = 'Active'`, []);
        if (principalRow && principalRow.total) data.totalActivePrincipal = principalRow.total;

        // 2. Total Released Items
        const releasedRow = await dbGet(`SELECT COUNT(*) as count FROM pawn_records WHERE status = 'Released'`, []);
        if (releasedRow && releasedRow.count) data.totalReleasedItems = releasedRow.count;

        // 3. Overdue Accounts (> 6 months)
        const sixMonthsAgo = new Date();
        sixMonthsAgo.setMonth(sixMonthsAgo.getMonth() - 6);
        const isoSixMonthsAgo = sixMonthsAgo.toISOString();
        const overdueRows = await dbAll(`
            SELECT p.*, c.name as customer_name, c.phone as customer_phone 
            FROM pawn_records p 
            JOIN customers c ON p.customer_id = c.id 
            WHERE p.status = 'Active' AND p.date_added < ?
        `, [isoSixMonthsAgo]);
        data.overdueAccounts = overdueRows;

        // 4. Total Interest Collected (Permanent Interest Ledger + ONLY legacy Released pawns not in ledger)
        // Prevents double-counting interest when a pawn is released via Online Payment / Manual Payment / Release button
        const ledgerEntries = await dbAll(`SELECT * FROM interest_ledger ORDER BY payment_date DESC`, []);
        const ledgerPawnIds = new Set();
        let ledgerTotal = 0;
        ledgerEntries.forEach(r => {
            if (r.pawn_id !== null && r.pawn_id !== undefined && r.pawn_id !== '') {
                ledgerPawnIds.add(Number(r.pawn_id));
            }
            ledgerTotal += parseFloat(r.interest_amount || 0);
        });

        const releasedPawns = await dbAll(`SELECT * FROM pawn_records WHERE status = 'Released'`, []);
        let releasedInterestTotal = 0;
        releasedPawns.forEach(p => {
            if (!ledgerPawnIds.has(Number(p.id))) {
                const interest = calculateInterest(p.amount, p.interest_rate, p.date_added, 'Released', p.release_date);
                releasedInterestTotal += interest;
            }
        });

        data.totalInterestCollected = Math.round(ledgerTotal + releasedInterestTotal);

        // 5. Gold & Silver Rates (prefer synced Daily Rates /g; fallback to settings)
        const rateRows = await dbAll(`SELECT key, value FROM settings WHERE key IN ('gold_rate', 'silver_rate', 'daily_rates_json')`, []);
        let persistedDaily = null;
        rateRows.forEach(r => {
            if (r.key === 'gold_rate') data.goldRate = parseFloat(r.value);
            if (r.key === 'silver_rate') data.silverRate = parseFloat(r.value);
            if (r.key === 'daily_rates_json' && r.value) {
                try { persistedDaily = JSON.parse(r.value); } catch (e) {}
            }
        });
        const effDaily = Object.assign({}, currentDailyRates, persistedDaily || {});
        if (effDaily.gold_22k || effDaily.gold_24k) {
            data.goldRate = Math.round((parseFloat(effDaily.gold_22k) || parseFloat(effDaily.gold_24k)) / 10);
        }
        if (effDaily.silver_1kg || effDaily.silver_10g) {
            data.silverRate = effDaily.silver_1kg
                ? Math.round(parseFloat(effDaily.silver_1kg) / 1000)
                : Math.round(parseFloat(effDaily.silver_10g) / 10);
        }

        // 6. High Risk Accounts
        const highRiskRows = await dbAll(`
            SELECT p.*, c.name as customer_name, c.phone as customer_phone,
                   COALESCE((SELECT SUM(amount) FROM pawn_payments WHERE pawn_id = p.id), 0) as total_jama
            FROM pawn_records p 
            JOIN customers c ON p.customer_id = c.id 
            WHERE p.status = 'Active' AND p.item_weight_grams > 0
        `, []);
        highRiskRows.forEach(p => {
            const weight = parseFloat(p.item_weight_grams) || 0;
            if (weight <= 0 || p.is_udhari == 1) return;
            const interest = calcServerPawnInterest(p.amount, p.interest_rate, p.date_added, p.status, p.release_date);
            const baki = (parseFloat(p.amount) + interest) - parseFloat(p.total_jama);
            const metalType = (p.item_metal_type || 'Gold').trim();
            const rateToUse = /silver/i.test(metalType) ? data.silverRate : data.goldRate;
            const marketValue = weight * rateToUse;
            if (rateToUse > 0 && baki > marketValue) {
                p.baki = Math.round(baki);
                p.marketValue = Math.round(marketValue);
                data.highRiskAccounts.push(p);
            }
        });
        data.highRiskAccounts.sort((a, b) => (b.baki - b.marketValue) - (a.baki - a.marketValue));

        res.json(data);
    } catch (err) {
        console.error('Dashboard error:', err);
        res.status(500).json({ error: err.message });
    }
});

// Get Daily Rokad
app.get('/api/reports/rokad', (req, res) => {
    const dateParam = req.query.date;
    if (!dateParam) {
        return res.status(400).json({ error: 'Date parameter is required' });
    }

    const data = {
        date: dateParam,
        newPawns: [], // Right Side (Naame)
        releasedPawns: [], // Left Side (Jama)
        payments: [], // Left Side (Jama)
        totalNaame: 0,
        totalJama: 0
    };

    db.serialize(() => {
        // 1. New Pawns (Naame)
        db.all(`
            SELECT p.*, c.name as customer_name 
            FROM pawn_records p 
            JOIN customers c ON p.customer_id = c.id 
            WHERE p.date_added LIKE ?
        `, [dateParam + '%'], (err, rows) => {
            if (rows) {
                data.newPawns = rows;
                data.totalNaame = rows.reduce((sum, row) => sum + parseFloat(row.amount || 0), 0);
            }

            // 2. Released Pawns (Jama)
            db.all(`
                SELECT p.*, c.name as customer_name,
                COALESCE((SELECT SUM(amount) FROM pawn_payments WHERE pawn_id = p.id AND payment_date NOT LIKE ?), 0) as total_jama_before,
                COALESCE((SELECT SUM(amount) FROM pawn_payments WHERE pawn_id = p.id AND payment_date LIKE ?), 0) as total_jama_today,
                (SELECT payment_type FROM pawn_payments WHERE pawn_id = p.id AND payment_date LIKE ? ORDER BY id DESC LIMIT 1) as today_payment_type
                FROM pawn_records p 
                JOIN customers c ON p.customer_id = c.id 
                WHERE p.status = 'Released' AND p.release_date LIKE ?
            `, [dateParam + '%', dateParam + '%', dateParam + '%', dateParam + '%'], (err, releasedRows) => {
                const releasedPawnIds = new Set();
                if (releasedRows) {
                    releasedRows.forEach(p => {
                        releasedPawnIds.add(p.id);
                        // Calculate interest dynamically using calcServerPawnInterest
                        const interest = calcServerPawnInterest(p.amount, p.interest_rate, p.date_added, 'Released', p.release_date);
                        
                        const principal = parseFloat(p.amount || 0);
                        const totalJamaBefore = parseFloat(p.total_jama_before || 0);
                        const totalJamaToday = parseFloat(p.total_jama_today || 0);
                        
                        // Final collection: if payment recorded today, that's what was collected; otherwise (principal + interest) - previous payments
                        const finalCollection = totalJamaToday > 0 ? totalJamaToday : Math.max(0, (principal + interest) - totalJamaBefore);
                        
                        p.calculated_interest = interest;
                        p.final_collection = finalCollection > 0 ? finalCollection : 0;
                        p.payment_type = p.today_payment_type || null;
                        data.totalJama += p.final_collection;
                        data.releasedPawns.push(p);
                    });
                }

                // 3. Partial Payments (Jama) - Exclude payments for pawns released today so they don't get double counted
                db.all(`
                    SELECT pp.*, p.description, p.status as pawn_status, p.release_date, c.name as customer_name
                    FROM pawn_payments pp
                    JOIN pawn_records p ON pp.pawn_id = p.id
                    JOIN customers c ON p.customer_id = c.id
                    WHERE pp.payment_date LIKE ?
                `, [dateParam + '%'], (err, paymentRows) => {
                    if (paymentRows) {
                        const genuinePartialPayments = paymentRows.filter(row => !releasedPawnIds.has(row.pawn_id));
                        data.payments = genuinePartialPayments;
                        data.totalJama += genuinePartialPayments.reduce((sum, row) => sum + parseFloat(row.amount || 0), 0);
                    }
                    
                    res.json(data);
                });
            });
        });
    });
});

// Get Advanced Analytics
app.get('/api/reports/analytics', (req, res) => {
    const { startDate, endDate } = req.query;
    
    // Default to last 30 days if no dates provided
    const end = endDate ? new Date(endDate) : new Date();
    const start = startDate ? new Date(startDate) : new Date();
    if (!startDate) start.setDate(start.getDate() - 30);
    
    // Ensure the time portion covers full days
    start.setHours(0, 0, 0, 0);
    end.setHours(23, 59, 59, 999);

    const isoStart = start.toISOString();
    const isoEnd = end.toISOString();

    const results = {
        jama: [],
        naame: []
    };

    db.serialize(() => {
        // Naame: Money going out (New pawns)
        // Group by day of date_added
        db.all(`
            SELECT substr(date_added, 1, 10) as day, SUM(amount) as total 
            FROM pawn_records 
            WHERE date_added BETWEEN ? AND ?
            GROUP BY day
        `, [isoStart, isoEnd], (err, naameRows) => {
            if (naameRows) results.naame = naameRows;

            // Jama: Money coming in (Partial Payments + Released Items)
            // 1. Partial Payments
            db.all(`
                SELECT substr(payment_date, 1, 10) as day, SUM(amount) as total 
                FROM pawn_payments 
                WHERE payment_date BETWEEN ? AND ?
                GROUP BY day
            `, [isoStart, isoEnd], (err, paymentRows) => {
                
                // 2. Released Items (Need to calculate principal + interest minus partial payments BEFORE release date)
                db.all(`
                    SELECT p.*,
                    COALESCE((SELECT SUM(amount) FROM pawn_payments WHERE pawn_id = p.id AND payment_date < p.release_date AND substr(payment_date, 1, 10) != substr(p.release_date, 1, 10)), 0) as total_jama_before,
                    COALESCE((SELECT SUM(amount) FROM pawn_payments WHERE pawn_id = p.id AND substr(payment_date, 1, 10) = substr(p.release_date, 1, 10)), 0) as total_jama_today
                    FROM pawn_records p 
                    WHERE p.status = 'Released' AND p.release_date BETWEEN ? AND ?
                `, [isoStart, isoEnd], (err, releasedRows) => {
                    
                    let jamaMap = {};
                    if (paymentRows) {
                        paymentRows.forEach(r => jamaMap[r.day] = (jamaMap[r.day] || 0) + parseFloat(r.total));
                    }
                    
                    if (releasedRows) {
                        releasedRows.forEach(p => {
                            const day = p.release_date.substring(0, 10);
                            
                            // Calculate interest dynamically using calcServerPawnInterest
                            const interest = calcServerPawnInterest(p.amount, p.interest_rate, p.date_added, 'Released', p.release_date);
                            
                            const principal = parseFloat(p.amount);
                            const totalJamaBefore = parseFloat(p.total_jama_before || 0);
                            const totalJamaToday = parseFloat(p.total_jama_today || 0);
                            const finalCollection = totalJamaToday > 0 ? totalJamaToday : Math.max(0, (principal + interest) - totalJamaBefore);
                            
                            // Subtract totalJamaToday if it was already grouped into paymentRows for this day
                            const netAddition = totalJamaToday > 0 ? 0 : finalCollection;
                            if (netAddition > 0) {
                                jamaMap[day] = (jamaMap[day] || 0) + netAddition;
                            }
                        });
                    }
                    
                    // Convert jamaMap to array
                    results.jama = Object.keys(jamaMap).map(day => ({ day, total: jamaMap[day] }));
                    
                    res.json(results);
                });
            });
        });
    });
});

// Export Data to CSV
app.get('/api/reports/export', (req, res) => {
    const { startDate, endDate } = req.query;
    if (!startDate || !endDate) return res.status(400).send("Dates are required");

    // Ensure the time portion covers full days
    const start = new Date(startDate);
    const end = new Date(endDate);
    start.setHours(0, 0, 0, 0);
    end.setHours(23, 59, 59, 999);
    const isoStart = start.toISOString();
    const isoEnd = end.toISOString();

    const csvRows = [];
    
    // Helper to format date as DD-MM-YYYY so Excel doesn't show ###
    const formatDate = (isoString) => {
        if (!isoString) return '';
        const d = new Date(isoString);
        return `${String(d.getDate()).padStart(2, '0')}-${String(d.getMonth() + 1).padStart(2, '0')}-${d.getFullYear()}`;
    };

    // Helper to escape ALL CSV fields properly
    const escapeCsv = (str) => `"${String(str || '').replace(/"/g, '""')}"`;

    // CSV Header (Added some spaces inside strings to encourage Excel to widen columns)
    csvRows.push(['Date', 'Customer Name', 'Description Details', 'Transaction Type', 'Money Flow', 'Amount (Rs)'].map(escapeCsv).join(','));

    db.serialize(() => {
        // 1. New Pawns (Naame)
        db.all(`SELECT p.*, c.name as customer_name FROM pawn_records p JOIN customers c ON p.customer_id = c.id WHERE p.date_added BETWEEN ? AND ?`, [isoStart, isoEnd], (err, newPawns) => {
            if (newPawns) {
                newPawns.forEach(p => {
                    csvRows.push([
                        formatDate(p.date_added), 
                        p.customer_name, 
                        p.description, 
                        'New Pawn Given', 
                        'Naame (Out)', 
                        parseFloat(p.amount).toFixed(2)
                    ].map(escapeCsv).join(','));
                });
            }

            // 2. Partial Payments (Jama) - only include payments for pawns not released on the same day
            db.all(`SELECT py.*, c.name as customer_name, p.status as pawn_status, p.release_date
                    FROM pawn_payments py 
                    JOIN pawn_records p ON py.pawn_id = p.id 
                    JOIN customers c ON p.customer_id = c.id 
                    WHERE py.payment_date BETWEEN ? AND ?`, [isoStart, isoEnd], (err, payments) => {
                if (payments) {
                    payments.forEach(py => {
                        const payDay = formatDate(py.payment_date);
                        const relDay = formatDate(py.release_date);
                        if (py.pawn_status === 'Released' && payDay === relDay) {
                            return; // Skip duplicate, accounted in Released Items
                        }
                        csvRows.push([
                            formatDate(py.payment_date), 
                            py.customer_name, 
                            py.payment_type ? `Partial Payment (${py.payment_type})` : 'Partial Payment', 
                            'Payment Received', 
                            'Jama (In)', 
                            parseFloat(py.amount).toFixed(2)
                        ].map(escapeCsv).join(','));
                    });
                }

                // 3. Released Items (Jama)
                db.all(`SELECT p.*, c.name as customer_name,
                        COALESCE((SELECT SUM(amount) FROM pawn_payments WHERE pawn_id = p.id AND payment_date < p.release_date AND substr(payment_date, 1, 10) != substr(p.release_date, 1, 10)), 0) as total_jama_before,
                        COALESCE((SELECT SUM(amount) FROM pawn_payments WHERE pawn_id = p.id AND substr(payment_date, 1, 10) = substr(p.release_date, 1, 10)), 0) as total_jama_today,
                        (SELECT payment_type FROM pawn_payments WHERE pawn_id = p.id AND substr(payment_date, 1, 10) = substr(p.release_date, 1, 10) ORDER BY id DESC LIMIT 1) as today_payment_type
                        FROM pawn_records p JOIN customers c ON p.customer_id = c.id 
                        WHERE p.status = 'Released' AND p.release_date BETWEEN ? AND ?`, [isoStart, isoEnd], (err, releasedPawns) => {
                    
                    if (releasedPawns) {
                        releasedPawns.forEach(p => {
                            // Calculate interest dynamically using calcServerPawnInterest
                            const interest = calcServerPawnInterest(p.amount, p.interest_rate, p.date_added, 'Released', p.release_date);
                            
                            const principal = parseFloat(p.amount);
                            const totalJamaBefore = parseFloat(p.total_jama_before || 0);
                            const totalJamaToday = parseFloat(p.total_jama_today || 0);
                            const finalCollection = totalJamaToday > 0 ? totalJamaToday : Math.max(0, (principal + interest) - totalJamaBefore);
                            
                            const descDetails = p.today_payment_type ? `${p.description} [${p.today_payment_type}]` : `${p.description} (Released)`;

                            if (finalCollection > 0) {
                                csvRows.push([
                                    formatDate(p.release_date), 
                                    p.customer_name, 
                                    descDetails, 
                                    'Item Released', 
                                    'Jama (In)', 
                                    finalCollection.toFixed(2)
                                ].map(escapeCsv).join(','));
                            }
                        });
                    }

                    // Sort rows by Date (The first column is Date in DD-MM-YYYY format now, we need to sort by actual date object or reverse to YYYY-MM-DD for sorting)
                    // Better to sort by extracting date part
                    const parseDateStr = (str) => {
                        const parts = str.replace(/"/g, '').split('-');
                        if(parts.length === 3) return new Date(`${parts[2]}-${parts[1]}-${parts[0]}`).getTime();
                        return 0;
                    };

                    const header = csvRows.shift();
                    csvRows.sort((a, b) => parseDateStr(a.split(',')[0]) - parseDateStr(b.split(',')[0]));
                    csvRows.unshift(header);

                    // Add BOM to make Excel read UTF-8 properly (fixes some congestion/encoding issues)
                    const bom = '\uFEFF';
                    const csvString = bom + csvRows.join('\n');
                    
                    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
                    res.setHeader('Content-Disposition', `attachment; filename=ljs_report_${startDate}_to_${endDate}.csv`);
                    res.status(200).send(csvString);
                });
            });
        });
    });
});

// GET Permanent Interest Ledger
app.get('/api/reports/interest-ledger', (req, res) => {
    db.all(`SELECT * FROM interest_ledger ORDER BY payment_date DESC`, [], (err, ledgerRows) => {
        const ledger = ledgerRows || [];
        
        // Fetch existing released pawns & payments to merge if any are not in ledger yet
        db.all(`SELECT p.*, c.name as customer_name, c.phone as customer_phone FROM pawn_records p LEFT JOIN customers c ON p.customer_id = c.id WHERE p.status = 'Released'`, [], (pErr, releasedRows) => {
            db.all(`SELECT pp.*, p.amount as principal_amount, p.description as item_description, c.name as customer_name, c.phone as customer_phone FROM pawn_payments pp LEFT JOIN pawn_records p ON pp.pawn_id = p.id LEFT JOIN customers c ON p.customer_id = c.id`, [], (pmtErr, paymentRows) => {
                
                const ledgerPawnIds = new Set(ledger.map(l => l.pawn_id));
                const mergedLedger = [...ledger];

                // Backfill released pawns if not in ledger
                if (releasedRows) {
                    releasedRows.forEach(p => {
                        if (!ledgerPawnIds.has(p.id)) {
                            const interest = calcServerPawnInterest(p.amount, p.interest_rate, p.date_added, 'Released', p.release_date);
                            mergedLedger.push({
                                id: 'rel_' + p.id,
                                pawn_id: p.id,
                                customer_name: p.customer_name || 'Customer Record',
                                customer_phone: p.customer_phone || '',
                                item_description: p.description || '',
                                principal_amount: p.amount || 0,
                                interest_amount: interest,
                                payment_date: p.release_date || p.date_added,
                                payment_type: 'Release Interest Collection',
                                notes: 'Pawn Released'
                            });
                        }
                    });
                }

                // Backfill partial payments if not in ledger
                if (paymentRows) {
                    paymentRows.forEach(pm => {
                        const existsInLedger = ledger.some(l => l.pawn_id === pm.pawn_id && l.payment_date === pm.payment_date);
                        if (!existsInLedger) {
                            mergedLedger.push({
                                id: 'pmt_' + pm.id,
                                pawn_id: pm.pawn_id,
                                customer_name: pm.customer_name || 'Customer Record',
                                customer_phone: pm.customer_phone || '',
                                item_description: pm.item_description || '',
                                principal_amount: pm.principal_amount || 0,
                                interest_amount: parseFloat(pm.amount || 0),
                                payment_date: pm.payment_date,
                                payment_type: pm.payment_type || 'Partial Interest Payment',
                                notes: 'Partial Payment Received'
                            });
                        }
                    });
                }

                // Sort merged ledger descending by date
                mergedLedger.sort((a, b) => new Date(b.payment_date || 0) - new Date(a.payment_date || 0));

                const now = new Date();
                const todayStr = now.toISOString().substring(0, 10);
                const monthStr = now.toISOString().substring(0, 7);

                let totalAllTime = 0;
                let totalMonth = 0;
                let totalToday = 0;

                mergedLedger.forEach(item => {
                    const amt = parseFloat(item.interest_amount || 0);
                    totalAllTime += amt;
                    if (item.payment_date) {
                        const dStr = item.payment_date.substring(0, 10);
                        if (dStr === todayStr) totalToday += amt;
                        if (dStr.substring(0, 7) === monthStr) totalMonth += amt;
                    }
                });

                res.json({
                    totalAllTime: Math.round(totalAllTime),
                    totalMonth: Math.round(totalMonth),
                    totalToday: Math.round(totalToday),
                    ledger: mergedLedger
                });
            });
        });
    });
});

// Email a pawn receipt
app.post('/api/customers/:id/pawn/:pawnId/email', (req, res) => {
    const { id, pawnId } = req.params;
    
    // Fetch customer and pawn record
    db.get('SELECT * FROM customers WHERE id = ?', [id], (err, customer) => {
        if (err || !customer) return res.status(500).json({ error: 'Customer not found' });
        if (!customer.email || customer.email === 'N/A') return res.status(400).json({ error: 'Customer email is missing' });
        
        db.get('SELECT * FROM pawn_records WHERE id = ? AND customer_id = ?', [pawnId, id], (err, pawn) => {
            if (err || !pawn) return res.status(500).json({ error: 'Pawn record not found' });
            
            const dateStr = new Date(pawn.date_added).toLocaleDateString();
            
            const mailOptions = {
                from: process.env.EMAIL_USER,
                to: customer.email,
                subject: 'Your Pawn Receipt - LJS Jewellers',
                html: `
                <div style="font-family: 'Arial', sans-serif; max-width: 600px; margin: 0 auto; background-color: #fcfbf7; border: 2px solid #d4af37; border-radius: 12px; overflow: hidden; box-shadow: 0 4px 15px rgba(0,0,0,0.1);">
                    <div style="background-color: #111; color: #d4af37; text-align: center; padding: 30px 20px;">
                        <h1 style="margin: 0; font-size: 28px; letter-spacing: 2px; text-transform: uppercase;">LJS Jewellers</h1>
                        <p style="margin: 5px 0 0 0; font-size: 14px; color: #a0a0a0; letter-spacing: 1px;">Trusted Since Generations</p>
                    </div>
                    
                    <div style="padding: 30px;">
                        <h2 style="color: #333; margin-top: 0; border-bottom: 1px solid #eee; padding-bottom: 10px;">Pawn Receipt</h2>
                        
                        <p style="font-size: 16px; color: #555;">Dear <strong>${customer.name}</strong>,</p>
                        <p style="font-size: 15px; color: #555; line-height: 1.5;">Thank you for trusting LJS Jewellers. Below are the details of your recent transaction:</p>
                        
                        <div style="background-color: #fff; border: 1px solid #e0e0e0; border-radius: 8px; padding: 20px; margin: 25px 0;">
                            <table style="width: 100%; border-collapse: collapse;">
                                <tr>
                                    <td style="padding: 8px 0; color: #777; width: 40%;"><strong>Date:</strong></td>
                                    <td style="padding: 8px 0; color: #333; text-align: right;">${dateStr}</td>
                                </tr>
                                <tr>
                                    <td style="padding: 8px 0; color: #777;"><strong>Item Description:</strong></td>
                                    <td style="padding: 8px 0; color: #333; text-align: right;">${pawn.description}</td>
                                </tr>
                                <tr>
                                    <td style="padding: 8px 0; color: #777;"><strong>Interest Rate:</strong></td>
                                    <td style="padding: 8px 0; color: #333; text-align: right;">${pawn.interest_rate || 0}% per month</td>
                                </tr>
                                <tr>
                                    <td style="padding: 12px 0 8px 0; color: #333; font-size: 18px; border-top: 2px dashed #eee;"><strong>Amount Given:</strong></td>
                                    <td style="padding: 12px 0 8px 0; color: #d4af37; text-align: right; font-size: 20px; font-weight: bold;">₹${pawn.amount}</td>
                                </tr>
                            </table>
                        </div>
                        
                        <div style="background-color: #f9f9f9; padding: 15px; border-left: 4px solid #d4af37; border-radius: 4px;">
                            <p style="margin: 0; font-size: 13px; color: #666; line-height: 1.4;">
                                <strong>Note:</strong> Minimum 1 month interest applies if returned within 1-5 days. Half month interest applies if returned within 6-15 days. Day-wise interest applies thereafter.
                            </p>
                        </div>
                    </div>
                    
                    <div style="background-color: #111; color: #a0a0a0; text-align: center; padding: 15px; font-size: 12px;">
                        <p style="margin: 0;">&copy; ${new Date().getFullYear()} LJS Jewellers. All rights reserved.</p>
                        <p style="margin: 5px 0 0 0;">This is an automatically generated electronic receipt.</p>
                    </div>
                </div>
                `
            };

            transporter.sendMail(mailOptions, (error, info) => {
                if (error) {
                    console.error('Email error:', error);
                    return res.status(500).json({ error: String(error) });
                }
                res.json({ message: 'Receipt emailed successfully' });
            });
        });
    });
});

// Save Metal Rate Setting
app.post('/api/settings/rate', (req, res) => {
    const { key, rate } = req.body;
    const now = new Date().toISOString();
    db.run(
        `INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = ?`,
        [key, rate, rate],
        function (err) {
            if (err) return res.status(500).json({ error: err.message });
            // Also update timestamp in settings
            db.run(
                `INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = ?`,
                ['rates_updated_at', now, now],
                () => {}
            );
            res.json({ message: 'Rate updated successfully', key, rate, updated_at: now });
        }
    );
});

// ============================================
// BIRTHDAY EMAIL AUTOMATION (CRON JOB)
// ============================================

// Run every day at 8:00 AM ('0 8 * * *')
// Skipped on Vercel/serverless (no persistent background jobs)
if (!process.env.VERCEL) {
cron.schedule('0 8 * * *', () => {
    console.log('Running daily birthday check...');
    
    // Get today's month and day (MM-DD format)
    const today = new Date();
    const month = String(today.getMonth() + 1).padStart(2, '0');
    const day = String(today.getDate()).padStart(2, '0');
    const todayStr = `-${month}-${day}`; // Matches the end of 'YYYY-MM-DD'

    db.all('SELECT * FROM customers WHERE dob LIKE ?', [`%${todayStr}`], (err, rows) => {
        if (err) {
            console.error('Error fetching birthdays:', err.message);
            return;
        }

        if (rows.length === 0) {
            console.log('No birthdays today.');
            return;
        }

        console.log(`Found ${rows.length} birthdays today!`);

        rows.forEach(customer => {
            if (customer.email && customer.email !== 'N/A') {
                const mailOptions = {
                    from: process.env.EMAIL_USER,
                    to: customer.email,
                    subject: 'Happy Birthday from LJS Jewellers! 🎉',
                    html: `
                        <div style="font-family: Arial, sans-serif; text-align: center; padding: 20px; background-color: #fdfbf7;">
                            <h1 style="color: #d4af37;">Happy Birthday, ${customer.name}! 🎂</h1>
                            <p style="font-size: 16px; color: #333;">
                                Wishing you a very joyous and sparkling birthday. <br>
                                May your year ahead be as shining and beautiful as you are!
                            </p>
                            <br>
                            <p style="font-size: 14px; color: #777;">
                                Warm Regards,<br>
                                <strong>LJS Jewellers</strong>
                            </p>
                        </div>
                    `
                };

                transporter.sendMail(mailOptions, (error, info) => {
                    if (error) {
                        console.error(`Error sending email to ${customer.email}:`, error);
                    } else {
                        console.log(`Birthday email sent to ${customer.email}: ` + info.response);
                    }
                });
            } else {
                console.log(`No email address for ${customer.name}, skipped.`);
            }
        });
    });
});
} // end if (!process.env.VERCEL) — cron not supported on serverless

// Helper for interest calculation on server
// calcServerPawnInterest is an alias for calculateInterest (defined at top of file)
const calcServerPawnInterest = calculateInterest;

// GET Customer QR Pass Details
app.get('/api/customers/:id/qr-pass', (req, res) => {
    const { id } = req.params;
    db.get('SELECT * FROM customers WHERE id = ?', [id], (err, customer) => {
        if (err || !customer) {
            console.error('Customer fetch error:', err);
            return res.status(404).json({ error: 'Customer not found' });
        }
        let token = customer.qr_token;
        if (!token) {
            token = 'ljs_' + customer.id + '_' + Math.random().toString(36).substring(2, 10);
            db.run('UPDATE customers SET qr_token = ?, qr_active = 1 WHERE id = ?', [token, customer.id], (uErr) => {
                if (uErr) console.error('Error saving qr_token:', uErr);
            });
        }
        const active = (customer.qr_active !== undefined && customer.qr_active !== null) ? customer.qr_active : 1;
        const serverIp = getLocalIpAddress();
        res.json({
            id: customer.id,
            name: customer.name,
            phone: customer.phone,
            qr_token: token,
            qr_active: active,
            server_ip: serverIp,
            port: PORT || 3001
        });
    });
});

// PUT Toggle Customer QR Pass Status (Activate/Deactivate)
app.put('/api/customers/:id/qr-status', (req, res) => {
    const { id } = req.params;
    const { qr_active } = req.body; // 1 or 0
    const newStatus = (qr_active === 1 || qr_active === true) ? 1 : 0;
    db.run('UPDATE customers SET qr_active = ? WHERE id = ?', [newStatus, id], function (err) {
        if (err) {
            return res.status(500).json({ error: err.message });
        }
        res.json({ success: true, qr_active: newStatus });
    });
});

// GET Public Passbook Ledger by Token
app.get('/api/passbook/:token', (req, res) => {
    const { token } = req.params;
    db.get('SELECT * FROM customers WHERE qr_token = ?', [token], (err, customer) => {
        if (err || !customer) {
            return res.status(404).json({ active: false, error: 'Passbook link invalid or expired' });
        }
        if (customer.qr_active === 0) {
            return res.json({
                active: false,
                customer: { name: customer.name },
                message: 'This passbook has been deactivated by LJS Jewellers.'
            });
        }
        // Fetch visible pawns for this customer
        db.all('SELECT * FROM pawn_records WHERE customer_id = ? AND (is_portal_visible = 1 OR is_portal_visible IS NULL) ORDER BY id DESC', [customer.id], (err, pawns) => {
            if (err) {
                return res.status(500).json({ error: err.message });
            }
            const pawnIds = (pawns || []).map(p => p.id);
            if (pawnIds.length === 0) {
                return res.json({
                    active: true,
                    customer: { name: customer.name, phone: customer.phone },
                    pawns: [],
                    totalPrincipal: 0,
                    totalInterest: 0,
                    totalJama: 0,
                    netBalance: 0
                });
            }
            db.all(`SELECT * FROM pawn_payments WHERE pawn_id IN (${pawnIds.join(',')})`, [], (err, payments) => {
                const paymentsListByPawn = {};
                (payments || []).forEach(pm => {
                    if (!paymentsListByPawn[pm.pawn_id]) paymentsListByPawn[pm.pawn_id] = [];
                    paymentsListByPawn[pm.pawn_id].push(pm);
                });

                let totalPrincipal = 0;
                let totalInterest = 0;
                let totalJama = 0;

                const formattedPawns = pawns.map(p => {
                    const interest = calculateInterest(p.amount, p.interest_rate, p.date_added, p.status, p.release_date);
                    const pList = paymentsListByPawn[p.id] || [];
                    const pDate = new Date(p.date_added);

                    // Only count payments in the current cycle (after last date reset)
                    // Using > (strictly greater than) - same-day payments already reflected in reduced principal
                    let paidInCycle = 0;
                    pList.forEach(pm => {
                        const payDate = new Date(pm.payment_date);
                        if (p.status === 'Released' || payDate > pDate) {
                            paidInCycle += parseFloat(pm.amount || 0);
                        }
                    });

                    let baki = Math.max(0, Math.round((p.amount + interest) - paidInCycle));
                    if (p.status === 'Released' || p.amount <= 0) baki = 0;

                    if (p.status === 'Active') {
                        totalPrincipal += p.amount;
                        totalInterest += interest;
                        totalJama += paidInCycle;
                    }

                    return {
                        id: p.id,
                        description: p.description,
                        amount: p.amount,
                        interest_rate: p.interest_rate,
                        calculated_interest: Math.round(interest),
                        paid: Math.round(paidInCycle),
                        baki: baki,
                        status: p.status,
                        date_added: p.date_added,
                        item_metal_type: p.item_metal_type || 'Gold',
                        item_weight_grams: p.item_weight_grams || 0,
                        item_photo: p.item_photo,
                        is_udhari: p.is_udhari
                    };
                });

                const netBalance = Math.max(0, Math.round((totalPrincipal + totalInterest) - totalJama));

                res.json({
                    active: true,
                    customer: {
                        name: customer.name,
                        phone: customer.phone
                    },
                    pawns: formattedPawns,
                    totalPrincipal: Math.round(totalPrincipal),
                    totalInterest: Math.round(totalInterest),
                    totalJama: Math.round(totalJama),
                    netBalance: netBalance
                });
            });
        });
    });
});

// GET Common Counter QR URL
app.get('/api/system/common-qr', (req, res) => {
    const serverIp = getLocalIpAddress();
    const port = PORT || 3001;
    res.json({
        server_ip: serverIp,
        port: port,
        portal_url: `http://${serverIp}:${port}/portal.html`
    });
});

// GET Generate Security Captcha
app.get('/api/portal/captcha', (req, res) => {
    const captcha = generateCaptchaSvg();
    res.json({
        token: captcha.token,
        svg: captcha.svg
    });
});

// Helper: Format and return customer portal data (pawns, bills, totals)
function returnCustomerPortalData(customer, res) {
    db.all('SELECT * FROM pawn_records WHERE customer_id = ? AND (is_portal_visible = 1 OR is_portal_visible IS NULL) ORDER BY id DESC', [customer.id], (err, pawns) => {
        if (err) return res.status(500).json({ error: err.message });
        const pawnIds = (pawns || []).map(p => p.id);
        if (pawnIds.length === 0) {
            db.all('SELECT * FROM bills WHERE customer_phone = ? OR customer_id = ? ORDER BY id DESC', [customer.phone, customer.id], (bErr, billRows) => {
                const customerBills = (billRows || []).map(parseBillItems);
                return res.json({
                    role: 'customer',
                    active: true,
                    customer: {
                        id: customer.id,
                        name: customer.name,
                        phone: customer.phone,
                        username: customer.username,
                        email: customer.email || '',
                        dob: customer.dob || '',
                        dateAdded: customer.dateAdded || customer.dateadded || ''
                    },
                    pawns: [],
                    bills: customerBills,
                    totalPrincipal: 0,
                    totalInterest: 0,
                    totalJama: 0,
                    netBalance: 0
                });
            });
            return;
        }

        db.all(`SELECT * FROM pawn_payments WHERE pawn_id IN (${pawnIds.join(',')})`, [], (err, payments) => {
            const paymentsListByPawn = {};
            (payments || []).forEach(pm => {
                if (!paymentsListByPawn[pm.pawn_id]) paymentsListByPawn[pm.pawn_id] = [];
                paymentsListByPawn[pm.pawn_id].push({
                    id: pm.id,
                    amount: pm.amount,
                    payment_type: pm.payment_type || 'Jama',
                    payment_date: pm.payment_date
                });
            });

            let totalPrincipal = 0;
            let totalInterest = 0;
            let totalJama = 0;

            const formattedPawns = pawns.map(p => {
                const interest = calculateInterest(p.amount, p.interest_rate, p.date_added, p.status, p.release_date);
                const pList = paymentsListByPawn[p.id] || [];
                const pDate = new Date(p.date_added);

                // Only count payments made in the current active cycle (since last reset)
                let paidInCycle = 0;
                pList.forEach(pm => {
                    const payDate = new Date(pm.payment_date);
                    if (p.status === 'Released' || payDate > pDate) {
                        paidInCycle += parseFloat(pm.amount || 0);
                    }
                });

                let baki = Math.max(0, Math.round((p.amount + interest) - paidInCycle));
                if (p.status === 'Released' || p.amount <= 0) {
                    baki = 0;
                }

                if (p.status === 'Active') {
                    totalPrincipal += p.amount;
                    totalInterest += interest;
                    totalJama += paidInCycle;
                }

                return {
                    id: p.id,
                    description: p.description,
                    amount: p.amount,
                    interest_rate: p.interest_rate,
                    calculated_interest: Math.round(interest),
                    paid: Math.round(paidInCycle),
                    baki: baki,
                    status: p.status,
                    date_added: p.date_added,
                    item_metal_type: p.item_metal_type || 'Gold',
                    item_weight_grams: p.item_weight_grams || 0,
                    item_photo: p.item_photo,
                    is_udhari: p.is_udhari,
                    payments: pList
                };
            });

            const netBalance = Math.round((totalPrincipal + totalInterest) - totalJama);

            // Also fetch customer bills
            db.all('SELECT * FROM bills WHERE customer_phone = ? OR customer_id = ? ORDER BY id DESC', [customer.phone, customer.id], (bErr, billRows) => {
                const customerBills = (billRows || []).map(parseBillItems);
                res.json({
                    role: 'customer',
                    active: true,
                    customer: {
                        id: customer.id,
                        name: customer.name,
                        phone: customer.phone,
                        username: customer.username,
                        email: customer.email || '',
                        dob: customer.dob || '',
                        dateAdded: customer.dateAdded || customer.dateadded || ''
                    },
                    pawns: formattedPawns,
                    bills: customerBills,
                    totalPrincipal: Math.round(totalPrincipal),
                    totalInterest: Math.round(totalInterest),
                    totalJama: Math.round(totalJama),
                    netBalance: Math.max(0, netBalance)
                });
            });
        });
    });
}

// POST Customer Portal Login (Step 1: Credentials & CAPTCHA -> Issues MFA Challenge)
app.post('/api/portal/login', (req, res) => {
    // SECURITY: Brute-force check
    const ip = (req.headers['x-forwarded-for'] || req.ip || 'unknown').split(',')[0].trim();
    const bf = checkBruteForce(ip);
    if (bf.blocked) {
        return res.status(429).json({
            error: `Too many failed attempts. Try again in ${bf.mins} minute${bf.mins > 1 ? 's' : ''}.`
        });
    }

    const { username, password, captchaToken, captchaAnswer } = req.body;
    if (!username || !password) {
        return res.status(400).json({ error: 'Please enter Username/Phone and Password/PIN.' });
    }

    const cleanInput = username.trim();
    const cleanPwd = password.trim();

    // Check Admin Login (Support 'admin', 'jitendra', env variables)
    const configuredAdmin = String(process.env.ADMIN_USER || 'jitendra').trim().toLowerCase();
    const validAdminUsers = [configuredAdmin, 'admin', 'jitendra', 'owner'];
    const adminPass = String(process.env.ADMIN_PASS || process.env.DELETE_PIN || '121965').trim();

    if (validAdminUsers.includes(cleanInput.toLowerCase()) && String(cleanPwd).trim() === adminPass) {
        clearFailedLogin(ip);
        return res.json({
            role: 'admin',
            message: 'Admin login successful'
        });
    }

    // Verify CAPTCHA for Customer Login
    if (!captchaToken || !captchaAnswer || !verifyCaptcha(captchaToken, captchaAnswer)) {
        return res.status(400).json({ error: 'Incorrect security CAPTCHA. Please enter the characters shown in the box.', reloadCaptcha: true });
    }

    const phoneClean = cleanInput.replace(/[^0-9]/g, '');

    db.all(
        'SELECT * FROM customers WHERE username = ? OR phone = ? OR REPLACE(phone, " ", "") = ? OR REPLACE(phone, "-", "") = ?',
        [cleanInput, cleanInput, phoneClean, phoneClean],
        async (err, customers) => {
            if (err) {
                console.error('Portal Login Error:', err);
                return res.status(500).json({ error: 'Database query error.' });
            }
            if (!customers || customers.length === 0) {
                recordFailedLogin(ip);
                return res.status(401).json({ error: 'Invalid Username/Phone or Password/PIN.', reloadCaptcha: true });
            }

            const customer = customers.find(c => verifyPassword(cleanPwd, c.password));
            if (!customer) {
                recordFailedLogin(ip);
                return res.status(401).json({ error: 'Invalid Username/Phone or Password/PIN.', reloadCaptcha: true });
            }

            // Auto-upgrade legacy plain text password to bcrypt hash in DB
            if (!isBcryptHash(customer.password)) {
                const newHash = hashPassword(cleanPwd);
                db.run('UPDATE customers SET password = ? WHERE id = ?', [newHash, customer.id]);
            }

            const portalSettings = await getPortalAccessSettings();
            if (!isCustomerPortalAllowed(portalSettings, customer)) {
                return res.status(403).json({
                    active: false,
                    error: getPortalBlockedMessage(portalSettings)
                });
            }

            // Verify customer has a registered email address
            const hasEmail = customer.email && customer.email.includes('@') && customer.email !== 'N/A';
            if (!hasEmail) {
                return res.status(400).json({
                    error: 'No registered email address found for this account. Please contact LJS Jewellers counter staff to register your email address for OTP verification.',
                    reloadCaptcha: true
                });
            }

            // Check if server has email credentials configured
            if (!process.env.EMAIL_USER || !process.env.EMAIL_PASS) {
                console.error('[MFA Error] EMAIL_USER or EMAIL_PASS environment variable is missing on this server!');
                return res.status(500).json({
                    error: 'Email service configuration missing on server (EMAIL_USER / EMAIL_PASS). Please configure environment variables in Vercel settings.'
                });
            }

            // Step 1 Success: Generate 6-Digit MFA OTP
            clearFailedLogin(ip); // Clear brute-force counter on successful credentials
            const otp = Math.floor(100000 + Math.random() * 900000).toString();
            console.log(`[Customer MFA OTP] Generated code for ${customer.name} (${customer.phone}): ${otp}`);

            // Await email delivery (critical for Vercel serverless functions so execution is not frozen prematurely)
            let emailSent = false;
            try {
                emailSent = await sendCustomerOtpEmail({
                    customerEmail: customer.email,
                    customerName: customer.name,
                    otp: otp,
                    expiresInMinutes: 10
                });
            } catch (mailErr) {
                console.error('[MFA Email Send Error]:', mailErr);
            }

            if (!emailSent) {
                return res.status(500).json({
                    error: `Unable to deliver OTP email to ${customer.email}. Please verify your email or check server settings.`
                });
            }

            const mfaToken = signMfaChallenge({
                customerId: customer.id,
                otp: otp,
                phone: customer.phone,
                email: customer.email,
                name: customer.name
            });

            const maskedEmail = customer.email.replace(/(.{2})(.*)(@.*)/, '$1***$3');
            const maskedContact = `📧 ${maskedEmail}`;

            res.json({
                mfaRequired: true,
                mfaToken: mfaToken,
                maskedContact: maskedContact,
                message: `6-digit OTP code has been sent to your email: ${maskedEmail}`
            });
        }
    );
});

// POST Customer Portal MFA Verify (Step 2: 6-Digit OTP Verification)
app.post('/api/portal/verify-otp', (req, res) => {
    const { mfaToken, otp } = req.body;
    if (!mfaToken || !otp) {
        return res.status(400).json({ error: 'Please enter the 6-digit OTP code.' });
    }

    const verification = verifyMfaChallenge(mfaToken, otp);
    if (!verification.valid) {
        return res.status(400).json({ error: verification.error || 'Invalid OTP code. Please try again.' });
    }

    const customerId = verification.customerId;
    db.get('SELECT * FROM customers WHERE id = ?', [customerId], async (err, customer) => {
        if (err || !customer) {
            return res.status(404).json({ error: 'Customer record not found. Please log in again.' });
        }

        const portalSettings = await getPortalAccessSettings();
        if (!isCustomerPortalAllowed(portalSettings, customer)) {
            return res.status(403).json({
                active: false,
                error: getPortalBlockedMessage(portalSettings)
            });
        }

        console.log(`[MFA Success] Customer ${customer.name} (id=${customer.id}) verified successfully.`);
        returnCustomerPortalData(customer, res);
    });
});

// POST Resend Customer Portal MFA OTP
app.post('/api/portal/resend-otp', (req, res) => {
    const { mfaToken } = req.body;
    if (!mfaToken) {
        return res.status(400).json({ error: 'Missing security token. Please log in again.' });
    }

    let payload;
    try {
        const parts = mfaToken.split('.');
        const b64 = parts[0];
        const sig = parts[1];
        const expectedSig = crypto.createHmac('sha256', AUTH_SECRET).update(b64).digest('base64url');
        if (sig !== expectedSig) {
            return res.status(400).json({ error: 'Invalid security token.' });
        }
        payload = JSON.parse(Buffer.from(b64, 'base64url').toString('utf8'));
    } catch (e) {
        return res.status(400).json({ error: 'Malformed security token.' });
    }

    if (!payload.cid) {
        return res.status(400).json({ error: 'Invalid token data.' });
    }

    db.get('SELECT * FROM customers WHERE id = ?', [payload.cid], async (err, customer) => {
        if (err || !customer) {
            return res.status(404).json({ error: 'Customer record not found.' });
        }

        const hasEmail = customer.email && customer.email.includes('@') && customer.email !== 'N/A';
        if (!hasEmail) {
            return res.status(400).json({ error: 'No registered email address found for this customer.' });
        }

        if (!process.env.EMAIL_USER || !process.env.EMAIL_PASS) {
            return res.status(500).json({
                error: 'Email service configuration missing on server (EMAIL_USER / EMAIL_PASS). Please configure environment variables in Vercel settings.'
            });
        }

        const newOtp = Math.floor(100000 + Math.random() * 900000).toString();
        console.log(`[Customer MFA] Resent OTP for ${customer.name} (${customer.phone}): ${newOtp}`);

        // Await email delivery for Vercel serverless environment
        let emailSent = false;
        try {
            emailSent = await sendCustomerOtpEmail({
                customerEmail: customer.email,
                customerName: customer.name,
                otp: newOtp,
                expiresInMinutes: 10
            });
        } catch (mailErr) {
            console.error('[MFA Resend Email Error]:', mailErr);
        }

        if (!emailSent) {
            return res.status(500).json({ error: 'Failed to deliver new OTP email. Please try again or contact store.' });
        }

        const newMfaToken = signMfaChallenge({
            customerId: customer.id,
            otp: newOtp,
            phone: customer.phone,
            email: customer.email,
            name: customer.name
        });

        const maskedEmail = customer.email.replace(/(.{2})(.*)(@.*)/, '$1***$3');
        const maskedContact = `📧 ${maskedEmail}`;

        res.json({
            message: `A new 6-digit OTP has been sent to ${maskedEmail}`,
            mfaToken: newMfaToken,
            maskedContact: maskedContact
        });
    });
});

// PUT Toggle Customer Portal Access (Activate/Deactivate - legacy endpoint kept in sync)
app.put('/api/customers/:id/portal-status', async (req, res) => {
    const cid = Number(req.params.id);
    const { portal_active } = req.body || {};
    const status = (portal_active === 1 || portal_active === true) ? 1 : 0;
    try {
        await dbRunPromise('UPDATE customers SET portal_active = ? WHERE id = ?', [status, cid]);
    } catch (e) {}
    try {
        const current = await getPortalAccessSettings();
        let allowedList = [...(current.allowed_customer_ids || [])];
        let blockedList = [...(current.blocked_customer_ids || [])];
        if (status === 1) {
            if (!allowedList.includes(cid)) allowedList.push(cid);
            blockedList = blockedList.filter(x => Number(x) !== cid);
        } else {
            allowedList = allowedList.filter(x => Number(x) !== cid);
            if (!blockedList.includes(cid)) blockedList.push(cid);
        }
        await savePortalAccessSettings({
            ...current,
            allowed_customer_ids: allowedList,
            blocked_customer_ids: blockedList
        });
    } catch (e) {}
    res.json({ success: true, portal_active: status });
});

// GET Customer Portal Profile Refresh (keeps Email / DOB / Name synced & enforces Portal Access Control)
app.get('/api/portal/profile', (req, res) => {
    const { customer_id, phone } = req.query;
    if (!customer_id) {
        return res.status(400).json({ success: false, error: 'Customer ID required.' });
    }
    db.get('SELECT * FROM customers WHERE id = ?', [customer_id], async (err, customer) => {
        if (err || !customer) {
            return res.status(404).json({ success: false, error: 'Customer not found.' });
        }
        const reqPhone = String(phone || '').replace(/[^0-9]/g, '');
        const dbPhone = String(customer.phone || '').replace(/[^0-9]/g, '');
        if (reqPhone && dbPhone && reqPhone !== dbPhone && !dbPhone.endsWith(reqPhone) && !reqPhone.endsWith(dbPhone)) {
            return res.status(403).json({ success: false, error: 'Unauthorized.' });
        }
        const portalSettings = await getPortalAccessSettings();
        if (!isCustomerPortalAllowed(portalSettings, customer)) {
            return res.status(403).json({
                success: false,
                active: false,
                error: getPortalBlockedMessage(portalSettings)
            });
        }
        res.json({
            success: true,
            customer: {
                id: customer.id,
                name: customer.name,
                phone: customer.phone,
                username: customer.username,
                email: customer.email || '',
                dob: customer.dob || '',
                dateAdded: customer.dateAdded || customer.dateadded || ''
            }
        });
    });
});

// POST Customer Portal Self-Service Password / PIN Update
app.post('/api/portal/change-password', authRateLimit, (req, res) => {
    const { customer_id, phone, current_password, new_password } = req.body || {};

    if (!customer_id || !current_password || !new_password) {
        return res.status(400).json({ success: false, error: 'Current password aur naya password dono daalna zaroori hai.' });
    }

    const cleanNew = String(new_password).trim();
    if (cleanNew.length < 4 || cleanNew.length > 50) {
        return res.status(400).json({ success: false, error: 'Naya password kam se kam 4 aur maximum 50 characters ka hona chahiye.' });
    }

    db.get('SELECT * FROM customers WHERE id = ?', [customer_id], async (err, customer) => {
        if (err || !customer) {
            return res.status(404).json({ success: false, error: 'Customer account nahi mila.' });
        }

        // Verify phone matches the account to prevent tampering
        const reqPhone = String(phone || '').replace(/[^0-9]/g, '');
        const dbPhone = String(customer.phone || '').replace(/[^0-9]/g, '');
        if (reqPhone && dbPhone && reqPhone !== dbPhone && !dbPhone.endsWith(reqPhone) && !reqPhone.endsWith(dbPhone)) {
            return res.status(403).json({ success: false, error: 'Unauthorized account mismatch.' });
        }

        const portalSettings = await getPortalAccessSettings();
        if (!isCustomerPortalAllowed(portalSettings, customer)) {
            return res.status(403).json({ success: false, active: false, error: getPortalBlockedMessage(portalSettings) });
        }

        if (!verifyPassword(current_password, customer.password)) {
            return res.status(401).json({ success: false, error: 'Purana Password / PIN galat hai. Kripya sahi password daalein.' });
        }

        const hashed = hashPassword(cleanNew);
        db.run('UPDATE customers SET password = ? WHERE id = ?', [hashed, customer.id], async function (updErr) {
            if (updErr) {
                console.error('[Portal Change Password Error]:', updErr);
                return res.status(500).json({ success: false, error: 'Database error while updating password.' });
            }

            // Send security notification email if customer has an email
            let emailNotified = false;
            const cleanEmail = (customer.email || '').trim();
            if (cleanEmail && cleanEmail.includes('@') && cleanEmail.toUpperCase() !== 'N/A' && process.env.EMAIL_USER && process.env.EMAIL_PASS) {
                try {
                    await new Promise((resolve) => {
                        transporter.sendMail({
                            from: `"LJS Jewellers Security" <${process.env.EMAIL_USER}>`,
                            to: cleanEmail,
                            subject: '🔐 Security Alert: Your LJS Portal Password Was Updated',
                            html: `
                                <div style="font-family: Arial, sans-serif; max-width: 560px; margin: 0 auto; border: 1.5px solid #d4af37; border-radius: 12px; overflow: hidden;">
                                    <div style="background: #0f172a; color: #fbbf24; padding: 18px 22px; text-align: center;">
                                        <h2 style="margin: 0; font-size: 18px;">🔐 LJS JEWELLERS • ACCOUNT SECURITY</h2>
                                    </div>
                                    <div style="padding: 20px 22px; color: #0f172a; font-size: 14px; line-height: 1.6;">
                                        <p>Namaste <strong>${customer.name}</strong> Ji,</p>
                                        <p>Aapke <strong>LJS Customer Portal</strong> ka Password / Secret PIN abhi update kiya gaya hai (${new Date().toLocaleString('en-IN')}).</p>
                                        <p style="background: #fffbeb; border: 1px solid #fde68a; padding: 10px 12px; border-radius: 8px; color: #78350f; font-size: 13px;">
                                            Agar yeh change aapne nahi kiya hai, toh turant hamare store par sampark karein: <strong>+91 92169 53892 / +91 94147 13892</strong>.
                                        </p>
                                    </div>
                                </div>`
                        }, (mailErr) => {
                            if (!mailErr) emailNotified = true;
                            resolve();
                        });
                    });
                } catch (e) {}
            }

            console.log(`[Portal Security] Password updated by customer ${customer.name} (id=${customer.id})`);
            res.json({
                success: true,
                emailNotified,
                message: '✅ Aapka naya password save ho gaya hai! Agli baar naye password se login karein.'
            });
        });
    });
});

// -------------------------------------------------------------
// ONLINE PAYMENT CONTROL (OFF / TRUSTED ONLY / ALL + REQUEST MODE)
// -------------------------------------------------------------
let cachedOnlinePaySettings = {
    mode: 'off', // 'off' (Request Only), 'trusted' (Trusted Customers Only), 'all' (Everyone ON)
    max_online_amount: 0, // 0 = no limit
    trusted_customer_ids: [],
    upi_id: process.env.SHOP_UPI_ID || '9216953892-2@ybl',
    updated_at: null
};

async function getOnlinePaySettings() {
    try {
        const rows = await dbAllPromise(`SELECT key, value FROM settings WHERE key IN ('online_pay_settings_json')`, []);
        if (rows && rows.length > 0 && rows[0].value) {
            const parsed = JSON.parse(rows[0].value);
            cachedOnlinePaySettings = Object.assign({}, cachedOnlinePaySettings, parsed, {
                mode: ['off', 'trusted', 'all'].includes(parsed.mode) ? parsed.mode : 'off',
                max_online_amount: Math.max(0, Math.round(parseFloat(parsed.max_online_amount || 0) || 0)),
                trusted_customer_ids: Array.isArray(parsed.trusted_customer_ids)
                    ? parsed.trusted_customer_ids.map(x => Number(x)).filter(n => !isNaN(n))
                    : [],
                upi_id: (parsed.upi_id && String(parsed.upi_id).trim()) || cachedOnlinePaySettings.upi_id
            });
        }
    } catch (e) {}
    return cachedOnlinePaySettings;
}

async function saveOnlinePaySettings(nextObj) {
    const clean = {
        mode: ['off', 'trusted', 'all'].includes(nextObj.mode) ? nextObj.mode : 'off',
        max_online_amount: Math.max(0, Math.round(parseFloat(nextObj.max_online_amount || 0) || 0)),
        trusted_customer_ids: Array.isArray(nextObj.trusted_customer_ids)
            ? [...new Set(nextObj.trusted_customer_ids.map(x => Number(x)).filter(n => !isNaN(n)))]
            : [],
        upi_id: (nextObj.upi_id && String(nextObj.upi_id).trim()) || process.env.SHOP_UPI_ID || '9216953892-2@ybl',
        updated_at: new Date().toISOString()
    };
    const jsonVal = JSON.stringify(clean);
    await dbRunPromise(
        `INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = ?`,
        ['online_pay_settings_json', jsonVal, jsonVal]
    );
    cachedOnlinePaySettings = clean;
    return clean;
}

function isCustomerOnlinePayAllowed(settings, customerId) {
    if (!settings) return false;
    if (settings.mode === 'all') return true;
    if (settings.mode === 'trusted' && customerId) {
        return settings.trusted_customer_ids.includes(Number(customerId));
    }
    return false;
}

// GET /api/online-pay-settings (Admin UI)
app.get('/api/online-pay-settings', async (req, res) => {
    const settings = await getOnlinePaySettings();
    res.json({ success: true, settings });
});

// POST /api/online-pay-settings (Admin updates global mode / max limit / upi_id)
app.post('/api/online-pay-settings', async (req, res) => {
    try {
        const current = await getOnlinePaySettings();
        const b = req.body || {};
        const saved = await saveOnlinePaySettings({
            mode: b.mode !== undefined ? b.mode : current.mode,
            max_online_amount: b.max_online_amount !== undefined ? b.max_online_amount : current.max_online_amount,
            trusted_customer_ids: Array.isArray(b.trusted_customer_ids) ? b.trusted_customer_ids : current.trusted_customer_ids,
            upi_id: b.upi_id !== undefined ? b.upi_id : current.upi_id
        });
        res.json({ success: true, settings: saved });
    } catch (err) {
        console.error('Error saving online pay settings:', err);
        res.status(500).json({ success: false, error: err.message });
    }
});

// POST /api/customers/:id/online-pay (Toggle individual Trusted Customer Online Pay)
app.post('/api/customers/:id/online-pay', async (req, res) => {
    try {
        const cid = Number(req.params.id);
        if (!cid || isNaN(cid)) {
            return res.status(400).json({ success: false, error: 'Valid Customer ID required.' });
        }
        const current = await getOnlinePaySettings();
        const wantAllow = Boolean(req.body && req.body.allowed);
        let list = [...(current.trusted_customer_ids || [])];
        if (wantAllow) {
            if (!list.includes(cid)) list.push(cid);
        } else {
            list = list.filter(x => Number(x) !== cid);
        }
        const saved = await saveOnlinePaySettings({
            ...current,
            trusted_customer_ids: list
        });
        res.json({
            success: true,
            customer_id: cid,
            allowed: wantAllow,
            settings: saved
        });
    } catch (err) {
        console.error('Error toggling customer online pay:', err);
        res.status(500).json({ success: false, error: err.message });
    }
});

// GET /api/portal/online-pay-access?customer_id=10 (Checks whether customer is allowed to pay online)
app.get('/api/portal/online-pay-access', async (req, res) => {
    const cid = req.query.customer_id ? Number(req.query.customer_id) : null;
    const settings = await getOnlinePaySettings();
    const allowed = isCustomerOnlinePayAllowed(settings, cid);
    res.json({
        success: true,
        mode: settings.mode,
        allowed,
        max_online_amount: settings.max_online_amount || 0,
        upi_id: allowed ? settings.upi_id : null
    });
});

// -------------------------------------------------------------
// CUSTOMER PORTAL ACCESS CONTROL (OFF / SELECTED ONLY / ALL)
// -------------------------------------------------------------
let cachedPortalAccessSettings = {
    mode: 'all', // 'off' (Everyone Blocked), 'selected' (Whitelist Only), 'all' (Everyone ON except blocked)
    allowed_customer_ids: [],
    blocked_customer_ids: [],
    updated_at: null
};

async function getPortalAccessSettings() {
    try {
        const rows = await dbAllPromise(`SELECT key, value FROM settings WHERE key IN ('portal_access_settings_json')`, []);
        if (rows && rows.length > 0 && rows[0].value) {
            const parsed = JSON.parse(rows[0].value);
            cachedPortalAccessSettings = Object.assign({}, cachedPortalAccessSettings, parsed, {
                mode: ['off', 'selected', 'all'].includes(parsed.mode) ? parsed.mode : 'all',
                allowed_customer_ids: Array.isArray(parsed.allowed_customer_ids)
                    ? parsed.allowed_customer_ids.map(x => Number(x)).filter(n => !isNaN(n))
                    : [],
                blocked_customer_ids: Array.isArray(parsed.blocked_customer_ids)
                    ? parsed.blocked_customer_ids.map(x => Number(x)).filter(n => !isNaN(n))
                    : []
            });
        }
    } catch (e) {}
    return cachedPortalAccessSettings;
}

async function savePortalAccessSettings(nextObj) {
    const clean = {
        mode: ['off', 'selected', 'all'].includes(nextObj.mode) ? nextObj.mode : 'all',
        allowed_customer_ids: Array.isArray(nextObj.allowed_customer_ids)
            ? [...new Set(nextObj.allowed_customer_ids.map(x => Number(x)).filter(n => !isNaN(n)))]
            : [],
        blocked_customer_ids: Array.isArray(nextObj.blocked_customer_ids)
            ? [...new Set(nextObj.blocked_customer_ids.map(x => Number(x)).filter(n => !isNaN(n)))]
            : [],
        updated_at: new Date().toISOString()
    };
    const jsonVal = JSON.stringify(clean);
    await dbRunPromise(
        `INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = ?`,
        ['portal_access_settings_json', jsonVal, jsonVal]
    );
    cachedPortalAccessSettings = clean;
    return clean;
}

function isCustomerPortalAllowed(settings, customer) {
    if (!customer) return false;
    const cid = Number(customer.id);
    if (!settings) return customer.portal_active !== 0;
    if (settings.mode === 'off') return false;
    if (settings.mode === 'selected') {
        return Array.isArray(settings.allowed_customer_ids) && settings.allowed_customer_ids.includes(cid);
    }
    // mode === 'all'
    if (Array.isArray(settings.blocked_customer_ids) && settings.blocked_customer_ids.includes(cid)) {
        return false;
    }
    if (customer.portal_active === 0) return false;
    return true;
}

function getPortalBlockedMessage(settings) {
    if (settings && settings.mode === 'off') {
        return '🔒 Customer Portal abhi LJS Jewellers dwara temporary band kiya gaya hai. Kripya dukan se sampark karein.';
    }
    return '🔒 Aapka Portal Access abhi LJS Jewellers dwara band hai. Access chalu karwane ke liye dukan se sampark karein.';
}

// GET /api/portal-access-settings (Admin UI)
app.get('/api/portal-access-settings', async (req, res) => {
    const settings = await getPortalAccessSettings();
    res.json({ success: true, settings });
});

// POST /api/portal-access-settings (Admin updates global mode)
app.post('/api/portal-access-settings', async (req, res) => {
    try {
        const current = await getPortalAccessSettings();
        const b = req.body || {};
        const saved = await savePortalAccessSettings({
            mode: b.mode !== undefined ? b.mode : current.mode,
            allowed_customer_ids: Array.isArray(b.allowed_customer_ids) ? b.allowed_customer_ids : current.allowed_customer_ids,
            blocked_customer_ids: Array.isArray(b.blocked_customer_ids) ? b.blocked_customer_ids : current.blocked_customer_ids
        });
        res.json({ success: true, settings: saved });
    } catch (err) {
        console.error('Error saving portal access settings:', err);
        res.status(500).json({ success: false, error: err.message });
    }
});

// POST /api/customers/:id/portal-access (Toggle individual customer Portal Access ON/OFF)
app.post('/api/customers/:id/portal-access', async (req, res) => {
    try {
        const cid = Number(req.params.id);
        if (!cid || isNaN(cid)) {
            return res.status(400).json({ success: false, error: 'Valid Customer ID required.' });
        }
        const current = await getPortalAccessSettings();
        const wantAllow = Boolean(req.body && req.body.allowed);
        let allowedList = [...(current.allowed_customer_ids || [])];
        let blockedList = [...(current.blocked_customer_ids || [])];
        if (wantAllow) {
            if (!allowedList.includes(cid)) allowedList.push(cid);
            blockedList = blockedList.filter(x => Number(x) !== cid);
        } else {
            allowedList = allowedList.filter(x => Number(x) !== cid);
            if (!blockedList.includes(cid)) blockedList.push(cid);
        }
        const saved = await savePortalAccessSettings({
            ...current,
            allowed_customer_ids: allowedList,
            blocked_customer_ids: blockedList
        });
        // Best-effort sync with legacy customers.portal_active column
        try {
            await dbRunPromise('UPDATE customers SET portal_active = ? WHERE id = ?', [wantAllow ? 1 : 0, cid]);
        } catch (e) {}
        res.json({
            success: true,
            customer_id: cid,
            allowed: wantAllow,
            settings: saved
        });
    } catch (err) {
        console.error('Error toggling customer portal access:', err);
        res.status(500).json({ success: false, error: err.message });
    }
});

// -------------------------------------------------------------
// ONLINE PAYMENT ENDPOINTS (PhonePe PG + Manual UPI QR with UTR)
// -------------------------------------------------------------

// 1. Submit Manual UPI QR Payment with UTR for Admin Approval
app.post('/api/payments/submit-utr', async (req, res) => {
    const { pawn_id, customer_id, customer_name, customer_phone, amount, utr_number, notes } = req.body;
    
    if (!pawn_id || !amount || !utr_number) {
        return res.status(400).json({ error: 'Pawn ID, amount, and 12-digit UTR/Txn number are required.' });
    }

    const settings = await getOnlinePaySettings();
    const numAmt = parseFloat(amount || 0);
    if (!isCustomerOnlinePayAllowed(settings, customer_id)) {
        return res.status(403).json({ error: 'Online Payment abhi shopkeeper dwara band hai.' });
    }
    if (settings.max_online_amount > 0 && numAmt > settings.max_online_amount) {
        return res.status(403).json({ error: `Online payment max limit ₹${settings.max_online_amount.toLocaleString('en-IN')} hai. Isse zyada ke liye dukan par jama karein.` });
    }

    const cleanUtr = String(utr_number).trim();
    const dataJson = JSON.stringify({
        pawn_id: parseInt(pawn_id),
        customer_id: customer_id ? parseInt(customer_id) : null,
        amount: numAmt,
        payment_type: `Online UPI (UTR: ${cleanUtr})`,
        utr_number: cleanUtr,
        notes: notes || 'Submitted from Customer Portal UPI QR'
    });

    const staffName = customer_name ? `${customer_name} (Portal UTR: ${cleanUtr})` : `Customer (Portal UTR: ${cleanUtr})`;
    const createdAt = new Date().toISOString();

    db.run(
        `INSERT INTO pending_approvals (type, staff_name, data_json, status, created_at) VALUES (?, ?, ?, 'Pending', ?)`,
        ['RECEIVE_PAYMENT', staffName, dataJson, createdAt],
        function (err) {
            if (err) {
                console.error('Error recording UTR payment request:', err);
                return res.status(500).json({ error: 'Failed to submit payment request' });
            }
            res.json({
                success: true,
                message: 'Aapka UTR payment submit ho gaya hai! Dukan owner dwara verify hone ke baad byaaj ledger me update ho jayega.',
                approval_id: this.lastID
            });
        }
    );
});

// 2. Initiate PhonePe Payment Gateway
app.post('/api/phonepe/initiate-payment', async (req, res) => {
    try {
        const { pawn_id, customer_id, amount, customer_phone } = req.body;
        const numAmount = parseFloat(amount || 0);

        if (!pawn_id || numAmount <= 0) {
            return res.status(400).json({ error: 'Valid Pawn ID and amount required.' });
        }

        const settings = await getOnlinePaySettings();
        if (!isCustomerOnlinePayAllowed(settings, customer_id)) {
            return res.status(403).json({ error: 'Online Payment abhi shopkeeper dwara band hai.' });
        }
        if (settings.max_online_amount > 0 && numAmount > settings.max_online_amount) {
            return res.status(403).json({ error: `Online payment max limit ₹${settings.max_online_amount.toLocaleString('en-IN')} hai.` });
        }

        const merchantId = process.env.PHONEPE_MERCHANT_ID || 'PGTESTPAYUAT';
        const saltKey = process.env.PHONEPE_SALT_KEY || '099eb0cd-02cf-4e2a-8aca-3e6c6aff0399';
        const saltIndex = process.env.PHONEPE_SALT_INDEX || '1';
        const envMode = (process.env.PHONEPE_ENV || 'SANDBOX').toUpperCase();

        const hostUrl = `${req.protocol}://${req.get('host')}`;
        const txnId = 'LJS_' + Date.now() + '_' + Math.floor(Math.random() * 1000);

        const payload = {
            merchantId: merchantId,
            merchantTransactionId: txnId,
            merchantUserId: customer_id ? 'CUST_' + customer_id : 'GUEST_' + Date.now(),
            amount: Math.round(numAmount * 100),
            redirectUrl: `${hostUrl}/api/phonepe/callback?txnId=${txnId}&pawnId=${pawn_id}&amt=${numAmount}`,
            redirectMode: 'POST',
            callbackUrl: `${hostUrl}/api/phonepe/callback?txnId=${txnId}&pawnId=${pawn_id}&amt=${numAmount}`,
            mobileNumber: (customer_phone || '').replace(/[^0-9]/g, '').slice(-10) || '9999999999',
            paymentInstrument: { type: 'PAY_PAGE' }
        };

        const base64Payload = Buffer.from(JSON.stringify(payload)).toString('base64');
        const endpoint = '/pg/v1/pay';
        const checksumStr = base64Payload + endpoint + saltKey;
        const sha256Hash = crypto.createHash('sha256').update(checksumStr).digest('hex');
        const xVerify = sha256Hash + '###' + saltIndex;

        const apiUrl = envMode === 'PRODUCTION'
            ? 'https://api.phonepe.com/apis/hermes/pg/v1/pay'
            : 'https://api-preprod.phonepe.com/apis/pg-sandbox/pg/v1/pay';

        const phonepeRes = await fetch(apiUrl, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-VERIFY': xVerify
            },
            body: JSON.stringify({ request: base64Payload })
        });

        const data = await phonepeRes.json();

        if (data.success && data.data && data.data.instrumentResponse && data.data.instrumentResponse.redirectInfo) {
            const redirectUrl = data.data.instrumentResponse.redirectInfo.url;
            res.json({ success: true, redirectUrl, txnId });
        } else {
            console.error('PhonePe API Error Response:', data);
            res.status(400).json({ error: data.message || 'PhonePe payment initiation failed', data });
        }
    } catch (err) {
        console.error('PhonePe Initiate Error:', err);
        res.status(500).json({ error: 'Server error while initiating PhonePe payment: ' + err.message });
    }
});

// 3. PhonePe Payment Callback & Status Verification
app.all('/api/phonepe/callback', async (req, res) => {
    try {
        const txnId = req.query.txnId || req.body?.merchantTransactionId;
        const pawnId = req.query.pawnId;
        const amt = parseFloat(req.query.amt || 0);

        if (!txnId) {
            return res.redirect('/portal.html?payment=failed&reason=invalid_transaction');
        }

        const merchantId = process.env.PHONEPE_MERCHANT_ID || 'PGTESTPAYUAT';
        const saltKey = process.env.PHONEPE_SALT_KEY || '099eb0cd-02cf-4e2a-8aca-3e6c6aff0399';
        const saltIndex = process.env.PHONEPE_SALT_INDEX || '1';
        const envMode = (process.env.PHONEPE_ENV || 'SANDBOX').toUpperCase();

        const endpoint = `/pg/v1/status/${merchantId}/${txnId}`;
        const checksumStr = endpoint + saltKey;
        const sha256Hash = crypto.createHash('sha256').update(checksumStr).digest('hex');
        const xVerify = sha256Hash + '###' + saltIndex;

        const apiUrl = envMode === 'PRODUCTION'
            ? `https://api.phonepe.com/apis/hermes${endpoint}`
            : `https://api-preprod.phonepe.com/apis/pg-sandbox${endpoint}`;

        const statusRes = await fetch(apiUrl, {
            method: 'GET',
            headers: {
                'Content-Type': 'application/json',
                'X-VERIFY': xVerify,
                'X-MERCHANT-ID': merchantId
            }
        });

        const statusData = await statusRes.json();

        if (statusData.code === 'PAYMENT_SUCCESS' || (statusData.success && statusData.data?.responseCode === 'SUCCESS')) {
            const paymentDate = new Date().toISOString();
            const finalAmount = amt || (statusData.data?.amount ? statusData.data.amount / 100 : 0);

            if (pawnId && finalAmount > 0) {
                db.run(
                    `INSERT INTO pawn_payments (pawn_id, amount, payment_type, payment_date) VALUES (?, ?, ?, ?)`,
                    [pawnId, finalAmount, `PhonePe PG Online (Txn: ${txnId})`, paymentDate],
                    (err) => {
                        if (err) console.error('Error inserting PhonePe payment:', err);
                    }
                );
            }
            return res.redirect(`/portal.html?payment=success&txn=${txnId}&amt=${finalAmount}`);
        } else {
            console.warn('PhonePe Payment Verification Failed/Pending:', statusData);
            return res.redirect(`/portal.html?payment=failed&txn=${txnId}&reason=${encodeURIComponent(statusData.message || 'Payment not completed')}`);
        }
    } catch (err) {
        console.error('PhonePe Callback Error:', err);
        return res.redirect('/portal.html?payment=failed&reason=server_error');
    }
});

// ============================================
// JEWELLERY BILLING & INVOICING APIS (GST & NORMAL)
// ============================================

function parseBillItems(bill) {
    if (!bill) return null;
    let items = [];
    try {
        items = typeof bill.items === 'string' ? JSON.parse(bill.items) : (bill.items || []);
    } catch(e) {
        items = [];
    }
    return {
        ...bill,
        items
    };
}

// 1. GET /api/bills - Fetch all bills with optional filtering
app.get('/api/bills', (req, res) => {
    const { type, phone, customer_id, search } = req.query;
    db.all('SELECT * FROM bills ORDER BY id DESC', [], (err, rows) => {
        if (err) {
            console.error('Error fetching bills:', err);
            return res.status(500).json({ success: false, error: 'Database error fetching bills.' });
        }
        let list = (rows || []).map(parseBillItems);
        
        if (type && (type === 'gst' || type === 'normal')) {
            list = list.filter(b => (b.bill_type || '').toLowerCase() === type.toLowerCase());
        }
        if (phone) {
            const pClean = phone.replace(/[^0-9]/g, '');
            list = list.filter(b => (b.customer_phone || '').replace(/[^0-9]/g, '').includes(pClean));
        }
        if (customer_id) {
            list = list.filter(b => String(b.customer_id) === String(customer_id));
        }
        if (search) {
            const s = search.toLowerCase().trim();
            list = list.filter(b => 
                (b.bill_no || '').toLowerCase().includes(s) ||
                (b.customer_name || '').toLowerCase().includes(s) ||
                (b.customer_phone || '').includes(s)
            );
        }
        res.json({ success: true, bills: list });
    });
});

// 2. GET /api/bills/:id - Fetch single bill
app.get('/api/bills/:id', (req, res) => {
    const id = req.params.id;
    db.all('SELECT * FROM bills WHERE id = ?', [id], (err, rows) => {
        if (err || !rows || rows.length === 0) {
            return res.status(404).json({ success: false, error: 'Bill not found.' });
        }
        res.json({ success: true, bill: parseBillItems(rows[0]) });
    });
});

// 3. POST /api/bills - Create new GST or Normal Bill
app.post('/api/bills', (req, res) => {
    try {
        const {
            bill_type = 'normal', // 'gst' or 'normal'
            customer_name,
            customer_phone,
            customer_address = '',
            customer_gstin = '',
            customer_pan = '',
            bill_date,
            items = [],
            discount = 0,
            payment_mode = 'Cash',
            payment_status = 'Paid',
            paid_amount,
            notes = ''
        } = req.body;

        if (!customer_name || !customer_name.trim()) {
            return res.status(400).json({ success: false, error: 'Customer name is required.' });
        }
        if (!customer_phone || !customer_phone.trim()) {
            return res.status(400).json({ success: false, error: 'Customer phone is required.' });
        }
        if (!Array.isArray(items) || items.length === 0) {
            return res.status(400).json({ success: false, error: 'At least one item must be added to the bill.' });
        }

        const isGst = String(bill_type).toLowerCase() === 'gst';
        const dateStr = bill_date || new Date().toISOString().split('T')[0];
        const year = new Date(dateStr).getFullYear();

        // Calculate items and totals
        let subtotal = 0;
        let makingTotal = 0;
        const processedItems = items.map((it, idx) => {
            const grossWt = parseFloat(it.gross_weight || it.net_weight || 0);
            const netWt = parseFloat(it.net_weight || grossWt || 0);
            const rate = parseFloat(it.rate_per_gram || it.rate || 0);
            let making = parseFloat(it.making_charges || 0);
            if (it.making_charge_type === 'per_gram') {
                making = making * netWt;
            }
            const metalVal = Math.round(netWt * rate * 100) / 100;
            const itemTotal = Math.round((metalVal + making) * 100) / 100;

            subtotal += metalVal;
            makingTotal += making;

            return {
                s_no: idx + 1,
                item_name: it.item_name || it.description || 'Jewellery Item',
                metal_type: it.metal_type || 'Gold',
                purity: it.purity || '22K 916',
                hsn_code: it.hsn_code || '7113',
                gross_weight: grossWt,
                net_weight: netWt,
                rate_per_gram: rate,
                making_charge_type: it.making_charge_type || 'fixed',
                making_charges: Math.round(making * 100) / 100,
                item_total: itemTotal
            };
        });

        subtotal = Math.round(subtotal * 100) / 100;
        makingTotal = Math.round(makingTotal * 100) / 100;
        const discountVal = Math.max(0, parseFloat(discount || 0));
        const taxableAmount = Math.max(0, Math.round((subtotal + makingTotal - discountVal) * 100) / 100);

        let gstRate = 0;
        let cgstAmount = 0;
        let sgstAmount = 0;
        let totalGst = 0;

        if (isGst) {
            gstRate = 3.0; // 3% Jewellery GST
            cgstAmount = Math.round((taxableAmount * 0.015) * 100) / 100; // 1.5% CGST
            sgstAmount = Math.round((taxableAmount * 0.015) * 100) / 100; // 1.5% SGST
            totalGst = Math.round((cgstAmount + sgstAmount) * 100) / 100;
        }

        const unroundedGrand = taxableAmount + totalGst;
        const grandTotal = Math.round(unroundedGrand);
        const roundOff = Math.round((grandTotal - unroundedGrand) * 100) / 100;

        const paid = paid_amount !== undefined ? parseFloat(paid_amount) : grandTotal;
        const balance = Math.max(0, grandTotal - paid);

        // Fetch last bill to assign serial bill_no
        db.all('SELECT bill_no FROM bills ORDER BY id DESC LIMIT 100', [], (err, existingBills) => {
            const prefix = isGst ? `LJS-GST-${year}-` : `LJS-RET-${year}-`;
            let maxSerial = 0;
            (existingBills || []).forEach(b => {
                if (b.bill_no && b.bill_no.startsWith(prefix)) {
                    const num = parseInt(b.bill_no.replace(prefix, ''), 10);
                    if (!isNaN(num) && num > maxSerial) maxSerial = num;
                }
            });
            const nextSerial = String(maxSerial + 1).padStart(4, '0');
            const billNo = `${prefix}${nextSerial}`;

            // Check if customer exists in customers table to link customer_id
            const pClean = customer_phone.trim().replace(/[^0-9]/g, '');
            db.all('SELECT id FROM customers WHERE phone = ? OR REPLACE(phone, " ", "") = ? OR REPLACE(phone, "-", "") = ? LIMIT 1',
                [customer_phone.trim(), pClean, pClean],
                (cErr, custRows) => {
                    const customerId = (custRows && custRows.length > 0) ? custRows[0].id : null;

                    const insertSql = `
                        INSERT INTO bills (
                            bill_no, bill_type, customer_id, customer_name, customer_phone,
                            customer_address, customer_gstin, customer_pan, bill_date, items,
                            subtotal, making_total, discount, taxable_amount, gst_rate,
                            cgst_amount, sgst_amount, total_gst, grand_total, round_off,
                            payment_mode, payment_status, paid_amount, balance_amount, notes, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    `;

                    const params = [
                        billNo,
                        isGst ? 'gst' : 'normal',
                        customerId,
                        customer_name.trim(),
                        customer_phone.trim(),
                        customer_address.trim(),
                        customer_gstin.trim(),
                        customer_pan.trim(),
                        dateStr,
                        JSON.stringify(processedItems),
                        subtotal,
                        makingTotal,
                        discountVal,
                        taxableAmount,
                        gstRate,
                        cgstAmount,
                        sgstAmount,
                        totalGst,
                        grandTotal,
                        roundOff,
                        payment_mode,
                        payment_status,
                        paid,
                        balance,
                        notes.trim(),
                        new Date().toISOString()
                    ];

                    db.run(insertSql, params, function(insertErr) {
                        if (insertErr) {
                            console.error('Error inserting bill:', insertErr);
                            return res.status(500).json({ success: false, error: 'Failed to save bill in database.' });
                        }
                        const billId = this.lastID || 0;
                        res.json({
                            success: true,
                            message: `${isGst ? 'GST Tax Invoice' : 'Retail Bill'} generated successfully!`,
                            bill: {
                                id: billId,
                                bill_no: billNo,
                                bill_type: isGst ? 'gst' : 'normal',
                                customer_id: customerId,
                                customer_name: customer_name.trim(),
                                customer_phone: customer_phone.trim(),
                                customer_address: customer_address.trim(),
                                customer_gstin: customer_gstin.trim(),
                                customer_pan: customer_pan.trim(),
                                bill_date: dateStr,
                                items: processedItems,
                                subtotal,
                                making_total: makingTotal,
                                discount: discountVal,
                                taxable_amount: taxableAmount,
                                gst_rate: gstRate,
                                cgst_amount: cgstAmount,
                                sgst_amount: sgstAmount,
                                total_gst: totalGst,
                                grand_total: grandTotal,
                                round_off: roundOff,
                                payment_mode,
                                payment_status,
                                paid_amount: paid,
                                balance_amount: balance,
                                notes: notes.trim()
                            }
                        });
                    });
                }
            );
        });
    } catch (e) {
        console.error('Error in POST /api/bills:', e);
        res.status(500).json({ success: false, error: e.message });
    }
});

// 4. DELETE /api/bills/:id - Delete bill
app.delete('/api/bills/:id', (req, res) => {
    const id = req.params.id;
    db.run('DELETE FROM bills WHERE id = ?', [id], (err) => {
        if (err) {
            console.error('Error deleting bill:', err);
            return res.status(500).json({ success: false, error: 'Database error deleting bill.' });
        }
        res.json({ success: true, message: 'Bill deleted successfully.' });
    });
});

// 5. GET /api/portal/bills - Fetch customer bills for Portal
app.get('/api/portal/bills', (req, res) => {
    const { phone, customer_id } = req.query;
    if (!phone && !customer_id) {
        return res.status(400).json({ success: false, error: 'Phone number or Customer ID required.' });
    }
    const cleanPhone = (phone || '').replace(/[^0-9]/g, '');
    db.all('SELECT * FROM bills ORDER BY id DESC', [], (err, rows) => {
        if (err) return res.status(500).json({ success: false, error: err.message });
        const list = (rows || []).map(parseBillItems).filter(b => {
            const bPhone = (b.customer_phone || '').replace(/[^0-9]/g, '');
            const matchPhone = cleanPhone && bPhone && (bPhone === cleanPhone || bPhone.endsWith(cleanPhone) || cleanPhone.endsWith(bPhone));
            const matchId = customer_id && String(b.customer_id) === String(customer_id);
            return matchPhone || matchId;
        });
        res.json({ success: true, bills: list });
    });
});

// ============================================
// SHAADI / ADVANCE JEWELLERY ORDERS & INSTALLMENT LEDGER
// ============================================

function orderStorageKey(id) {
    return `adv_order_${String(id).padStart(6, '0')}`;
}

function escapeOrderHtml(str) {
    return String(str ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');
}

function normalizeOrderItemsAndTotals(rawOrder) {
    const items = (Array.isArray(rawOrder.items) ? rawOrder.items : []).map((it, idx) => {
        const wt = Math.max(0, parseFloat(it.approx_weight || it.weight || 0) || 0);
        const ratePg = Math.max(0, parseFloat(it.rate_per_gram || it.rate || 0) || 0);
        const makingType = ['pct', 'per_gram', 'fixed'].includes(it.making_type) ? it.making_type : 'pct';
        const makingVal = Math.max(0, parseFloat(it.making_value ?? it.making_charges ?? 0) || 0);
        const metalVal = Math.round(wt * ratePg);
        let makingCost = 0;
        if (makingType === 'pct') {
            makingCost = Math.round(metalVal * (makingVal / 100));
        } else if (makingType === 'per_gram') {
            makingCost = Math.round(makingVal * wt);
        } else {
            makingCost = Math.round(makingVal);
        }
        return {
            s_no: idx + 1,
            item_name: String(it.item_name || 'Jewellery Item').trim(),
            metal_type: /silver/i.test(it.metal_type || '') ? 'Silver' : 'Gold',
            purity: String(it.purity || '22K 916').trim(),
            approx_weight: Number(wt.toFixed(3)),
            rate_per_gram: Math.round(ratePg),
            making_type: makingType,
            making_value: Number(makingVal),
            making_cost: makingCost,
            metal_value: metalVal,
            item_total: metalVal + makingCost,
            design_note: String(it.design_note || '').trim()
        };
    });

    const metalTotal = items.reduce((s, it) => s + it.metal_value, 0);
    const makingTotal = items.reduce((s, it) => s + it.making_cost, 0);
    const discount = Math.max(0, Math.round(parseFloat(rawOrder.discount || 0) || 0));
    const includeGst = Boolean(rawOrder.include_gst);
    const taxableAmount = Math.max(0, metalTotal + makingTotal - discount);
    const gstAmount = includeGst ? Math.round(taxableAmount * 0.03) : 0;
    const totalAmount = Math.round(taxableAmount + gstAmount);

    const payments = (Array.isArray(rawOrder.payments) ? rawOrder.payments : []).map((p, idx) => ({
        id: p.id || `PAY-${Date.now()}-${idx + 1}`,
        amount: Math.max(0, Math.round(parseFloat(p.amount || 0) || 0)),
        date: p.date || new Date().toISOString().split('T')[0],
        mode: String(p.mode || 'Cash').trim(),
        note: String(p.note || '').trim(),
        created_at: p.created_at || new Date().toISOString()
    })).filter(p => p.amount > 0);

    const totalPaid = payments.reduce((s, p) => s + p.amount, 0);
    const balanceDue = Math.max(0, totalAmount - totalPaid);
    const overpaidAmount = totalPaid > totalAmount ? (totalPaid - totalAmount) : 0;

    return Object.assign({}, rawOrder, {
        items,
        payments,
        metal_total: metalTotal,
        making_total: makingTotal,
        discount,
        include_gst: includeGst,
        taxable_amount: taxableAmount,
        gst_amount: gstAmount,
        total_amount: totalAmount,
        total_paid: totalPaid,
        balance_due: balanceDue,
        overpaid_amount: overpaidAmount
    });
}

function dbAllPromise(sql, params = []) {
    return new Promise((resolve, reject) => {
        db.all(sql, params, (err, rows) => {
            if (err) reject(err);
            else resolve(rows || []);
        });
    });
}

function dbRunPromise(sql, params = []) {
    return new Promise((resolve, reject) => {
        db.run(sql, params, function (err) {
            if (err) reject(err);
            else resolve(this);
        });
    });
}

async function getAllAdvanceOrders() {
    const rows = await dbAllPromise(`SELECT key, value FROM settings WHERE key LIKE ?`, ['adv_order_%']);
    const list = [];
    rows.forEach(r => {
        if (!r || !r.value) return;
        try {
            const parsed = JSON.parse(r.value);
            if (parsed && parsed.id) {
                list.push(normalizeOrderItemsAndTotals(parsed));
            }
        } catch (e) {}
    });
    list.sort((a, b) => Number(b.id) - Number(a.id));
    return list;
}

async function getAdvanceOrderById(id) {
    const key = orderStorageKey(id);
    const rows = await dbAllPromise(`SELECT key, value FROM settings WHERE key IN ('${key}')`, []);
    if (rows && rows.length > 0 && rows[0].value) {
        return normalizeOrderItemsAndTotals(JSON.parse(rows[0].value));
    }
    const all = await getAllAdvanceOrders();
    return all.find(o => String(o.id) === String(id)) || null;
}

async function saveAdvanceOrderRecord(orderObj) {
    const normalized = normalizeOrderItemsAndTotals(orderObj);
    const key = orderStorageKey(normalized.id);
    const val = JSON.stringify(normalized);
    await dbRunPromise(
        `INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = ?`,
        [key, val, val]
    );
    return normalized;
}

async function sendOrderReceiptEmail(order, latestPayment = null) {
    const cleanEmail = (order.customer_email || '').trim();
    if (!cleanEmail || !cleanEmail.includes('@') || cleanEmail.toUpperCase() === 'N/A') {
        return { sent: false, reason: 'Customer email missing or invalid' };
    }
    if (!process.env.EMAIL_USER || !process.env.EMAIL_PASS) {
        return { sent: false, reason: 'Email server credentials (EMAIL_USER/EMAIL_PASS) not configured' };
    }

    const fmtDate = (d) => {
        if (!d) return '-';
        try {
            return new Date(d).toLocaleDateString('en-IN', { day: '2-digit', month: 'short', year: 'numeric' });
        } catch (e) { return d; }
    };

    const itemsRowsHtml = (order.items || []).map((it, idx) => {
        const mkLabel = it.making_type === 'pct'
            ? `${it.making_value}%`
            : (it.making_type === 'per_gram' ? `₹${it.making_value}/g` : 'Fixed');
        return `
            <tr>
                <td style="padding:8px 10px; border-bottom:1px solid #e2e8f0; color:#475569;">${idx + 1}</td>
                <td style="padding:8px 10px; border-bottom:1px solid #e2e8f0; color:#0f172a;">
                    <strong>${escapeOrderHtml(it.item_name)}</strong>
                    ${it.design_note ? `<div style="font-size:11px; color:#64748b;">${escapeOrderHtml(it.design_note)}</div>` : ''}
                </td>
                <td style="padding:8px 10px; border-bottom:1px solid #e2e8f0; color:#475569;">${escapeOrderHtml(it.purity)} (${escapeOrderHtml(it.metal_type)})</td>
                <td style="padding:8px 10px; border-bottom:1px solid #e2e8f0; text-align:right;">${Number(it.approx_weight || 0).toFixed(2)}g</td>
                <td style="padding:8px 10px; border-bottom:1px solid #e2e8f0; text-align:right;">${formatCurrency(it.rate_per_gram)}/g</td>
                <td style="padding:8px 10px; border-bottom:1px solid #e2e8f0; text-align:right;">${formatCurrency(it.making_cost)} <span style="font-size:10px; color:#64748b;">(${mkLabel})</span></td>
                <td style="padding:8px 10px; border-bottom:1px solid #e2e8f0; text-align:right; font-weight:700; color:#0f172a;">${formatCurrency(it.item_total)}</td>
            </tr>`;
    }).join('');

    const paymentsRowsHtml = (order.payments || []).length > 0
        ? order.payments.map((p, i) => `
            <tr>
                <td style="padding:6px 10px; border-bottom:1px solid #f1f5f9;">${i + 1}</td>
                <td style="padding:6px 10px; border-bottom:1px solid #f1f5f9;">${fmtDate(p.date)}</td>
                <td style="padding:6px 10px; border-bottom:1px solid #f1f5f9;">${escapeOrderHtml(p.mode)}</td>
                <td style="padding:6px 10px; border-bottom:1px solid #f1f5f9; color:#64748b;">${escapeOrderHtml(p.note || 'Advance / Kist')}</td>
                <td style="padding:6px 10px; border-bottom:1px solid #f1f5f9; text-align:right; font-weight:700; color:#059669;">+ ${formatCurrency(p.amount)}</td>
            </tr>`).join('')
        : '<tr><td colspan="5" style="padding:10px; text-align:center; color:#64748b;">No advance payment recorded yet.</td></tr>';

    const subject = latestPayment
        ? `💰 Order Payment Receipt (+${formatCurrency(latestPayment.amount)}) | ${order.order_no} - LJS Jewellers`
        : `💍 ${order.order_title || 'Shaadi / Advance Order'} Receipt (${order.order_no}) - LJS Jewellers`;

    const paymentHighlightHtml = latestPayment ? `
        <div style="background:#ecfdf5; border:1.5px solid #10b981; border-radius:10px; padding:14px 16px; margin-bottom:18px;">
            <div style="font-size:12px; font-weight:800; color:#065f46; text-transform:uppercase; letter-spacing:0.5px;">✅ Naya Jama Receipt Recorded</div>
            <div style="font-size:20px; font-weight:800; color:#047857; margin-top:4px;">+ ${formatCurrency(latestPayment.amount)} Jama Hua</div>
            <div style="font-size:12px; color:#065f46; margin-top:2px;">Date: ${fmtDate(latestPayment.date)} • Mode: ${escapeOrderHtml(latestPayment.mode)}${latestPayment.note ? ` • Note: ${escapeOrderHtml(latestPayment.note)}` : ''}</div>
        </div>` : '';

    const html = `
    <!DOCTYPE html>
    <html>
    <body style="font-family: Arial, sans-serif; background:#f8fafc; margin:0; padding:20px; color:#0f172a;">
      <div style="max-width:720px; margin:0 auto; background:#ffffff; border-radius:12px; overflow:hidden; border:1.5px solid #d4af37; box-shadow:0 10px 25px rgba(15,23,42,0.08);">
        <div style="background:linear-gradient(135deg, #0f172a 0%, #1e293b 100%); padding:22px 24px; text-align:center; border-bottom:3px solid #d4af37;">
          <h1 style="margin:0; color:#f59e0b; font-size:22px; letter-spacing:1.2px;">LAXMI NARAYAN JEWELLERS (LJS)</h1>
          <p style="margin:4px 0 0; color:#cbd5e1; font-size:12px;">Near PNB (Main Market), Kumher, Deeg (Raj.) • +91 92169 53892 / +91 94147 13892</p>
          <div style="display:inline-block; margin-top:10px; background:rgba(212,175,55,0.2); border:1px solid #d4af37; color:#fef3c7; padding:4px 14px; border-radius:999px; font-size:12px; font-weight:700;">
            ${escapeOrderHtml(order.order_title || 'SHAADI / ADVANCE ORDER BILL')} • ${escapeOrderHtml(order.order_no)}
          </div>
        </div>

        <div style="padding:22px 24px;">
          ${paymentHighlightHtml}

          <table style="width:100%; border-collapse:collapse; margin-bottom:16px; background:#fffdf7; border:1px solid #eadfcd; border-radius:8px;">
            <tr>
              <td style="padding:12px; width:50%; vertical-align:top; font-size:13px;">
                <div style="font-size:11px; color:#92400e; font-weight:700; text-transform:uppercase;">Customer Details</div>
                <div style="font-size:16px; font-weight:800; color:#0f172a; margin-top:3px;">${escapeOrderHtml(order.customer_name)}</div>
                <div style="color:#334155;">📱 ${escapeOrderHtml(order.customer_phone)}</div>
                ${order.customer_address ? `<div style="color:#64748b; font-size:12px;">📍 ${escapeOrderHtml(order.customer_address)}</div>` : ''}
              </td>
              <td style="padding:12px; width:50%; vertical-align:top; font-size:13px; border-left:1px dashed #eadfcd;">
                <div style="font-size:11px; color:#92400e; font-weight:700; text-transform:uppercase;">Order & Delivery Schedule</div>
                <div style="margin-top:4px;">Order Date: <strong>${fmtDate(order.order_date)}</strong></div>
                <div style="margin-top:3px; color:#b45309;">📅 Delivery Date (Kab Le Jana Hai): <strong>${fmtDate(order.delivery_date)}</strong></div>
                <div style="margin-top:3px;">Status: <strong>${escapeOrderHtml(order.status)}</strong></div>
              </td>
            </tr>
          </table>

          <div style="background:#fffbeb; border:1px solid #fde68a; border-radius:8px; padding:10px 14px; margin-bottom:16px; font-size:12px; color:#78350f;">
            <strong>${order.rate_locked ? '🔒 FIXED / LOCKED SARFA RATES (On Booking):' : '📊 BOOKING REFERENCE RATES:'}</strong>
            &nbsp; 24K Gold: <strong>${formatCurrency(order.fixed_gold_rate_24k)}/10g</strong>
            &nbsp;|&nbsp; 22K Gold: <strong>${formatCurrency(order.fixed_gold_rate_22k)}/10g</strong> (${formatCurrency(order.fixed_gold_rate_pg)}/g)
            &nbsp;|&nbsp; Silver: <strong>${formatCurrency(order.fixed_silver_rate_kg)}/kg</strong> (${formatCurrency(order.fixed_silver_rate_pg)}/g)
          </div>

          <h3 style="margin:0 0 8px; font-size:14px; color:#0f172a;">💍 Ordered Jewellery Details</h3>
          <div style="overflow-x:auto; margin-bottom:16px;">
            <table style="width:100%; border-collapse:collapse; font-size:12px; border:1px solid #e2e8f0;">
              <thead>
                <tr style="background:#f8fafc; color:#334155;">
                  <th style="padding:8px 10px; text-align:left; border-bottom:1.5px solid #cbd5e1;">#</th>
                  <th style="padding:8px 10px; text-align:left; border-bottom:1.5px solid #cbd5e1;">Item</th>
                  <th style="padding:8px 10px; text-align:left; border-bottom:1.5px solid #cbd5e1;">Purity</th>
                  <th style="padding:8px 10px; text-align:right; border-bottom:1.5px solid #cbd5e1;">Approx Wt</th>
                  <th style="padding:8px 10px; text-align:right; border-bottom:1.5px solid #cbd5e1;">Rate/g</th>
                  <th style="padding:8px 10px; text-align:right; border-bottom:1.5px solid #cbd5e1;">Making</th>
                  <th style="padding:8px 10px; text-align:right; border-bottom:1.5px solid #cbd5e1;">Total</th>
                </tr>
              </thead>
              <tbody>${itemsRowsHtml}</tbody>
            </table>
          </div>

          <table style="width:100%; border-collapse:collapse; margin-bottom:18px; font-size:13px;">
            <tr>
              <td style="padding:10px 14px; background:#f8fafc; border:1px solid #e2e8f0; border-radius:8px;">
                <div style="font-size:11px; color:#64748b; font-weight:700;">TOTAL ORDER BILL</div>
                <div style="font-size:18px; font-weight:800; color:#0f172a;">${formatCurrency(order.total_amount)}</div>
                ${order.include_gst ? `<div style="font-size:11px; color:#059669;">(Incl. 3% GST: ${formatCurrency(order.gst_amount)})</div>` : ''}
              </td>
              <td style="width:10px;"></td>
              <td style="padding:10px 14px; background:#f0fdf4; border:1px solid #bbf7d0; border-radius:8px;">
                <div style="font-size:11px; color:#166534; font-weight:700;">TOTAL JAMA (PAID)</div>
                <div style="font-size:18px; font-weight:800; color:#15803d;">${formatCurrency(order.total_paid)}</div>
              </td>
              <td style="width:10px;"></td>
              <td style="padding:10px 14px; background:#fff7ed; border:1px solid #fed7aa; border-radius:8px;">
                <div style="font-size:11px; color:#9a3412; font-weight:700;">BAKI UDHAR (BALANCE)</div>
                <div style="font-size:18px; font-weight:800; color:#c2410c;">${formatCurrency(order.balance_due)}</div>
              </td>
            </tr>
          </table>

          <h3 style="margin:0 0 8px; font-size:14px; color:#0f172a;">📜 Advance & Installment Payment History (Jama Hisab)</h3>
          <table style="width:100%; border-collapse:collapse; font-size:12px; border:1px solid #e2e8f0; margin-bottom:14px;">
            <thead>
              <tr style="background:#f8fafc; color:#334155;">
                <th style="padding:6px 10px; text-align:left; border-bottom:1px solid #cbd5e1;">#</th>
                <th style="padding:6px 10px; text-align:left; border-bottom:1px solid #cbd5e1;">Date</th>
                <th style="padding:6px 10px; text-align:left; border-bottom:1px solid #cbd5e1;">Mode</th>
                <th style="padding:6px 10px; text-align:left; border-bottom:1px solid #cbd5e1;">Details</th>
                <th style="padding:6px 10px; text-align:right; border-bottom:1px solid #cbd5e1;">Amount</th>
              </tr>
            </thead>
            <tbody>${paymentsRowsHtml}</tbody>
          </table>

          ${order.notes ? `<p style="font-size:12px; color:#475569; background:#f8fafc; padding:10px; border-radius:6px; border:1px solid #e2e8f0;"><strong>Order Note:</strong> ${escapeOrderHtml(order.notes)}</p>` : ''}
        </div>

        <div style="background:#0f172a; color:#cbd5e1; text-align:center; padding:16px 20px; font-size:11px;">
          <div style="font-weight:700; color:#f59e0b;">LJS Jewellers — Apna Order Live Dekhne Ke Liye Customer Portal Login Karein</div>
          <div style="margin-top:4px;">🌐 https://laxminarayanjwellers.vercel.app/portal.html</div>
        </div>
      </div>
    </body>
    </html>`;

    return new Promise((resolve) => {
        transporter.sendMail({
            from: `"LJS Jewellers Orders" <${process.env.EMAIL_USER}>`,
            to: cleanEmail,
            subject,
            html
        }, (err, info) => {
            if (err) {
                console.error(`[Order Email Error] ${cleanEmail}:`, err.message);
                return resolve({ sent: false, reason: err.message });
            }
            console.log(`[Order Email Sent] ${order.order_no} -> ${cleanEmail} (${info.messageId})`);
            resolve({ sent: true, messageId: info.messageId });
        });
    });
}

// 1. GET /api/orders - List all Shaadi / Advance Jewellery Orders
app.get('/api/orders', async (req, res) => {
    try {
        const { status, search, customer_id, phone } = req.query;
        let list = await getAllAdvanceOrders();

        if (status && status !== 'all') {
            list = list.filter(o => (o.status || '').toLowerCase() === status.toLowerCase());
        }
        if (customer_id) {
            list = list.filter(o => String(o.customer_id) === String(customer_id));
        }
        if (phone) {
            const pClean = phone.replace(/[^0-9]/g, '');
            list = list.filter(o => (o.customer_phone || '').replace(/[^0-9]/g, '').includes(pClean));
        }
        if (search) {
            const q = search.toLowerCase().trim();
            list = list.filter(o =>
                (o.order_no || '').toLowerCase().includes(q) ||
                (o.customer_name || '').toLowerCase().includes(q) ||
                (o.customer_phone || '').includes(q) ||
                (o.order_title || '').toLowerCase().includes(q) ||
                JSON.stringify(o.items || []).toLowerCase().includes(q)
            );
        }
        res.json({ success: true, orders: list });
    } catch (err) {
        console.error('GET /api/orders error:', err);
        res.status(500).json({ success: false, error: err.message });
    }
});

// 2. GET /api/portal/orders - Customer Portal view of their own Advance Orders
app.get('/api/portal/orders', async (req, res) => {
    try {
        const { phone, customer_id } = req.query;
        if (!phone && !customer_id) {
            return res.status(400).json({ success: false, error: 'Phone or Customer ID required.' });
        }
        const cleanPhone = (phone || '').replace(/[^0-9]/g, '');
        const all = await getAllAdvanceOrders();
        const filtered = all.filter(o => {
            const oPhone = (o.customer_phone || '').replace(/[^0-9]/g, '');
            const matchPhone = cleanPhone && oPhone && (oPhone === cleanPhone || oPhone.endsWith(cleanPhone) || cleanPhone.endsWith(oPhone));
            const matchId = customer_id && o.customer_id && String(o.customer_id) === String(customer_id);
            return matchPhone || matchId;
        });
        res.json({ success: true, orders: filtered });
    } catch (err) {
        console.error('GET /api/portal/orders error:', err);
        res.status(500).json({ success: false, error: err.message });
    }
});

// 3. POST /api/orders - Create new Shaadi / Advance Order (+ initial Jama & optional Email)
app.post('/api/orders', async (req, res) => {
    try {
        const b = req.body || {};
        if (!b.customer_name || !String(b.customer_name).trim()) {
            return res.status(400).json({ success: false, error: 'Customer name is required.' });
        }
        if (!b.customer_phone || !String(b.customer_phone).trim()) {
            return res.status(400).json({ success: false, error: 'Customer phone is required.' });
        }
        if (!Array.isArray(b.items) || b.items.length === 0) {
            return res.status(400).json({ success: false, error: 'At least one jewellery item is required.' });
        }

        const existingOrders = await getAllAdvanceOrders();
        const maxId = existingOrders.reduce((m, o) => Math.max(m, Number(o.id) || 0), 0);
        const nextId = maxId + 1;
        const orderDate = b.order_date || new Date().toISOString().split('T')[0];
        const yr = new Date(orderDate).getFullYear() || new Date().getFullYear();
        const orderNo = `LJS-ORD-${yr}-${String(nextId).padStart(4, '0')}`;

        // Match customer_id & email from customers table if not explicitly provided
        let resolvedCustomerId = b.customer_id ? parseInt(b.customer_id, 10) : null;
        let resolvedEmail = (b.customer_email || '').trim();
        const cleanPhone = String(b.customer_phone).replace(/[^0-9]/g, '');
        try {
            const custRows = await dbAllPromise(`SELECT id, phone, email FROM customers ORDER BY id DESC`, []);
            const matched = custRows.find(c => {
                if (resolvedCustomerId && String(c.id) === String(resolvedCustomerId)) return true;
                const cp = (c.phone || '').replace(/[^0-9]/g, '');
                return cleanPhone && cp && (cp === cleanPhone || cp.endsWith(cleanPhone) || cleanPhone.endsWith(cp));
            });
            if (matched) {
                if (!resolvedCustomerId) resolvedCustomerId = matched.id;
                if (!resolvedEmail && matched.email && matched.email !== 'N/A') resolvedEmail = matched.email;
            }
        } catch (e) {}

        const initialPaid = Math.max(0, Math.round(parseFloat(b.initial_paid || 0) || 0));
        const payments = [];
        if (initialPaid > 0) {
            payments.push({
                id: `PAY-${Date.now()}-1`,
                amount: initialPaid,
                date: orderDate,
                mode: String(b.payment_mode || 'Cash').trim(),
                note: String(b.advance_note || 'Booking Advance (Jama)').trim(),
                created_at: new Date().toISOString()
            });
        }

        const newOrder = await saveAdvanceOrderRecord({
            id: nextId,
            order_no: orderNo,
            customer_id: resolvedCustomerId,
            customer_name: String(b.customer_name).trim(),
            customer_phone: String(b.customer_phone).trim(),
            customer_email: resolvedEmail,
            customer_address: String(b.customer_address || '').trim(),
            order_title: String(b.order_title || 'Shaadi Jewellery Order').trim(),
            order_date: orderDate,
            delivery_date: b.delivery_date || '',
            rate_locked: b.rate_locked !== false,
            fixed_gold_rate_24k: Math.round(parseFloat(b.fixed_gold_rate_24k || 0) || 0),
            fixed_gold_rate_22k: Math.round(parseFloat(b.fixed_gold_rate_22k || 0) || 0),
            fixed_gold_rate_pg: Math.round(parseFloat(b.fixed_gold_rate_pg || 0) || 0),
            fixed_silver_rate_kg: Math.round(parseFloat(b.fixed_silver_rate_kg || 0) || 0),
            fixed_silver_rate_pg: Math.round(parseFloat(b.fixed_silver_rate_pg || 0) || 0),
            items: b.items,
            discount: b.discount || 0,
            include_gst: Boolean(b.include_gst),
            status: String(b.status || 'Booked / In Making').trim(),
            notes: String(b.notes || '').trim(),
            payments,
            created_at: new Date().toISOString(),
            updated_at: new Date().toISOString()
        });

        let emailResult = { sent: false, reason: 'Skipped by user' };
        if (b.send_email !== false) {
            emailResult = await sendOrderReceiptEmail(newOrder, payments[0] || null);
        }

        res.json({
            success: true,
            order: newOrder,
            emailSent: emailResult.sent,
            emailReason: emailResult.reason || null,
            message: `Order ${newOrder.order_no} saved successfully!`
        });
    } catch (err) {
        console.error('POST /api/orders error:', err);
        res.status(500).json({ success: false, error: err.message });
    }
});

// 4. PUT /api/orders/:id - Update Order details / status / delivery date / items
app.put('/api/orders/:id', async (req, res) => {
    try {
        const existing = await getAdvanceOrderById(req.params.id);
        if (!existing) return res.status(404).json({ success: false, error: 'Order not found.' });

        const b = req.body || {};
        const merged = Object.assign({}, existing, {
            customer_name: b.customer_name !== undefined ? String(b.customer_name).trim() : existing.customer_name,
            customer_phone: b.customer_phone !== undefined ? String(b.customer_phone).trim() : existing.customer_phone,
            customer_email: b.customer_email !== undefined ? String(b.customer_email).trim() : existing.customer_email,
            customer_address: b.customer_address !== undefined ? String(b.customer_address).trim() : existing.customer_address,
            order_title: b.order_title !== undefined ? String(b.order_title).trim() : existing.order_title,
            order_date: b.order_date !== undefined ? b.order_date : existing.order_date,
            delivery_date: b.delivery_date !== undefined ? b.delivery_date : existing.delivery_date,
            rate_locked: b.rate_locked !== undefined ? Boolean(b.rate_locked) : existing.rate_locked,
            fixed_gold_rate_24k: b.fixed_gold_rate_24k !== undefined ? Math.round(parseFloat(b.fixed_gold_rate_24k) || 0) : existing.fixed_gold_rate_24k,
            fixed_gold_rate_22k: b.fixed_gold_rate_22k !== undefined ? Math.round(parseFloat(b.fixed_gold_rate_22k) || 0) : existing.fixed_gold_rate_22k,
            fixed_gold_rate_pg: b.fixed_gold_rate_pg !== undefined ? Math.round(parseFloat(b.fixed_gold_rate_pg) || 0) : existing.fixed_gold_rate_pg,
            fixed_silver_rate_kg: b.fixed_silver_rate_kg !== undefined ? Math.round(parseFloat(b.fixed_silver_rate_kg) || 0) : existing.fixed_silver_rate_kg,
            fixed_silver_rate_pg: b.fixed_silver_rate_pg !== undefined ? Math.round(parseFloat(b.fixed_silver_rate_pg) || 0) : existing.fixed_silver_rate_pg,
            items: Array.isArray(b.items) ? b.items : existing.items,
            discount: b.discount !== undefined ? b.discount : existing.discount,
            include_gst: b.include_gst !== undefined ? Boolean(b.include_gst) : existing.include_gst,
            status: b.status !== undefined ? String(b.status).trim() : existing.status,
            notes: b.notes !== undefined ? String(b.notes).trim() : existing.notes,
            updated_at: new Date().toISOString()
        });

        const saved = await saveAdvanceOrderRecord(merged);
        let emailResult = { sent: false };
        if (b.send_email) {
            emailResult = await sendOrderReceiptEmail(saved, null);
        }
        res.json({ success: true, order: saved, emailSent: emailResult.sent });
    } catch (err) {
        console.error('PUT /api/orders/:id error:', err);
        res.status(500).json({ success: false, error: err.message });
    }
});

// 5. POST /api/orders/:id/payments - Add mid-way (beech-beech) Jama payment to Order
app.post('/api/orders/:id/payments', async (req, res) => {
    try {
        const existing = await getAdvanceOrderById(req.params.id);
        if (!existing) return res.status(404).json({ success: false, error: 'Order not found.' });

        const b = req.body || {};
        const amount = Math.round(parseFloat(b.amount || 0) || 0);
        if (amount <= 0) return res.status(400).json({ success: false, error: 'Valid payment amount (> 0) is required.' });

        const newPayment = {
            id: `PAY-${Date.now()}`,
            amount,
            date: b.date || new Date().toISOString().split('T')[0],
            mode: String(b.mode || 'Cash').trim(),
            note: String(b.note || 'Installment (Beech Mein Jama)').trim(),
            created_at: new Date().toISOString()
        };

        const payments = [...(existing.payments || []), newPayment];
        const saved = await saveAdvanceOrderRecord(Object.assign({}, existing, {
            payments,
            updated_at: new Date().toISOString()
        }));

        let emailResult = { sent: false, reason: 'Skipped' };
        if (b.send_email !== false) {
            emailResult = await sendOrderReceiptEmail(saved, newPayment);
        }

        res.json({
            success: true,
            order: saved,
            payment: newPayment,
            emailSent: emailResult.sent,
            emailReason: emailResult.reason || null,
            message: `₹${amount.toLocaleString('en-IN')} payment recorded successfully!`
        });
    } catch (err) {
        console.error('POST /api/orders/:id/payments error:', err);
        res.status(500).json({ success: false, error: err.message });
    }
});

// 6. DELETE /api/orders/:id/payments/:payId - Remove a payment entry & recalculate
app.delete('/api/orders/:id/payments/:payId', async (req, res) => {
    try {
        const existing = await getAdvanceOrderById(req.params.id);
        if (!existing) return res.status(404).json({ success: false, error: 'Order not found.' });

        const filtered = (existing.payments || []).filter(p => String(p.id) !== String(req.params.payId));
        const saved = await saveAdvanceOrderRecord(Object.assign({}, existing, {
            payments: filtered,
            updated_at: new Date().toISOString()
        }));
        res.json({ success: true, order: saved });
    } catch (err) {
        console.error('DELETE payment error:', err);
        res.status(500).json({ success: false, error: err.message });
    }
});

// 7. POST /api/orders/:id/email - Manually send/resend Order Receipt Bill to Customer Email
app.post('/api/orders/:id/email', async (req, res) => {
    try {
        const existing = await getAdvanceOrderById(req.params.id);
        if (!existing) return res.status(404).json({ success: false, error: 'Order not found.' });
        if (req.body && req.body.email) {
            existing.customer_email = String(req.body.email).trim();
            await saveAdvanceOrderRecord(existing);
        }
        const result = await sendOrderReceiptEmail(existing, null);
        if (!result.sent) {
            return res.status(400).json({ success: false, error: result.reason || 'Failed to send email.' });
        }
        res.json({ success: true, message: `Order receipt emailed to ${existing.customer_email}` });
    } catch (err) {
        console.error('POST /api/orders/:id/email error:', err);
        res.status(500).json({ success: false, error: err.message });
    }
});

// 8. DELETE /api/orders/:id - Delete an Order
app.delete('/api/orders/:id', async (req, res) => {
    try {
        await dbRunPromise(`DELETE FROM settings WHERE key = ?`, [orderStorageKey(req.params.id)]);
        res.json({ success: true, message: 'Order deleted successfully.' });
    } catch (err) {
        console.error('DELETE /api/orders/:id error:', err);
        res.status(500).json({ success: false, error: err.message });
    }
});

// ============================================
// ADMIN AI COPILOT / SMART ASSISTANT ENDPOINT
// ============================================
const { processAdminAssistantQuery } = require('./admin-assistant');

app.post('/api/admin/assistant', async (req, res) => {
    try {
        const { prompt } = req.body;
        const result = await processAdminAssistantQuery({
            prompt,
            db,
            calculateInterest
        });
        res.json(result);
    } catch (err) {
        console.error('Admin Assistant API Error:', err);
        res.status(500).json({ success: false, message: 'Server error processing AI assistant query.' });
    }
});


if (require.main === module) {
    app.listen(PORT, '0.0.0.0', async () => {
        const ip = getLocalIpAddress();
        console.log(`Server is running locally at http://localhost:${PORT}`);
        console.log(`Mobile/Network access URL: http://${ip}:${PORT}`);
        // Fix Supabase PK sequences at startup to prevent collision errors
        if (fixAllSequences) {
            await fixAllSequences();
            console.log('[Startup] Supabase ID sequences verified/repaired.');
        }
    });
}

module.exports = app;

