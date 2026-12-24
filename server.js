const express = require('express');
const path = require('path');
const multer = require('multer');
const fs = require('fs');
const dns = require('dns');
const https = require('https');
const crypto = require('crypto');
const { Telegraf, Markup } = require('telegraf');

// Ưu tiên kết nối IPv4 trên Ubuntu 22.04 + Node 20 để tránh treo/rớt mạng
dns.setDefaultResultOrder('ipv4first');

const app = express();
app.set('trust proxy', 1); // Lấy đúng IP thật khi chạy sau Nginx

// Cấu hình Multer lưu ảnh tạm trên RAM, giới hạn 20MB mỗi ảnh
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 20 * 1024 * 1024 }
});

// ====== CẤU HÌNH TOKEN, ID NHÓM & MẬT KHẨU ADMIN GỐC ======
const BOT_TOKEN = process.env.BOT_TOKEN || '8958174441:AAGSgYkIsbVRPXxaRdYt9ZJWZyWz9HcZIR0';
const SOURCE_GROUP_ID = Number(process.env.SOURCE_GROUP_ID || -1004416347276);   // Nhóm NHẬN HỒ SƠ CHỜ DUYỆT
const APPROVED_GROUP_ID = Number(process.env.APPROVED_GROUP_ID || -1004317187537); // Nhóm LƯU TRỮ SAU KHI DUYỆT
const DEFAULT_ADMIN_USER = 'admin';
const DEFAULT_ADMIN_PASS = process.env.ADMIN_PASS || 'Giabao14042007@';
// ==========================================================

// Khóa bí mật ký Captcha & Admin Token
const SIGNING_SECRET = crypto
  .createHash('sha256')
  .update(`${BOT_TOKEN}_AGSTORE_ANTISPAM_KEY`)
  .digest('hex');

// Tắt keepAlive + ép IPv4 cho Telegraf để tránh socket hang up làm chết nút bấm
const telegramAgent = new https.Agent({
  keepAlive: false,
  family: 4
});

const bot = new Telegraf(BOT_TOKEN, {
  telegram: {
    agent: telegramAgent
  }
});

bot.catch((err, ctx) => {
  console.error(`Lỗi Telegraf [${ctx.updateType}]:`, err.message);
});

// ==========================================
// QUẢN LÝ FILE DỮ LIỆU JSON
// ==========================================
const dbPath = path.join(__dirname, 'data_hoso.json');
const blockedIpsPath = path.join(__dirname, 'blocked_ips.json');
const adminAccsPath = path.join(__dirname, 'admin_accounts.json');

function hashPassword(password) {
  return crypto
    .createHmac('sha256', SIGNING_SECRET)
    .update(String(password))
    .digest('hex');
}

function readJsonSafe(filePath, fallback) {
  try {
    if (!fs.existsSync(filePath)) {
      fs.writeFileSync(filePath, JSON.stringify(fallback, null, 2));
      return fallback;
    }
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch (e) {
    console.error(`Lỗi đọc file ${path.basename(filePath)}:`, e.message);
    return fallback;
  }
}

function writeJsonSafe(filePath, data) {
  try {
    fs.writeFileSync(filePath, JSON.stringify(data, null, 2));
  } catch (e) {
    console.error(`Lỗi ghi file ${path.basename(filePath)}:`, e.message);
  }
}

// Khởi tạo 3 file dữ liệu nếu chưa có
readJsonSafe(dbPath, {});
readJsonSafe(blockedIpsPath, []);
const initAdmins = readJsonSafe(adminAccsPath, []);
if (!Array.isArray(initAdmins) || initAdmins.length === 0) {
  writeJsonSafe(adminAccsPath, [
    {
      username: DEFAULT_ADMIN_USER,
      passHash: hashPassword(DEFAULT_ADMIN_PASS),
      role: 'superadmin'
    }
  ]);
}

function saveReviewData(id, data) {
  const db = readJsonSafe(dbPath, {});
  db[id] = data;
  writeJsonSafe(dbPath, db);
}

function getReviewData(id) {
  const db = readJsonSafe(dbPath, {});
  return db[id] || null;
}

function deleteReviewData(id) {
  const db = readJsonSafe(dbPath, {});
  delete db[id];
  writeJsonSafe(dbPath, db);
}

// ==========================================
// HỆ THỐNG CHỐNG SPAM: IP, BANLIST, RATE LIMIT, CAPTCHA, ADMIN TOKEN
// ==========================================
function getClientIp(req) {
  const cfIp = req.headers['cf-connecting-ip'];
  const realIp = req.headers['x-real-ip'];
  const forwarded = req.headers['x-forwarded-for'];
  const raw =
    cfIp ||
    realIp ||
    (forwarded ? String(forwarded).split(',')[0].trim() : '') ||
    req.ip ||
    (req.socket && req.socket.remoteAddress) ||
    '';
  return String(raw).replace(/^::ffff:/, '').trim();
}

function isLocalIp(ip) {
  return !ip || ip === '127.0.0.1' || ip === '::1' || ip === 'localhost';
}

function getBlockedIps() {
  const list = readJsonSafe(blockedIpsPath, []);
  return Array.isArray(list) ? list : [];
}

function isIpBlocked(ip) {
  if (isLocalIp(ip)) return false;
  return getBlockedIps().includes(ip);
}

function blockIp(ip) {
  if (isLocalIp(ip)) return { ok: false, reason: 'local_ip' };
  const list = getBlockedIps();
  if (!list.includes(ip)) {
    list.push(ip);
    writeJsonSafe(blockedIpsPath, list);
  }
  return { ok: true };
}

function unblockIp(ip) {
  const list = getBlockedIps();
  const next = list.filter((item) => item !== ip);
  if (next.length === list.length) return false;
  writeJsonSafe(blockedIpsPath, next);
  return true;
}

function signPayload(payloadObj) {
  const payloadB64 = Buffer.from(JSON.stringify(payloadObj)).toString('base64url');
  const sig = crypto
    .createHmac('sha256', SIGNING_SECRET)
    .update(payloadB64)
    .digest('base64url');
  return `${payloadB64}.${sig}`;
}

function verifySignedPayload(token) {
  if (!token || typeof token !== 'string' || !token.includes('.')) return null;
  const [payloadB64, sig] = token.split('.');
  const expectedSig = crypto
    .createHmac('sha256', SIGNING_SECRET)
    .update(payloadB64)
    .digest('base64url');

  if (sig.length !== expectedSig.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expectedSig))) return null;

  try {
    const data = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
    if (data.exp && Date.now() > data.exp) return null;
    return data;
  } catch (e) {
    return null;
  }
}

function getAuthenticatedAdmin(req) {
  const token = req.headers['x-admin-token'];
  const payload = verifySignedPayload(token);
  if (!payload || payload.type !== 'admin') return null;
  return { username: payload.username, role: payload.role };
}

// Captcha toán học dùng 1 lần
const usedCaptchaNonces = new Map();

function generateCaptcha() {
  const a = Math.floor(Math.random() * 9) + 1;
  const b = Math.floor(Math.random() * 9) + 1;
  const nonce = crypto.randomBytes(8).toString('hex');
  const now = Date.now();
  const token = signPayload({
    type: 'captcha',
    ans: a + b,
    iat: now,
    exp: now + 15 * 60 * 1000,
    nonce
  });
  return { question: `${a} + ${b} = ?`, token };
}

function verifyCaptcha(token, answerRaw) {
  const payload = verifySignedPayload(token);
  if (!payload || payload.type !== 'captcha') {
    return { ok: false, message: 'Mã bảo vệ đã hết hạn, vui lòng làm mới và nhập lại!' };
  }
  if (usedCaptchaNonces.has(payload.nonce)) {
    return { ok: false, message: 'Mã bảo vệ đã được sử dụng, vui lòng bấm làm mới!' };
  }
  if (Date.now() - payload.iat < 3000) {
    return { ok: false, message: 'Thao tác quá nhanh, vui lòng kiểm tra lại thông tin và thử lại!' };
  }
  const ansNum = parseInt(String(answerRaw || '').trim(), 10);
  if (Number.isNaN(ansNum) || ansNum !== payload.ans) {
    return { ok: false, message: 'Kết quả phép tính bảo vệ chưa đúng!' };
  }
  usedCaptchaNonces.set(payload.nonce, payload.exp);
  return { ok: true };
}

// Rate Limiter trong RAM
const burstHits = new Map();
const submitHits = new Map();
const supportHits = new Map();
const duplicateKeys = new Map();

function pruneTimestamps(arr, windowMs) {
  const cutoff = Date.now() - windowMs;
  return (arr || []).filter((ts) => ts > cutoff);
}

function checkBurstLimit(ip) {
  if (isLocalIp(ip)) return true;
  const recent = pruneTimestamps(burstHits.get(ip), 5 * 60 * 1000);
  if (recent.length >= 12) return false;
  recent.push(Date.now());
  burstHits.set(ip, recent);
  return true;
}

function checkSubmitRateLimit(ip) {
  if (isLocalIp(ip)) return { ok: true };
  const last24h = pruneTimestamps(submitHits.get(ip), 24 * 60 * 60 * 1000);
  submitHits.set(ip, last24h);
  const last15m = pruneTimestamps(last24h, 15 * 60 * 1000);

  if (last15m.length >= 2) {
    return { ok: false, message: 'Bạn vừa gửi hồ sơ rồi. Vui lòng chờ 15 phút trước khi gửi hồ sơ tiếp theo!' };
  }
  if (last24h.length >= 5) {
    return { ok: false, message: 'Thiết bị đã vượt giới hạn gửi hồ sơ trong ngày. Vui lòng liên hệ Zalo CSKH!' };
  }
  return { ok: true };
}

function recordSubmitHit(ip) {
  if (isLocalIp(ip)) return;
  const list = pruneTimestamps(submitHits.get(ip), 24 * 60 * 60 * 1000);
  list.push(Date.now());
  submitHits.set(ip, list);
}

function checkSupportRateLimit(ip) {
  if (isLocalIp(ip)) return { ok: true };
  const last15m = pruneTimestamps(supportHits.get(ip), 15 * 60 * 1000);
  supportHits.set(ip, last15m);
  if (last15m.length >= 2) {
    return { ok: false, message: 'Bạn đã gửi yêu cầu hỗ trợ. Vui lòng chờ 15 phút hoặc gọi trực tiếp CSKH!' };
  }
  return { ok: true };
}

function recordSupportHit(ip) {
  if (isLocalIp(ip)) return;
  const list = pruneTimestamps(supportHits.get(ip), 15 * 60 * 1000);
  list.push(Date.now());
  supportHits.set(ip, list);
}

function checkDuplicateProfile(phone, imei) {
  const now = Date.now();
  const cooldownMs = 30 * 60 * 1000;
  const pKey = phone ? `p:${phone}` : '';
  const iKey = imei ? `i:${imei}` : '';

  if (pKey && duplicateKeys.has(pKey) && now - duplicateKeys.get(pKey) < cooldownMs) {
    return { ok: false, message: 'Số điện thoại này vừa gửi hồ sơ gần đây. Vui lòng chờ thẩm định!' };
  }
  if (iKey && duplicateKeys.has(iKey) && now - duplicateKeys.get(iKey) < cooldownMs) {
    return { ok: false, message: 'Thiết bị (IMEI) này vừa gửi hồ sơ gần đây. Vui lòng chờ thẩm định!' };
  }
  return { ok: true };
}

function recordDuplicateProfile(phone, imei) {
  const now = Date.now();
  if (phone) duplicateKeys.set(`p:${phone}`, now);
  if (imei) duplicateKeys.set(`i:${imei}`, now);
}

setInterval(() => {
  const now = Date.now();
  for (const [nonce, exp] of usedCaptchaNonces.entries()) {
    if (now > exp) usedCaptchaNonces.delete(nonce);
  }
  for (const [k, ts] of duplicateKeys.entries()) {
    if (now - ts > 60 * 60 * 1000) duplicateKeys.delete(k);
  }
}, 10 * 60 * 1000);

// ==========================================
// HÀM GỬI ẢNH DÙNG FETCH + FORMDATA GỐC CỦA NODE 20
// ==========================================
async function uploadPhotoNative(chatId, file, caption) {
  const filename = file.originalname || 'image.jpg';
  const mimetype = file.mimetype || 'image/jpeg';

  const callTelegramUpload = async (endpoint, fieldName) => {
    const form = new FormData();
    form.append('chat_id', String(chatId));
    form.append('caption', caption);
    const blob = new Blob([file.buffer], { type: mimetype });
    form.append(fieldName, blob, filename);

    const response = await fetch(`https://api.telegram.org/bot${BOT_TOKEN}/${endpoint}`, {
      method: 'POST',
      body: form,
      signal: AbortSignal.timeout(45000)
    });

    const result = await response.json();
    if (!result.ok) {
      throw new Error(result.description || `Lỗi Telegram API (${endpoint})`);
    }
    return result.result;
  };

  let lastError;
  for (let attempt = 1; attempt <= 2; attempt++) {
    try {
      return await callTelegramUpload('sendPhoto', 'photo');
    } catch (err) {
      lastError = err;
      const msg = err.message || '';
      if (
        msg.includes('PHOTO_INVALID_DIMENSIONS') ||
        msg.includes('IMAGE_PROCESS_FAILED') ||
        msg.includes('file is too big') ||
        msg.includes('wrong file identifier')
      ) {
        console.warn(`Chuyển sang gửi dạng file cho ảnh [${caption}] do: ${msg}`);
        return await callTelegramUpload('sendDocument', 'document');
      }
      console.error(`Gửi ảnh [${caption}] lần ${attempt} lỗi:`, msg);
      if (attempt < 2) {
        await new Promise((resolve) => setTimeout(resolve, 1000));
      }
    }
  }
  throw lastError;
}

// ==========================================
// CẤU HÌNH EXPRESS & CÁC API
// ==========================================
app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ extended: true, limit: '50mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// API lấy mã Captcha phép tính dùng 1 lần
app.get('/api/captcha', (req, res) => {
  const cap = generateCaptcha();
  res.json({ success: true, question: cap.question, token: cap.token });
});

// API đăng nhập Admin (xác thực phía Server + chặn cứng IP đã ban)
app.post('/api/admin-login', (req, res) => {
  const clientIp = getClientIp(req);
  if (isIpBlocked(clientIp)) {
    return res.status(403).json({
      success: false,
      message: 'Thiết bị của bạn đã bị tạm khóa. Vui lòng liên hệ Zalo CSKH!'
    });
  }
  if (!checkBurstLimit(clientIp)) {
    return res.status(429).json({ success: false, message: 'Thử đăng nhập quá nhiều lần, vui lòng chờ 5 phút!' });
  }

  const username = String(req.body.username || '').trim();
  const password = String(req.body.password || '').trim();
  if (!username || !password) {
    return res.status(400).json({ success: false, message: 'Vui lòng nhập đầy đủ tên đăng nhập và mật khẩu!' });
  }

  const accs = readJsonSafe(adminAccsPath, []);
  const passHash = hashPassword(password);
  const found = accs.find((a) => a.username === username && a.passHash === passHash);

  if (!found) {
    return res.status(401).json({ success: false, message: 'Tên đăng nhập hoặc mật khẩu không chính xác!' });
  }

  const token = signPayload({
    type: 'admin',
    username: found.username,
    role: found.role,
    exp: Date.now() + 24 * 60 * 60 * 1000
  });

  res.json({
    success: true,
    token,
    account: { username: found.username, role: found.role }
  });
});

// API quản lý tài khoản Admin (chỉ Super Admin)
app.get('/api/admin-accounts', (req, res) => {
  const admin = getAuthenticatedAdmin(req);
  if (!admin || admin.role !== 'superadmin') {
    return res.status(403).json({ success: false, message: 'Không có quyền truy cập!' });
  }
  const accs = readJsonSafe(adminAccsPath, []).map((a) => ({
    username: a.username,
    role: a.role
  }));
  res.json({ success: true, accounts: accs });
});

app.post('/api/admin-accounts', (req, res) => {
  const admin = getAuthenticatedAdmin(req);
  if (!admin || admin.role !== 'superadmin') {
    return res.status(403).json({ success: false, message: 'Không có quyền truy cập!' });
  }
  const username = String(req.body.username || '').trim();
  const password = String(req.body.password || '').trim();
  const role = req.body.role === 'superadmin' ? 'superadmin' : 'admin';

  if (!username || !password) {
    return res.status(400).json({ success: false, message: 'Vui lòng nhập tên đăng nhập và mật khẩu!' });
  }

  const accs = readJsonSafe(adminAccsPath, []);
  if (accs.some((a) => a.username === username)) {
    return res.status(409).json({ success: false, message: 'Tài khoản đã tồn tại!' });
  }

  accs.push({ username, passHash: hashPassword(password), role });
  writeJsonSafe(adminAccsPath, accs);
  res.json({ success: true, message: 'Tạo tài khoản thành công!' });
});

app.delete('/api/admin-accounts/:username', (req, res) => {
  const admin = getAuthenticatedAdmin(req);
  if (!admin || admin.role !== 'superadmin') {
    return res.status(403).json({ success: false, message: 'Không có quyền truy cập!' });
  }
  const target = String(req.params.username || '').trim();
  const accs = readJsonSafe(adminAccsPath, []);
  const found = accs.find((a) => a.username === target);
  if (!found || found.role === 'superadmin') {
    return res.status(400).json({ success: false, message: 'Không thể xóa tài khoản gốc!' });
  }
  const next = accs.filter((a) => a.username !== target);
  writeJsonSafe(adminAccsPath, next);
  res.json({ success: true, message: 'Đã xóa tài khoản!' });
});

// ==========================================
// API NHẬN HỒ SƠ TỪ TRANG WEB (CHẶN CỨNG IP + 5 LỚP CHỐNG SPAM)
// ==========================================
app.post('/api/submit-form', upload.fields([
  { name: 'cccd_front', maxCount: 1 },
  { name: 'cccd_back', maxCount: 1 },
  { name: 'portrait', maxCount: 1 }
]), async (req, res) => {
  try {
    const clientIp = getClientIp(req);
    const admin = getAuthenticatedAdmin(req);
    const data = req.body || {};
    const files = req.files || {};

    // 1. Chặn cứng IP đã ban (áp dụng cho cả tài khoản Admin)
    if (isIpBlocked(clientIp)) {
      return res.status(403).json({
        success: false,
        message: 'Thiết bị của bạn đã bị tạm khóa do gửi dữ liệu bất thường. Vui lòng liên hệ Zalo CSKH!'
      });
    }

    if (!admin) {
      if (!checkBurstLimit(clientIp)) {
        return res.status(429).json({
          success: false,
          message: 'Bạn thao tác quá nhanh, vui lòng thử lại sau 5 phút!'
        });
      }
      // 2. Bẫy bot ẩn (Honeypot)
      if (data.website_url && String(data.website_url).trim() !== '') {
        return res.status(400).json({ success: false, message: 'Yêu cầu không hợp lệ!' });
      }
      // 3. Kiểm tra Captcha toán học dùng 1 lần
      const capCheck = verifyCaptcha(data.captcha_token, data.captcha_answer);
      if (!capCheck.ok) {
        return res.status(400).json({ success: false, code: 'CAPTCHA_INVALID', message: capCheck.message });
      }
      // 4. Giới hạn số hồ sơ theo IP
      const rateCheck = checkSubmitRateLimit(clientIp);
      if (!rateCheck.ok) {
        return res.status(429).json({ success: false, message: rateCheck.message });
      }
      // 5. Kiểm tra dữ liệu bắt buộc phía Server (theo cấu trúc hồ sơ AG Store)
      const validCategories = ['Trả Góp Máy', 'Vay Tiêu Dùng'];
      const phone = String(data.phone || '').replace(/\D/g, '');
      const zaloPhone = String(data.zalo_phone || '').replace(/\D/g, '');
      const ref1Phone = String(data.ref1_phone || '').replace(/\D/g, '');
      const ref2Phone = String(data.ref2_phone || '').replace(/\D/g, '');
      const imei = String(data.imei || '').replace(/\D/g, '');
      const fullname = String(data.fullname || '').trim();

      if (!validCategories.includes(data.category)) {
        return res.status(400).json({ success: false, message: 'Loại hồ sơ không hợp lệ!' });
      }
      if (fullname.length < 2) {
        return res.status(400).json({ success: false, message: 'Vui lòng nhập đầy đủ họ tên khách hàng!' });
      }
      if (!/^0\d{9}$/.test(phone) || !/^0\d{9}$/.test(zaloPhone) || !/^0\d{9}$/.test(ref1Phone) || !/^0\d{9}$/.test(ref2Phone)) {
        return res.status(400).json({ success: false, message: 'Số điện thoại khách hàng / Zalo / người tham chiếu chưa hợp lệ!' });
      }
      if (!/^\d{15}$/.test(imei)) {
        return res.status(400).json({ success: false, message: 'IMEI phải gồm đúng 15 chữ số!' });
      }
      if (!String(data.device_type || '').trim() || !String(data.device_storage || '').trim() || !String(data.loan_amount || '').trim() || !String(data.loan_term || '').trim()) {
        return res.status(400).json({ success: false, message: 'Vui lòng điền đủ thông tin thiết bị và khoản vay!' });
      }

      // Kiểm tra bắt buộc đủ 3 ảnh thật (> 5KB và đúng định dạng ảnh)
      const requiredPhotos = [
        { key: 'cccd_front', label: 'CCCD mặt trước' },
        { key: 'cccd_back', label: 'CCCD mặt sau' },
        { key: 'portrait', label: 'Ảnh chân dung' }
      ];
      for (const p of requiredPhotos) {
        const f = files[p.key] && files[p.key][0];
        if (!f || !String(f.mimetype || '').startsWith('image/') || f.size < 5000) {
          return res.status(400).json({
            success: false,
            message: `Thiếu hoặc ảnh không hợp lệ: ${p.label}!`
          });
        }
      }

      // Kiểm tra gửi trùng SĐT / IMEI trong 30 phút
      const dupCheck = checkDuplicateProfile(phone, imei);
      if (!dupCheck.ok) {
        return res.status(429).json({ success: false, message: dupCheck.message });
      }
    }

    let message =
`📋 THÔNG TIN KHÁCH HÀNG ĐĂNG KÝ HỖ TRỢ TÀI CHÍNH
🏪 Tên cửa hàng: ${data.store_name || ''}
👤 Họ và tên khách: ${data.fullname || ''}
📍 Địa chỉ hiện tại: ${data.address || ''}
📞 Số điện thoại: ${data.phone || ''}
📘 Link Facebook: ${data.fb_kh || ''}
💬 Số Zalo: ${data.zalo_phone || ''}
💼 Nghề nghiệp: ${data.job || ''}
🏢 Nơi làm việc: ${data.workplace || ''}
💰 Thu nhập/tháng: ${data.income || ''}
👨‍👩‍👧 Người tham chiếu 1:
Họ tên: ${data.ref1_name || ''}
Quan hệ: ${data.ref1_rel || ''}
SĐT: ${data.ref1_phone || ''}
👨‍👩‍‍👧 Người tham chiếu 2:
Họ tên: ${data.ref2_name || ''}
Quan hệ: ${data.ref2_rel || ''}
SĐT: ${data.ref2_phone || ''}
📱 Dòng máy: ${data.device_type || ''}
🎨 Màu sắc: ${data.device_color || ''}
💾 Bộ nhớ: ${data.device_storage || ''}
🔢 IMEI: ${data.imei || ''}
💵 Giá máy: ${data.device_value || ''}
💳 Khách trả trước: ${data.prepaid_amount || ''}
💰 Số tiền cần hỗ trợ: ${data.loan_amount || ''}
📆 Kỳ hạn trả góp: ${data.loan_term ? data.loan_term + ' kỳ (30 ngày/kỳ)' : ''}
💸 Số tiền đóng mỗi kỳ: ${data.monthly_payment || ''}`;

    if (data.category === 'Vay Tiêu Dùng' && data.vtd_type === 'icloud') {
      message += `\n\n📌 Thông tin thêm (Vay iCloud):\nMáy chủ: ${data.server || ''}\nCTV: ${data.ctv || ''}\nNhân viên cài: ${data.install_staff || ''}`;
    } else if (data.store_phone || data.store_address) {
      message += `\n📞 SĐT cửa hàng: ${data.store_phone || ''}\n📍 Địa chỉ cửa hàng: ${data.store_address || ''}`;
    }

    // 1. Gửi tin nhắn văn bản hồ sơ sang nhóm chờ duyệt
    const sentMsg = await bot.telegram.sendMessage(SOURCE_GROUP_ID, message, {
      ...Markup.inlineKeyboard([
        [
          Markup.button.callback('✅ Duyệt hồ sơ', 'btnapprove_dummy'),
          Markup.button.callback('❌ Không duyệt', 'btnreject_dummy')
        ]
      ])
    });

    const rootMsgId = sentMsg.message_id;

    await bot.telegram.editMessageReplyMarkup(
      SOURCE_GROUP_ID,
      rootMsgId,
      undefined,
      Markup.inlineKeyboard([
        [
          Markup.button.callback('✅ Duyệt hồ sơ', `btnapprove_${rootMsgId}`),
          Markup.button.callback('❌ Không duyệt', `btnreject_${rootMsgId}`)
        ],
        [
          Markup.button.callback('🚫 Xóa & Chặn IP spam', `btnban_${rootMsgId}`)
        ]
      ]).reply_markup
    );

    // 2. Gửi lần lượt 3 ảnh bằng hàm upload native (Node 20)
    const photoMsgIds = [];
    const sendPhotoField = async (fileArr, caption) => {
      if (fileArr && fileArr[0]) {
        const photoMsg = await uploadPhotoNative(SOURCE_GROUP_ID, fileArr[0], caption);
        photoMsgIds.push(photoMsg.message_id);
      }
    };

    await sendPhotoField(files.cccd_front, `🪪 CCCD Trước - ${data.fullname || ''}`);
    await sendPhotoField(files.cccd_back, `🪪 CCCD Sau - ${data.fullname || ''}`);
    await sendPhotoField(files.portrait, `👤 Chân Dung - ${data.fullname || ''}`);

    saveReviewData(rootMsgId, {
      sourceMessageId: rootMsgId,
      photoIds: photoMsgIds,
      ip: clientIp
    });

    if (!admin) {
      recordSubmitHit(clientIp);
      recordDuplicateProfile(
        String(data.phone || '').replace(/\D/g, ''),
        String(data.imei || '').replace(/\D/g, '')
      );
    }

    res.json({ success: true, message: 'Gửi hồ sơ thành công!' });
  } catch (error) {
    console.error('Lỗi xử lý gửi form:', error.message);
    res.status(500).json({ success: false, message: error.message });
  }
});

// ==========================================
// API HỖ TRỢ KHÁCH CŨ (TẤT TOÁN / GIA HẠN / THU MUA MÁY)
// ==========================================
app.post('/api/support-request', async (req, res) => {
  try {
    const clientIp = getClientIp(req);
    const admin = getAuthenticatedAdmin(req);

    if (isIpBlocked(clientIp)) {
      return res.status(403).json({
        success: false,
        message: 'Thiết bị của bạn đang bị tạm khóa. Vui lòng gọi trực tiếp hotline CSKH!'
      });
    }

    if (!admin) {
      if (!checkBurstLimit(clientIp)) {
        return res.status(429).json({ success: false, message: 'Thao tác quá nhanh, vui lòng chờ 5 phút!' });
      }
      if (req.body.website_url && String(req.body.website_url).trim() !== '') {
        return res.status(400).json({ success: false, message: 'Yêu cầu không hợp lệ!' });
      }
      const capCheck = verifyCaptcha(req.body.captcha_token, req.body.captcha_answer);
      if (!capCheck.ok) {
        return res.status(400).json({ success: false, code: 'CAPTCHA_INVALID', message: capCheck.message });
      }
      const rateCheck = checkSupportRateLimit(clientIp);
      if (!rateCheck.ok) {
        return res.status(429).json({ success: false, message: rateCheck.message });
      }
    }

    const fullname = (req.body.fullname || '').trim();
    const phone = (req.body.phone || '').replace(/\D/g, '');
    const requestType = (req.body.requestType || '').trim();
    const deviceInfo = (req.body.deviceInfo || '').trim();
    const note = (req.body.note || '').trim();

    if (!fullname || !/^0\d{9}$/.test(phone) || !requestType) {
      return res.status(400).json({
        success: false,
        message: 'Vui lòng nhập đầy đủ Họ tên, SĐT hợp lệ (10 số) và Loại yêu cầu!'
      });
    }

    const supportMessage =
`🆘 YÊU CẦU HỖ TRỢ KHÁCH CŨ (AG STORE)
Nhu cầu : ${requestType}
Tên khách hàng : ${fullname}
SĐT liên hệ : ${phone}
Thiết bị đang vay : ${deviceInfo || 'Không ghi rõ'}
Ghi chú : ${note || 'Không có'}`;

    const sentMsg = await bot.telegram.sendMessage(SOURCE_GROUP_ID, supportMessage);
    const msgId = sentMsg.message_id;

    await bot.telegram.editMessageReplyMarkup(
      SOURCE_GROUP_ID,
      msgId,
      undefined,
      Markup.inlineKeyboard([
        [Markup.button.callback('🚫 Xóa & Chặn IP spam', `btnban_${msgId}`)]
      ]).reply_markup
    ).catch(() => {});

    saveReviewData(msgId, {
      sourceMessageId: msgId,
      photoIds: [],
      ip: clientIp
    });

    if (!admin) {
      recordSupportHit(clientIp);
    }

    res.json({
      success: true,
      message: 'Đã gửi yêu cầu hỗ trợ! Nhân viên sẽ liên hệ lại trong ít phút.'
    });
  } catch (error) {
    console.error('Lỗi gửi yêu cầu hỗ trợ:', error.message);
    res.status(500).json({ success: false, message: 'Không gửi được yêu cầu, vui lòng thử lại!' });
  }
});

// ==========================================
// LỆNH QUẢN LÝ IP CHẶN TRONG NHÓM TELEGRAM
// ==========================================
bot.command('banlist', async (ctx) => {
  if (ctx.chat.id !== SOURCE_GROUP_ID) return;
  const list = getBlockedIps();
  if (list.length === 0) {
    return ctx.reply('✅ Hiện không có IP nào đang bị chặn.').catch(() => {});
  }
  const text = `🚫 Danh sách IP đang bị chặn (${list.length}):\n` +
    list.map((ip, i) => `${i + 1}. ${ip}`).join('\n') +
    '\n\n👉 Gõ `/unban <IP>` để mở khóa.';
  return ctx.reply(text).catch(() => {});
});

bot.command('unban', async (ctx) => {
  if (ctx.chat.id !== SOURCE_GROUP_ID) return;
  const parts = String(ctx.message.text || '').trim().split(/\s+/);
  const ip = parts[1];
  if (!ip) {
    return ctx.reply('Cú pháp: /unban <địa_chỉ_IP>').catch(() => {});
  }
  const ok = unblockIp(ip);
  return ctx.reply(ok ? `✅ Đã mở khóa IP: ${ip}` : `⚠️ Không tìm thấy IP ${ip} trong danh sách chặn.`).catch(() => {});
});

// ==========================================
// XỬ LÝ SỰ KIỆN NÚT BẤM TELEGRAM (CHỐNG TREO & CHỐNG SẬP)
// ==========================================

// Bấm nút ✅ Duyệt hồ sơ
bot.action(/btnapprove_(\d+)/, async (ctx) => {
  const sourceMessageId = Number(ctx.match[1]);
  const reviewData = getReviewData(sourceMessageId);

  await ctx.answerCbQuery('⏳ Đang duyệt và chuyển hồ sơ...').catch(() => {});

  try {
    await bot.telegram.forwardMessage(APPROVED_GROUP_ID, SOURCE_GROUP_ID, sourceMessageId);

    if (reviewData && Array.isArray(reviewData.photoIds)) {
      for (const photoId of reviewData.photoIds) {
        try {
          await bot.telegram.forwardMessage(APPROVED_GROUP_ID, SOURCE_GROUP_ID, photoId);
          await ctx.telegram.deleteMessage(SOURCE_GROUP_ID, photoId).catch(() => {});
        } catch (photoErr) {
          console.error(`Lỗi chuyển ảnh ID ${photoId}:`, photoErr.message);
        }
      }
    }

    await ctx.editMessageText('✅ Đã DUYỆT hồ sơ và chuyển thành công.').catch((e) => {
      console.error('Lỗi sửa tin sau khi duyệt:', e.message);
    });
    deleteReviewData(sourceMessageId);
  } catch (err) {
    console.error('Lỗi duyệt hồ sơ:', err.message);
    await ctx.reply(`⚠️ Không chuyển được hồ sơ #${sourceMessageId}: ${err.message}`).catch(() => {});
  }
});

// Bấm nút ❌ Không duyệt
bot.action(/btnreject_(\d+)/, async (ctx) => {
  const sourceMessageId = Number(ctx.match[1]);
  const reviewData = getReviewData(sourceMessageId);

  await ctx.answerCbQuery('⏳ Đang từ chối hồ sơ...').catch(() => {});

  try {
    if (reviewData && Array.isArray(reviewData.photoIds)) {
      for (const photoId of reviewData.photoIds) {
        await ctx.telegram.deleteMessage(SOURCE_GROUP_ID, photoId).catch(() => {});
      }
    }

    await ctx.editMessageText('❌ Đã KHÔNG DUYỆT (từ chối) hồ sơ.').catch((e) => {
      console.error('Lỗi sửa tin sau khi từ chối:', e.message);
    });
    deleteReviewData(sourceMessageId);
  } catch (err) {
    console.error('Lỗi từ chối:', err.message);
    await ctx.reply(`⚠️ Không từ chối được hồ sơ #${sourceMessageId}: ${err.message}`).catch(() => {});
  }
});

// Bấm nút 🚫 Xóa & Chặn IP spam
bot.action(/btnban_(\d+)/, async (ctx) => {
  const sourceMessageId = Number(ctx.match[1]);
  const reviewData = getReviewData(sourceMessageId);

  await ctx.answerCbQuery('🚫 Đang xóa spam và chặn IP...').catch(() => {});

  try {
    if (reviewData && Array.isArray(reviewData.photoIds)) {
      for (const photoId of reviewData.photoIds) {
        await ctx.telegram.deleteMessage(SOURCE_GROUP_ID, photoId).catch(() => {});
      }
    }

    const ip = reviewData && reviewData.ip ? reviewData.ip : '';
    const banResult = blockIp(ip);

    if (banResult.ok) {
      await ctx.editMessageText(`🚫 Đã xóa hồ sơ spam và CHẶN VĨNH VIỄN IP: ${ip}\n(Gõ /unban ${ip} nếu muốn gỡ)`).catch(() => {});
    } else {
      await ctx.editMessageText('⚠️ Đã xóa ảnh spam nhưng không lấy được IP thật (đang nhận 127.0.0.1). Kiểm tra lại header X-Real-IP trong Nginx!').catch(() => {});
    }
    deleteReviewData(sourceMessageId);
  } catch (err) {
    console.error('Lỗi chặn IP:', err.message);
    await ctx.reply(`⚠️ Lỗi xử lý chặn IP #${sourceMessageId}: ${err.message}`).catch(() => {});
  }
});

// Chức năng sửa text hồ sơ bằng cách Reply tin nhắn của Bot
bot.on('text', async (ctx) => {
  if (ctx.message.chat.id === SOURCE_GROUP_ID && ctx.message.reply_to_message) {
    const repliedMsg = ctx.message.reply_to_message;

    if (repliedMsg.from.id === ctx.botInfo.id && repliedMsg.reply_markup) {
      try {
        await ctx.telegram.editMessageText(
          ctx.message.chat.id,
          repliedMsg.message_id,
          undefined,
          ctx.message.text,
          { reply_markup: repliedMsg.reply_markup }
        );
        await ctx.deleteMessage(ctx.message.message_id).catch(() => {});
      } catch (err) {
        console.error('Lỗi khi cập nhật hồ sơ:', err.message);
      }
    }
  }
});

app.use((err, req, res, next) => {
  if (err) {
    console.error('Lỗi Express/Multer:', err.message);
    return res.status(400).json({ success: false, message: err.message || 'Dữ liệu gửi lên không hợp lệ!' });
  }
  next();
});

function startBot() {
  bot.telegram.deleteWebhook({ drop_pending_updates: false })
    .catch(() => {})
    .finally(() => {
      bot.launch()
        .catch((err) => {
          console.error('Lỗi luồng Bot Telegram:', err.message);
          if (!String(err.message || '').includes('409')) {
            console.log('⏳ Tự kết nối lại Bot sau 5 giây...');
            setTimeout(startBot, 5000);
          }
        });
    });
}

startBot();

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`🚀 Hệ thống Backend AG Store và Bot đang chạy tại: http://localhost:${PORT}`);
});

process.on('unhandledRejection', (reason) => {
  console.error('Unhandled Rejection:', reason && reason.message ? reason.message : reason);
});

process.once('SIGINT', () => bot.stop('SIGINT'));
process.once('SIGTERM', () => bot.stop('SIGTERM'));