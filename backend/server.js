const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const helmet = require('helmet');
const cors = require('cors');
const multer = require('multer');
const QRCode = require('qrcode');
const Database = require('better-sqlite3');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 4000;
const CANONICAL_DOMAIN = (process.env.CANONICAL_DOMAIN || 'https://linmo-gallery.example').replace(/\/$/, '');
const db = new Database(process.env.DATABASE_PATH || path.join(__dirname, 'gallery.sqlite'));

// Run initial migration if tables do not exist
const migrationSql = fs.readFileSync(
  path.join(__dirname, '../database/migrations/001_init_creator_gallery.sql'),
  'utf8'
);
db.exec(migrationSql);

app.use(helmet({ crossOriginResourcePolicy: { policy: 'same-origin' } }));
app.use(cors({ origin: (process.env.ALLOWED_ORIGINS || '').split(',').filter(Boolean) || true }));
app.use(express.json({ limit: '2mb' }));

// Hotlink / Cross-Site Image Embedding Guard
app.use('/media', (req, res, next) => {
  const referer = req.get('referer') || '';
  const secFetchSite = req.get('sec-fetch-site') || '';
  if (secFetchSite === 'cross-site' || (referer && !referer.startsWith(CANONICAL_DOMAIN) && !referer.includes('localhost'))) {
    return res.status(403).json({ error: 'Direct cross-site image embedding is restricted.' });
  }
  res.setHeader('X-Content-Type-Options', 'nosniff');
  next();
}, express.static(path.join(__dirname, 'uploads')));

// Server-side RBAC Middleware (Never rely solely on frontend UI hiding)
function authenticateRole(req, res, next) {
  const authHeader = req.get('authorization') || '';
  const token = authHeader.replace(/^Bearer\s+/i, '').trim();
  if (token && token === process.env.ADMIN_API_TOKEN) {
    req.user = { id: 1, role: 'admin', label: 'System Admin (ADM-01)' };
  } else if (token && token === process.env.CREATOR_API_TOKEN) {
    req.user = { id: 2, role: 'creator', creatorUid: 'CR-2024-8841', label: 'Lin Mo (CR-2024-8841)' };
  } else {
    req.user = { id: null, role: 'guest', label: 'Guest Visitor' };
  }
  next();
}

function requireRole(...allowedRoles) {
  return (req, res, next) => {
    if (!req.user || !allowedRoles.includes(req.user.role)) {
      return res.status(403).json({
        error: 'Forbidden: insufficient server-side permissions',
        requiredRoles: allowedRoles,
        currentRole: req.user ? req.user.role : 'guest'
      });
    }
    next();
  };
}

function writeAuditLog({ actorId, actorLabel, actionType, targetType, targetUid, detailZh, detailEn, detailVi }) {
  const logUid = 'LOG-' + Date.now();
  db.prepare(`
    INSERT INTO activity_logs (log_uid, actor_id, actor_label, action_type, target_type, target_uid, detail_zh, detail_en, detail_vi)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(logUid, actorId, actorLabel, actionType, targetType, targetUid, detailZh, detailEn, detailVi);
}

app.use(authenticateRole);

// 1. Get Creator Official Profile & Verification Metadata
app.get('/api/creators/:creatorUid', (req, res) => {
  const creator = db.prepare(`
    SELECT creator_uid, display_name, verification_status, account_created_at, verified_at, bio_zh, bio_en, bio_vi, avatar_url
    FROM creators WHERE creator_uid = ?
  `).get(req.params.creatorUid);
  if (!creator) return res.status(404).json({ error: 'Creator not found' });
  res.json(creator);
});

// 2. Admin-Only Verification Grant / Revoke Endpoint (Never auto-verifies)
app.patch('/api/admin/creators/:creatorUid/verification', requireRole('admin'), (req, res) => {
  const { status } = req.body;
  if (!['Verified', 'Unverified'].includes(status)) {
    return res.status(400).json({ error: 'Invalid verification status' });
  }
  const verifiedAt = status === 'Verified' ? new Date().toISOString() : null;
  const info = db.prepare(`
    UPDATE creators SET verification_status = ?, verified_at = ?, verified_by_admin_id = ?
    WHERE creator_uid = ?
  `).run(status, verifiedAt, req.user.id, req.params.creatorUid);

  if (info.changes === 0) return res.status(404).json({ error: 'Creator not found' });

  writeAuditLog({
    actorId: req.user.id,
    actorLabel: req.user.label,
    actionType: 'VERIFICATION_CHANGED',
    targetType: 'creator',
    targetUid: req.params.creatorUid,
    detailZh: `管理员将创作者 ${req.params.creatorUid} 认证状态变更为 ${status}`,
    detailEn: `Admin updated verification status of ${req.params.creatorUid} to ${status}`,
    detailVi: `Admin đã cập nhật trạng thái xác minh của ${req.params.creatorUid} thành ${status}`
  });

  res.json({ creatorUid: req.params.creatorUid, verification_status: status, verified_at: verifiedAt });
});

// 3. Upload Image with Explicit Source Type & SHA-256 Digest Calculation
const upload = multer({ dest: path.join(__dirname, 'uploads/tmp'), limits: { fileSize: 25 * 1024 * 1024 } });

app.post('/api/albums/:slug/images', requireRole('creator', 'admin'), upload.single('photo'), (req, res) => {
  const { source_type, source_detail, copyright_notice } = req.body;
  if (!['Original Upload', 'External Source', 'Reposted'].includes(source_type)) {
    return res.status(400).json({ error: 'Explicit valid source_type is required (Original Upload | External Source | Reposted)' });
  }
  if (!req.file) return res.status(400).json({ error: 'Image file is required' });

  const fileBuffer = fs.readFileSync(req.file.path);
  const sha256Hash = crypto.createHash('sha256').update(fileBuffer).digest('hex');
  const imageUid = 'IMG-' + new Date().getFullYear() + '-' + crypto.randomInt(1000, 9999);
  const finalName = `${imageUid}${path.extname(req.file.originalname) || '.jpg'}`;
  const finalDir = path.join(__dirname, 'uploads');
  fs.mkdirSync(finalDir, { recursive: true });
  fs.renameSync(req.file.path, path.join(finalDir, finalName));

  const album = db.prepare('SELECT id, title_zh, title_en, title_vi FROM albums WHERE slug = ?').get(req.params.slug);
  if (!album) return res.status(404).json({ error: 'Album not found' });

  db.prepare(`
    INSERT INTO album_images (image_uid, album_id, uploader_id, storage_path, sha256_hash, source_type, source_detail, copyright_notice)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `).run(imageUid, album.id, req.user.id, `/media/${finalName}`, sha256Hash, source_type, source_detail || source_type, copyright_notice || '© Lin Mo · CC BY-NC 4.0');

  writeAuditLog({
    actorId: req.user.id,
    actorLabel: req.user.label,
    actionType: 'PHOTO_PUBLISHED',
    targetType: 'image',
    targetUid: imageUid,
    detailZh: `发布影像 ${imageUid}（来源：${source_type}，SHA-256: ${sha256Hash.slice(0, 12)}...）`,
    detailEn: `Published image ${imageUid} (${source_type}, SHA-256: ${sha256Hash.slice(0, 12)}...)`,
    detailVi: `Đăng ảnh ${imageUid} (${source_type}, SHA-256: ${sha256Hash.slice(0, 12)}...)`
  });

  res.status(201).json({ imageUid, sha256Hash, source_type, storage_path: `/media/${finalName}` });
});

// 4. Official Domain-Bound Verification QR Code Endpoint
app.get('/api/qr', async (req, res) => {
  const { scope = 'home', id = '' } = req.query;
  let canonicalUrl = `${CANONICAL_DOMAIN}/`;
  if (scope === 'creator' && id) canonicalUrl = `${CANONICAL_DOMAIN}/creators/${encodeURIComponent(id)}`;
  if (scope === 'album' && id) canonicalUrl = `${CANONICAL_DOMAIN}/albums/${encodeURIComponent(id)}`;

  const svg = await QRCode.toString(canonicalUrl, { type: 'svg', margin: 2, errorCorrectionLevel: 'M' });
  res.json({ canonicalUrl, svg });
});

// 5. Public Read-Only Activity Log Endpoint (No PUT/PATCH/DELETE exposed)
app.get('/api/activity-logs', (req, res) => {
  const logs = db.prepare('SELECT * FROM activity_logs ORDER BY created_at DESC LIMIT 100').all();
  res.json({ logs });
});

// 6. Takedown / Violation Report Submission & Admin Moderation
app.post('/api/reports', (req, res) => {
  const { image_uid, reason, reporter_email, evidence_detail } = req.body;
  if (!image_uid || !reason || !reporter_email || !evidence_detail) {
    return res.status(400).json({ error: 'All report fields are required' });
  }
  const reportUid = 'RPT-' + Date.now();
  db.prepare(`
    INSERT INTO takedown_reports (report_uid, image_uid, reason, reporter_email, evidence_detail)
    VALUES (?, ?, ?, ?, ?)
  `).run(reportUid, image_uid, reason, reporter_email, evidence_detail);
  res.status(201).json({ reportUid, status: 'pending' });
});

app.patch('/api/admin/reports/:reportUid', requireRole('admin'), (req, res) => {
  const { status } = req.body;
  if (!['approved_removed', 'dismissed'].includes(status)) {
    return res.status(400).json({ error: 'Invalid status' });
  }
  const report = db.prepare('SELECT * FROM takedown_reports WHERE report_uid = ?').get(req.params.reportUid);
  if (!report) return res.status(404).json({ error: 'Report not found' });

  db.prepare(`
    UPDATE takedown_reports SET status = ?, reviewed_by_admin_id = ?, reviewed_at = CURRENT_TIMESTAMP
    WHERE report_uid = ?
  `).run(status, req.user.id, req.params.reportUid);

  if (status === 'approved_removed') {
    db.prepare('UPDATE album_images SET is_public = 0 WHERE image_uid = ?').run(report.image_uid);
  }

  writeAuditLog({
    actorId: req.user.id,
    actorLabel: req.user.label,
    actionType: 'REPORT_MODERATED',
    targetType: 'report',
    targetUid: req.params.reportUid,
    detailZh: `管理员审核举报工单 ${req.params.reportUid}，处理状态：${status}`,
    detailEn: `Admin reviewed report ${req.params.reportUid}: ${status}`,
    detailVi: `Admin đã duyệt báo cáo ${req.params.reportUid}: ${status}`
  });

  res.json({ reportUid: req.params.reportUid, status });
});

app.listen(PORT, () => {
  console.log(`Verified Creator Gallery API listening on port ${PORT}`);
});
