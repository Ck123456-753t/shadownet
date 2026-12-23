import { Router } from 'express';
import { z } from 'zod';
import { randomBytes, createHash } from 'node:crypto';
import { config } from '../config.js';
import { requireAdmin, requireRole } from '../middleware.js';
import { Device } from '../models/Device.js';
import { EnrollmentToken } from '../models/EnrollmentToken.js';
import { AuditLog } from '../models/AuditLog.js';
import { writeAudit } from '../audit.js';
import { PlatformSettings } from '../models/PlatformSettings.js';

const router = Router();
router.use(requireAdmin);
const escapeRegex = value => value.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');

router.get('/overview', async (req, res, next) => {
  try {
    const ownerFilter = { ownerAdmin: req.administrator._id };
    const [totalDevices, authorizedDevices, pendingEnrollments, recentAudit] = await Promise.all([
      Device.countDocuments(ownerFilter),
      Device.countDocuments({ ...ownerFilter, authorizationStatus: 'authorized' }),
      EnrollmentToken.countDocuments({ createdBy: req.administrator._id, usedAt: null, revokedAt: null, expiresAt: { $gt: new Date() } }),
      AuditLog.find({ administratorId: req.administrator._id }).sort({ occurredAt: -1 }).limit(8).select('action result occurredAt administratorEmail')
    ]);
    res.json({ totalDevices, authorizedDevices, onlineDevices: null, activeVpnSessions: null, pendingEnrollments, recentAudit, unavailable: ['online-status', 'vpn', 'dns', 'gateway'] });
  } catch (error) { next(error); }
});

router.get('/devices', async (req, res, next) => {
  try {
    const q = z.string().trim().max(100).optional().parse(req.query.q);
    const filter = { ownerAdmin: req.administrator._id };
    if (q) filter.name = { $regex: escapeRegex(q), $options: 'i' };
    const devices = await Device.find(filter).sort({ createdAt: -1 }).limit(500).select('name model androidVersion authorizationStatus lastSeenAt enrolledAt ownerAdmin');
    res.json({ devices });
  } catch (error) { next(error); }
});

router.post('/devices/:id/revoke', requireRole('owner', 'security-admin'), async (req, res, next) => {
  try {
    const device = await Device.findOneAndUpdate({ _id: req.params.id, ownerAdmin: req.administrator._id }, { $set: { authorizationStatus: 'revoked' } }, { new: true }).select('name authorizationStatus ownerAdmin');
    if (!device) return res.status(404).json({ error: 'Device not found in this account.' });
    await writeAudit({ administrator: req.administrator, action: 'device.revoke', targetDeviceId: device._id, authorization: 'owner-or-security-admin' });
    req.io.to(`admin:${device.ownerAdmin}`).emit('device:updated', { id: device.id, authorizationStatus: device.authorizationStatus });
    res.json({ device });
  } catch (error) { next(error); }
});

router.get('/enrollments', async (req, res, next) => {
  try {
    const enrollments = await EnrollmentToken.find({ createdBy: req.administrator._id }).sort({ createdAt: -1 }).limit(200).select('createdAt expiresAt usedAt revokedAt');
    res.json({ enrollments: enrollments.map(item => ({ id: item.id, createdAt: item.createdAt, expiresAt: item.expiresAt, usedAt: item.usedAt, revokedAt: item.revokedAt, status: item.revokedAt ? 'revoked' : item.usedAt ? 'used' : item.expiresAt <= new Date() ? 'expired' : 'pending' })) });
  } catch (error) { next(error); }
});

router.get('/audit', async (req, res, next) => {
  try {
    const query = z.object({ q: z.string().trim().max(100).optional(), result: z.enum(['success', 'failure']).optional(), limit: z.coerce.number().int().min(1).max(200).default(100) }).parse(req.query);
    const filter = { administratorId: req.administrator._id };
    if (query.result) filter.result = query.result;
    if (query.q) filter.action = { $regex: escapeRegex(query.q), $options: 'i' };
    const records = await AuditLog.find(filter).sort({ occurredAt: -1 }).limit(query.limit).select('administratorEmail targetDeviceId action result authorization details occurredAt');
    res.json({ records });
  } catch (error) { next(error); }
});

router.get('/profile', (req, res) => {
  res.json({ administrator: { id: req.administrator.id, email: req.administrator.email, role: req.administrator.role, active: req.administrator.active }, accountModel: 'administrator-scoped', multiAdministratorManagement: false });
});

router.get('/settings', async (req, res, next) => {
  try {
    let settings = await PlatformSettings.findOne({ ownerAdmin: req.administrator._id }).lean();
    if (!settings) settings = { organizationName: config.ADMIN_ORGANIZATION, dnsHostname: 'dns.shadownet.app', androidDownloadUrl: config.ANDROID_DOWNLOAD_URL, defaultEnrollmentExpiryHours: 24, auditRetentionDays: 365, adminSecurityNotifications: true, persisted: false };
    res.json({ settings: { organizationName: settings.organizationName, dnsHostname: settings.dnsHostname, androidDownloadUrl: settings.androidDownloadUrl, defaultEnrollmentExpiryHours: settings.defaultEnrollmentExpiryHours, auditRetentionDays: settings.auditRetentionDays, adminSecurityNotifications: settings.adminSecurityNotifications, persisted: settings.persisted ?? true }, appliedServices: { enrollmentExpiry: false, dns: false, notifications: false, retention: false } });
  } catch (error) { next(error); }
});

router.put('/settings', requireRole('owner'), async (req, res, next) => {
  try {
    const input = z.object({
      organizationName: z.string().trim().min(1).max(100),
      dnsHostname: z.string().trim().min(1).max(253).regex(/^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)(?:\.(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?))*$/u),
      androidDownloadUrl: z.string().max(2048).refine(value => value === '' || URL.canParse(value) && new URL(value).protocol === 'https:', 'Download URL must be blank or HTTPS.'),
      defaultEnrollmentExpiryHours: z.number().int().min(1).max(168),
      auditRetentionDays: z.number().int().min(30).max(3650),
      adminSecurityNotifications: z.boolean()
    }).parse(req.body);
    const settings = await PlatformSettings.findOneAndUpdate({ ownerAdmin: req.administrator._id }, { $set: input, $setOnInsert: { ownerAdmin: req.administrator._id } }, { upsert: true, new: true, runValidators: true }).lean();
    await writeAudit({ administrator: req.administrator, action: 'settings.update', authorization: 'owner', details: { fields: Object.keys(input) } });
    req.io.to(`admin:${req.administrator.id}`).emit('settings:updated', { updatedAt: settings.updatedAt });
    res.json({ settings: { organizationName: settings.organizationName, dnsHostname: settings.dnsHostname, androidDownloadUrl: settings.androidDownloadUrl, defaultEnrollmentExpiryHours: settings.defaultEnrollmentExpiryHours, auditRetentionDays: settings.auditRetentionDays, adminSecurityNotifications: settings.adminSecurityNotifications, persisted: true }, appliedServices: { enrollmentExpiry: false, dns: false, notifications: false, retention: false } });
  } catch (error) { next(error); }
});

router.post('/enrollments', requireRole('owner', 'security-admin'), async (req, res, next) => {
  try {
    const body = z.object({ expiresInHours: z.number().int().min(1).max(168).optional() }).parse(req.body ?? {});
    const savedSettings = body.expiresInHours ? null : await PlatformSettings.findOne({ ownerAdmin: req.administrator._id }).select('defaultEnrollmentExpiryHours').lean();
    const expiresInHours = body.expiresInHours ?? savedSettings?.defaultEnrollmentExpiryHours ?? 24;
    const token = randomBytes(32).toString('base64url');
    const expiresAt = new Date(Date.now() + expiresInHours * 60 * 60 * 1000);
    await EnrollmentToken.create({ tokenHash: createHash('sha256').update(token).digest('hex'), createdBy: req.administrator._id, expiresAt });
    await writeAudit({ administrator: req.administrator, action: 'enrollment.create', authorization: 'owner-or-security-admin', details: { expiresAt, expiresInHours } });
    const url = `${config.PUBLIC_BASE_URL.replace(/\/$/u, '')}/enroll/${token}`;
    req.io.to(`admin:${req.administrator.id}`).emit('enrollment:created', { expiresAt });
    res.status(201).json({ url, expiresAt });
  } catch (error) { next(error); }
});

router.post('/enrollments/:id/revoke', requireRole('owner', 'security-admin'), async (req, res, next) => {
  try {
    const token = await EnrollmentToken.findOneAndUpdate({ _id: req.params.id, createdBy: req.administrator._id, usedAt: null, revokedAt: null }, { $set: { revokedAt: new Date() } }, { new: true }).select('_id');
    if (!token) return res.status(404).json({ error: 'Pending enrollment invitation not found.' });
    await writeAudit({ administrator: req.administrator, action: 'enrollment.revoke', authorization: 'owner-or-security-admin' });
    req.io.to(`admin:${req.administrator.id}`).emit('enrollment:revoked', { id: token.id });
    res.status(204).end();
  } catch (error) { next(error); }
});

export default router;