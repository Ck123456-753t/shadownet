import { Router } from 'express';
import { createHash, randomBytes, createPublicKey, verify } from 'node:crypto';
import { z } from 'zod';
import { config } from '../config.js';
import { EnrollmentToken } from '../models/EnrollmentToken.js';
import { Device } from '../models/Device.js';
import { writeAudit } from '../audit.js';

const router = Router();
const tokenHash = token => createHash('sha256').update(token).digest('hex');

router.get('/:token', async (req, res, next) => {
  try {
    const token = await EnrollmentToken.findOne({ tokenHash: tokenHash(req.params.token), revokedAt: null, usedAt: null, expiresAt: { $gt: new Date() } }).select('createdBy expiresAt').populate('createdBy', 'email');
    if (!token) return res.status(410).json({ error: 'This invitation is expired, revoked, or already used.' });
    res.json({ organization: config.ADMIN_ORGANIZATION, requestedBy: token.createdBy.email, expiresAt: token.expiresAt, androidDownloadUrl: config.ANDROID_DOWNLOAD_URL || null, instructions: ['Install the SHADOWNET Android application from the organization-provided trusted source.', 'Open this invitation from the installed application.', 'Review the requested permissions and approve enrollment.', 'The app generates a device key; its private key must remain on the device.'] });
  } catch (error) { next(error); }
});

router.post('/:token/challenge', async (req, res, next) => {
  try {
    const input = z.object({ publicKey: z.string().min(80).max(4096), name: z.string().trim().min(1).max(80), model: z.string().trim().max(120).optional(), androidVersion: z.string().trim().max(40).optional() }).parse(req.body);
    const publicKey = createPublicKey(input.publicKey);
    if (publicKey.asymmetricKeyType !== 'ec' && publicKey.asymmetricKeyType !== 'ed25519') return res.status(400).json({ error: 'Device identity key type is not supported.' });
    const challenge = randomBytes(32).toString('base64url');
    const token = await EnrollmentToken.findOneAndUpdate({ tokenHash: tokenHash(req.params.token), revokedAt: null, usedAt: null, expiresAt: { $gt: new Date() } }, { $set: { challenge, challengePublicKey: input.publicKey, challengeDevice: { name: input.name, model: input.model ?? 'Unknown', androidVersion: input.androidVersion ?? 'Unknown' }, challengeExpiresAt: new Date(Date.now() + 5 * 60_000) } }, { new: true }).select('_id');
    if (!token) return res.status(410).json({ error: 'This invitation is expired, revoked, or already used.' });
    res.json({ challenge, expiresInSeconds: 300, signingInstructions: 'Sign the UTF-8 challenge string using the enrolled device private key; send the base64 signature to the complete endpoint.' });
  } catch (error) { next(error); }
});

router.post('/:token/complete', async (req, res, next) => {
  try {
    const { signature } = z.object({ signature: z.string().min(40).max(1024) }).parse(req.body);
    const token = await EnrollmentToken.findOne({ tokenHash: tokenHash(req.params.token), revokedAt: null, usedAt: null, expiresAt: { $gt: new Date() }, challenge: { $exists: true }, challengeExpiresAt: { $gt: new Date() } }).select('+challenge +challengePublicKey +challengeDevice');
    if (!token) return res.status(410).json({ error: 'Invitation or device challenge is expired, revoked, or already used.' });
    const deviceKey = createPublicKey(token.challengePublicKey);
    const algorithm = deviceKey.asymmetricKeyType === 'ed25519' ? null : 'sha256';
    const ownsKey = verify(algorithm, Buffer.from(token.challenge), deviceKey, Buffer.from(signature, 'base64'));
    if (!ownsKey) return res.status(401).json({ error: 'Device identity proof failed.' });
    const consumed = await EnrollmentToken.findOneAndUpdate({ _id: token._id, usedAt: null, revokedAt: null, expiresAt: { $gt: new Date() }, challengeExpiresAt: { $gt: new Date() } }, { $set: { usedAt: new Date() }, $unset: { challenge: 1, challengePublicKey: 1, challengeDevice: 1, challengeExpiresAt: 1 } }, { new: false }).select('createdBy').populate('createdBy', 'email');
    if (!consumed) return res.status(409).json({ error: 'Invitation was already consumed.' });
    const invitedBy = consumed.createdBy;
    const device = await Device.create({ ownerAdmin: invitedBy._id, publicKey: token.challengePublicKey, ...token.challengeDevice });
    await writeAudit({ administratorId: invitedBy._id, administratorEmail: invitedBy.email, action: 'device.enroll', authorization: 'single-use-invitation+device-key-proof', targetDeviceId: device._id, result: 'success' });
    req.io.to(`admin:${invitedBy.id}`).emit('device:enrolled', { id: device.id, name: device.name });
    res.status(201).json({ deviceId: device.id, authorizationStatus: device.authorizationStatus });
  } catch (error) {
    if (error?.code === 11000) return res.status(409).json({ error: 'This device identity is already registered.' });
    next(error);
  }
});

export default router;