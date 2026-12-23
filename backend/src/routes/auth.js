import { Router } from 'express';
import jwt from 'jsonwebtoken';
import { z } from 'zod';
import { config } from '../config.js';
import { Administrator } from '../models/Administrator.js';
import { writeAudit } from '../audit.js';
import { cookieOptions, requireAdmin } from '../middleware.js';
import { verifyAdminPassword } from '../passwords.js';

const router = Router();
const loginSchema = z.object({ email: z.string().email().max(254), password: z.string().min(1).max(256) });

router.post('/login', async (req, res, next) => {
  try {
    const parsed = loginSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: 'Enter a valid email and password.' });
    const email = parsed.data.email.toLowerCase();
    const administrator = await Administrator.findOne({ email }).select('+passwordHash email role active');
    const passwordOkay = administrator && await verifyAdminPassword(administrator.passwordHash, parsed.data.password);
    if (!administrator?.active || !passwordOkay) {
      await writeAudit({ action: 'admin.login', result: 'failure', authorization: 'password', details: { submittedEmail: email } });
      return res.status(401).json({ error: 'Email or password is incorrect.' });
    }
    administrator.lastLoginAt = new Date();
    await administrator.save();
    await writeAudit({ administrator, action: 'admin.login', authorization: 'password' });
    const token = jwt.sign({ role: administrator.role }, config.JWT_SECRET, {
      subject: administrator.id,
      issuer: config.JWT_ISSUER,
      audience: config.JWT_AUDIENCE,
      expiresIn: '15m'
    });
    res.cookie('shadownet_admin', token, cookieOptions());
    res.json({ administrator: { email: administrator.email, role: administrator.role } });
  } catch (error) { next(error); }
});

router.get('/me', requireAdmin, (req, res) => res.json({ administrator: req.administrator }));
router.post('/logout', requireAdmin, async (req, res, next) => {
  try {
    await writeAudit({ administrator: req.administrator, action: 'admin.logout', authorization: 'authenticated-session' });
    res.clearCookie('shadownet_admin', cookieOptions(false));
    res.status(204).end();
  } catch (error) { next(error); }
});

export default router;