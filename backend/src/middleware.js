import jwt from 'jsonwebtoken';
import { config } from './config.js';
import { Administrator } from './models/Administrator.js';

export async function requireAdmin(req, res, next) {
  try {
    const token = req.cookies?.shadownet_admin;
    if (!token) return res.status(401).json({ error: 'Authentication required.' });
    const claims = jwt.verify(token, config.JWT_SECRET, { issuer: config.JWT_ISSUER, audience: config.JWT_AUDIENCE });
    const administrator = await Administrator.findById(claims.sub).select('_id email role active');
    if (!administrator?.active) return res.status(401).json({ error: 'Administrator session is no longer valid.' });
    req.administrator = administrator;
    next();
  } catch {
    res.clearCookie('shadownet_admin', cookieOptions(false));
    res.status(401).json({ error: 'Session expired or invalid.' });
  }
}

export function requireRole(...roles) {
  return (req, res, next) => roles.includes(req.administrator?.role)
    ? next()
    : res.status(403).json({ error: 'Insufficient administrator role.' });
}

export function cookieOptions(includeLifetime = true) {
  return { httpOnly: true, secure: config.COOKIE_SECURE, sameSite: 'strict', path: '/', ...(includeLifetime ? { maxAge: 15 * 60 * 1000 } : {}) };
}