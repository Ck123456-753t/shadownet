import { createServer } from 'node:http';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import helmet from 'helmet';
import cookieParser from 'cookie-parser';
import { rateLimit } from 'express-rate-limit';
import { Server } from 'socket.io';
import jwt from 'jsonwebtoken';
import { config } from './config.js';
import { requireAdmin } from './middleware.js';
import { Administrator } from './models/Administrator.js';
import authRoutes from './routes/auth.js';
import adminRoutes from './routes/admin.js';
import enrollmentRoutes from './routes/enrollment.js';

const here = dirname(fileURLToPath(import.meta.url));
const app = express();
const server = createServer(app);
const io = new Server(server, { serveClient: true, cors: { origin: false } });

app.disable('x-powered-by');
app.set('trust proxy', config.NODE_ENV === 'production' ? 1 : false);
app.use(helmet({ contentSecurityPolicy: { directives: { defaultSrc: ["'self'"], scriptSrc: ["'self'"], styleSrc: ["'self'"], connectSrc: ["'self'", 'ws:', 'wss:'], imgSrc: ["'self'", 'data:'] } } }));
app.use(express.json({ limit: '32kb', type: 'application/json' }));
app.use(cookieParser());
app.use((req, res, next) => { req.io = io; next(); });
app.use('/api/auth/login', rateLimit({ windowMs: 15 * 60_000, limit: 8, standardHeaders: 'draft-7', legacyHeaders: false }));
app.use('/api/enroll', rateLimit({ windowMs: 15 * 60_000, limit: 30, standardHeaders: 'draft-7', legacyHeaders: false }));

app.get('/api/health', (req, res) => res.json({ status: 'ok', service: 'shadownet-api', time: new Date().toISOString() }));
app.get('/api/ready', async (req, res) => {
  const mongoose = await import('mongoose');
  const ready = mongoose.default.connection.readyState === 1;
  res.status(ready ? 200 : 503).json({ status: ready ? 'ready' : 'not-ready', database: ready ? 'connected' : 'disconnected' });
});
app.use('/api/auth', authRoutes);
app.use('/api/admin', adminRoutes);
app.use('/api/enroll', enrollmentRoutes);

const adminDir = resolve(here, '../../admin');
app.use('/assets', express.static(resolve(adminDir, 'assets'), { fallthrough: false, maxAge: config.NODE_ENV === 'production' ? '1h' : 0 }));
app.use('/enroll/:token', (req, res) => res.sendFile(resolve(adminDir, 'enroll.html')));
app.get('*', (req, res, next) => req.path.startsWith('/api/') ? next() : res.sendFile(resolve(adminDir, 'index.html')));

io.use(async (socket, next) => {
  try {
    const cookies = Object.fromEntries((socket.handshake.headers.cookie ?? '').split(';').filter(Boolean).map(value => {
      const [key, ...rest] = value.trim().split('='); return [key, decodeURIComponent(rest.join('='))];
    }));
    const claims = jwt.verify(cookies.shadownet_admin, config.JWT_SECRET, { issuer: config.JWT_ISSUER, audience: config.JWT_AUDIENCE });
    const admin = await Administrator.findById(claims.sub).select('_id active');
    if (!admin?.active) return next(new Error('Unauthorized'));
    socket.data.adminId = admin.id;
    next();
  } catch { next(new Error('Unauthorized')); }
});
io.on('connection', socket => { socket.join(`admin:${socket.data.adminId}`); });

app.use((error, req, res, next) => {
  if (res.headersSent) return next(error);
  if (error?.name === 'ZodError') return res.status(400).json({ error: 'Invalid request.', issues: error.issues.map(({ path, message }) => ({ path, message })) });
  if (error?.name === 'CastError') return res.status(400).json({ error: 'Invalid identifier.' });
  if (error?.code === 11000) return res.status(409).json({ error: 'A record with this unique value already exists.' });
  console.error('Request failed:', error);
  res.status(500).json({ error: 'Internal server error.' });
});

export { app, server, io };