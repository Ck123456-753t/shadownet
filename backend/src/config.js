import 'dotenv/config';
import { z } from 'zod';

const schema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  PORT: z.coerce.number().int().min(1).max(65535).default(3000),
  PUBLIC_BASE_URL: z.string().url().default('https://shadownet-e1ot.onrender.com'),
  MONGODB_URI: z.string().min(1),
  JWT_SECRET: z.string().min(32),
  JWT_ISSUER: z.string().default('shadownet-api'),
  JWT_AUDIENCE: z.string().default('shadownet-admin'),
  COOKIE_SECURE: z.enum(['true', 'false']).default('false'),
  ADMIN_ORGANIZATION: z.string().min(1).default('SHADOWNET'),
  ANDROID_DOWNLOAD_URL: z.string().url().or(z.literal('')).default(''),
  BOOTSTRAP_ADMIN_EMAIL: z.string().email().or(z.literal('')).default(''),
  BOOTSTRAP_ADMIN_PASSWORD: z.string().min(1).or(z.literal('')).default('')
});

const parsed = schema.safeParse(process.env);
if (!parsed.success) {
  console.error('Invalid environment configuration:', parsed.error.flatten().fieldErrors);
  process.exit(1);
}
if (parsed.data.NODE_ENV === 'production' && parsed.data.COOKIE_SECURE !== 'true') {
  console.error('COOKIE_SECURE=true is required in production.');
  process.exit(1);
}

export const config = {
  ...parsed.data,
  COOKIE_SECURE: parsed.data.COOKIE_SECURE === 'true'
};