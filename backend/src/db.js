import mongoose from 'mongoose';
import { config } from './config.js';
import { Administrator } from './models/Administrator.js';
import { hashAdminPassword } from './passwords.js';

export async function connectDatabase() {
  await mongoose.connect(config.MONGODB_URI, { serverSelectionTimeoutMS: 10_000 });
  await bootstrapAdministrator();
}

async function bootstrapAdministrator() {
  const { BOOTSTRAP_ADMIN_EMAIL: email, BOOTSTRAP_ADMIN_PASSWORD: password } = config;
  if (!email && !password) return;
  if (!email || !password) throw new Error('Set both BOOTSTRAP_ADMIN_EMAIL and BOOTSTRAP_ADMIN_PASSWORD, or leave both blank.');
  const exists = await Administrator.exists({ email: email.toLowerCase() });
  if (exists) {
    console.warn('Bootstrap administrator already exists; bootstrap values were not applied.');
    return;
  }
  if (password.length < 14) throw new Error('BOOTSTRAP_ADMIN_PASSWORD must be at least 14 characters when creating the first administrator.');
  await Administrator.create({
    email: email.toLowerCase(),
    passwordHash: await hashAdminPassword(password),
    role: 'owner'
  });
  console.warn(`Bootstrapped administrator ${email.toLowerCase()}; remove bootstrap credentials from the environment.`);
}