import argon2 from 'argon2';

export function hashAdminPassword(password) {
  return argon2.hash(password, { type: argon2.argon2id });
}

export async function verifyAdminPassword(passwordHash, password) {
  try {
    return await argon2.verify(passwordHash, password);
  } catch {
    return false;
  }
}