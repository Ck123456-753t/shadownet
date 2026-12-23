import mongoose from 'mongoose';

const administratorSchema = new mongoose.Schema({
  email: { type: String, required: true, unique: true, lowercase: true, trim: true },
  passwordHash: { type: String, required: true, select: false },
  role: { type: String, enum: ['owner', 'security-admin', 'support-admin', 'viewer'], default: 'viewer', required: true },
  active: { type: Boolean, default: true, required: true },
  lastLoginAt: Date
}, { timestamps: true, versionKey: false });

export const Administrator = mongoose.model('Administrator', administratorSchema);