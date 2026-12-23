import mongoose from 'mongoose';

const platformSettingsSchema = new mongoose.Schema({
  ownerAdmin: { type: mongoose.Schema.Types.ObjectId, ref: 'Administrator', required: true, unique: true },
  organizationName: { type: String, required: true, default: 'SHADOWNET', maxlength: 100 },
  dnsHostname: { type: String, required: true, default: 'dns.shadownet.app', maxlength: 253 },
  androidDownloadUrl: { type: String, default: '', maxlength: 2048 },
  defaultEnrollmentExpiryHours: { type: Number, min: 1, max: 168, default: 24 },
  auditRetentionDays: { type: Number, min: 30, max: 3650, default: 365 },
  adminSecurityNotifications: { type: Boolean, default: true }
}, { timestamps: true, versionKey: false });

export const PlatformSettings = mongoose.model('PlatformSettings', platformSettingsSchema);