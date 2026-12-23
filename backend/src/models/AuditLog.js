import mongoose from 'mongoose';

const auditLogSchema = new mongoose.Schema({
  administratorId: { type: mongoose.Schema.Types.ObjectId, ref: 'Administrator', index: true },
  administratorEmail: { type: String, required: true },
  targetDeviceId: { type: mongoose.Schema.Types.ObjectId, ref: 'Device' },
  action: { type: String, required: true, maxlength: 100 },
  result: { type: String, enum: ['success', 'failure'], required: true },
  authorization: { type: String, required: true, maxlength: 100 },
  details: { type: mongoose.Schema.Types.Mixed, default: {} },
  occurredAt: { type: Date, default: Date.now }
}, { versionKey: false });

auditLogSchema.index({ occurredAt: 1 }, { expireAfterSeconds: 60 * 60 * 24 * 365 });
export const AuditLog = mongoose.model('AuditLog', auditLogSchema);