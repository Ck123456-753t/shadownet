import mongoose from 'mongoose';

const enrollmentTokenSchema = new mongoose.Schema({
  tokenHash: { type: String, required: true, unique: true, select: false },
  createdBy: { type: mongoose.Schema.Types.ObjectId, ref: 'Administrator', required: true, index: true },
  expiresAt: { type: Date, required: true },
  usedAt: Date,
  revokedAt: Date,
  challenge: { type: String, select: false },
  challengePublicKey: { type: String, select: false },
  challengeDevice: { type: mongoose.Schema.Types.Mixed, select: false },
  challengeExpiresAt: { type: Date, select: false }
}, { timestamps: true, versionKey: false });

enrollmentTokenSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 60 * 60 * 24 * 30 });
export const EnrollmentToken = mongoose.model('EnrollmentToken', enrollmentTokenSchema);