import mongoose from 'mongoose';

const deviceSchema = new mongoose.Schema({
  ownerAdmin: { type: mongoose.Schema.Types.ObjectId, ref: 'Administrator', required: true, index: true },
  name: { type: String, required: true, maxlength: 80 },
  model: { type: String, maxlength: 120, default: 'Unknown' },
  androidVersion: { type: String, maxlength: 40, default: 'Unknown' },
  publicKey: { type: String, required: true, unique: true, select: false },
  authorizationStatus: { type: String, enum: ['authorized', 'revoked'], default: 'authorized', index: true },
  lastSeenAt: Date,
  enrolledAt: { type: Date, default: Date.now }
}, { timestamps: true, versionKey: false });

deviceSchema.index({ ownerAdmin: 1, createdAt: -1 });
export const Device = mongoose.model('Device', deviceSchema);