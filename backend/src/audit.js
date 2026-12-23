import { AuditLog } from './models/AuditLog.js';

export async function writeAudit({ administrator, administratorId, administratorEmail, action, result = 'success', targetDeviceId, authorization, details = {} }) {
  return AuditLog.create({
    administratorId: administrator?._id ?? administratorId,
    administratorEmail: administrator?.email ?? administratorEmail ?? 'anonymous',
    targetDeviceId,
    action,
    result,
    authorization,
    details
  });
}