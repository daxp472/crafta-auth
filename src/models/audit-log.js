// packages/auth/src/models/auditLog.js
const mongoose = require('mongoose');

const auditLogSchema = new mongoose.Schema({
  userId: {
    type: mongoose.Schema.Types.ObjectId,
    ref: 'User',
    required: false // allow anonymous actions (e.g., failed login by unknown user)
  },
  action: {
    type: String,
    required: true,
    enum: [
      'login',
      'logout',
      'password_change',
      'profile_update',
      'role_change',
      '2fa_enabled',
      '2fa_disabled',
      '2fa_verify',
      'register',
      'password_reset_request',
      'password_reset',
      'email_verify',
      'account_locked',
      'refresh_token',
      'backup_codes_generated',
      'social_login',
      // v2.2+ flows
      'account_linked',
      'account_unlinked',
      'user_banned',
      'user_unbanned',
      'user_deleted',
      'email_otp_request',
      'email_otp_verified',
      'passkey_registered',
      'passkey_removed',
      'api_key_created',
      'api_key_revoked',
      'device_code_issued',
      'device_code_approved',
      // v2.7.0
      'refresh_token_replay',
      // v2.8.0
      'organization_created',
      'member_invited',
      'invite_accepted',
      'member_removed',
      'organization_deleted'
    ]
  },
  ipAddress: { type: String, default: '' },
  userAgent: { type: String, default: '' },
  details: { type: mongoose.Schema.Types.Mixed, default: {} },
  status: {
    type: String,
    enum: ['success', 'failure'],
    required: true
  },
  timestamp: {
    type: Date,
    default: Date.now,
    index: true
  }
}, { timestamps: false });

// Index for querying recent logs quickly
auditLogSchema.index({ timestamp: -1 });
auditLogSchema.index({ userId: 1, timestamp: -1 });

module.exports = mongoose.model('AuditLog', auditLogSchema);
