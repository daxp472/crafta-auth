const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const { authenticator } = require('otplib');
const crypto = require('crypto');
const User = require('../models/user');
const EmailService = require('../utils/email');
const ApiError = require('../utils/api-error');

class AuthService {
  constructor(config) {
    this.config = config;
    this.emailService = new EmailService(config);
  }

  async logAudit(entry) {
    if (!this.config?.auditService) return;
    try {
      await this.config.auditService.logActivity(entry);
    } catch (_err) {
      // Audit failures should not break auth flows.
    }
  }

  /* ---------------------------------------------
        REGISTER USER
  --------------------------------------------- */
  async register(userData) {
    const user = new User({
      ...userData,
      customFields: this.extractCustomFields(userData)
    });

    const verificationToken = this.generateSecureToken();
    user.verificationToken = verificationToken;

    await user.save();

    if (this.config.emailVerification) {
      await this.emailService.sendVerificationEmail(user, verificationToken);
    }

    return user;
  }

  /* ---------------------------------------------
        VERIFY EMAIL
  --------------------------------------------- */
  async verifyEmail(token) {
    if (!token) {
      throw ApiError.badRequest('Verification token is required');
    }

    const user = await User.findOne({ verificationToken: token }).select('+verificationToken');
    if (!user) {
      throw ApiError.badRequest('Invalid or expired verification token');
    }

    user.isVerified = true;
    user.verificationToken = undefined;
    await user.save();

    await this.logAudit({
      userId: user._id,
      action: 'email_verify',
      status: 'success'
    });

    return user;
  }

  /* ---------------------------------------------
        LOGIN USER (WITH ATOMIC LOCKOUT)
  --------------------------------------------- */
  async login(email, password, deviceInfo = {}) {
    const user = await User.findOne({ email });

    if (!user) {
      throw ApiError.invalidCredentials();
    }

    // If locked, do NOT allow login
    const securityAttemptsEnabled = this.config?.features?.securityAttempts !== false;
    if (securityAttemptsEnabled && user.isLocked()) {
      throw ApiError.accountLocked();
    }

    const isValid = await user.comparePassword(password);
    if (!isValid) {
      if (securityAttemptsEnabled) {
        await this.incrementLoginAttempts(user);
      }
      throw ApiError.invalidCredentials();
    }

    // RESET LOCKOUT automatically on correct login
    user.loginAttempts = 0;
    user.lockUntil = undefined;
    await user.save();

    // If 2FA is enabled
    const twoFactorEnabled = this.config?.features?.twoFactor !== false;
    if (twoFactorEnabled && user.twoFactorEnabled) {
      const code = authenticator.generate(user.twoFactorSecret);
      await this.emailService.send2FACode(user, code);
      return { requires2FA: true, userId: user._id };
    }

    // Login alert
    if (this.config.loginAlerts) {
      await this.emailService.sendLoginAlert(user, deviceInfo);
    }

    // Regenerate session ID on login if configured
    await this.regenerateSessionIdOnLogin(user);

    const tokens = await this.generateTokens(user);
    return { ...tokens, user };
  }

  /* ---------------------------------------------
        VERIFY 2FA
  --------------------------------------------- */
  async verify2FA(userId, code) {
    const user = await User.findById(userId).select('+twoFactorSecret');

    if (!user) throw ApiError.notFound('User not found');
    if (!user.twoFactorEnabled)
      throw ApiError.badRequest('2FA is not enabled for this user');

    const ok = authenticator.verify({
      token: code,
      secret: user.twoFactorSecret
    });

    // fallback: backup codes
    if (!ok) {
      const backupOK = await user.verifyBackupCode(code, this.config.mfaService);
      if (!backupOK) throw ApiError.twoFactorFailed();
    }


    const tokens = await this.generateTokens(user);
    return { ...tokens, user };
  }

  /* ---------------------------------------------
        REFRESH TOKEN (SECURE)
        v2.7.0: with features.refreshSecurity enabled, rotated tokens are
        marked revoked instead of deleted so a re-presented (replayed) token
        is detected. A detected replay revokes every refresh token, bumps
        the session version (killing all live JWTs), audits the event, and
        rejects the request with AUTH_REFRESH_REUSED.
  --------------------------------------------- */
  async refreshToken(refreshToken) {
    const refreshSecurity = this.config?.features?.refreshSecurity === true;

    let user;
    let entry;

    if (refreshSecurity) {
      ({ user, entry } = await User.findRefreshTokenEntry(refreshToken));
      if (!user) throw ApiError.invalidToken();

      // Replayed token — it was already rotated (or revoked). Kill the family.
      if (entry && entry.revoked) {
        await this.handleRefreshTokenReplay(user, entry);
        throw ApiError.refreshTokenReused();
      }
    } else {
      user = await User.findByRefreshToken(refreshToken);
      if (!user) throw ApiError.invalidToken();
    }

    // Refresh token rotation (best practice). When refreshSecurity is on,
    // keep the old entry around (marked revoked) for replay detection.
    user.revokeRefreshToken(refreshToken, refreshSecurity);
    await user.save();

    const tokens = await this.generateTokens(user);
    await this.logAudit({
      userId: user._id,
      action: 'refresh_token',
      status: 'success'
    });
    return { ...tokens, user };
  }

  /**
   * v2.7.0 — replay response: revoke the entire refresh-token family and
   * bump the session version so every live JWT for this user is invalidated.
   * Fires an audit entry and a webhook so operators can react.
   */
  async handleRefreshTokenReplay(user, entry) {
    user.revokeAllRefreshTokens();
    if (this.config.sessionService) {
      await this.config.sessionService.bumpSessionVersion(user);
    } else {
      user.sessionVersion = (user.sessionVersion || 0) + 1;
      await user.save();
    }

    await this.logAudit({
      userId: user._id,
      action: 'refresh_token_replay',
      status: 'failure',
      details: {
        tokenPrefix: entry?.token ? entry.token.slice(0, 8) : undefined,
        reason: 'rotated_refresh_token_replayed'
      }
    });

    if (this.config.webhookService) {
      try {
        await this.config.webhookService.emit('user.refresh_token_replay', {
          userId: user._id
        });
      } catch (_err) {
        // webhook failures never block security responses
      }
    }
  }

  /* ---------------------------------------------
        FORGOT PASSWORD
  --------------------------------------------- */
  async forgotPassword(email) {
    const user = await User.findOne({ email });

    if (!user) {
      // DO NOT reveal user existence
      return;
    }

    const token = this.generateSecureToken();
    user.passwordResetToken = token;
    user.passwordResetExpires = Date.now() + 60 * 60 * 1000; // 1h

    await user.save();
    await this.emailService.sendPasswordResetEmail(user, token);

    return true;
  }

  /* ---------------------------------------------
        RESET PASSWORD
  --------------------------------------------- */
  async resetPassword(token, newPassword) {
    const user = await User.findOne({
      passwordResetToken: token,
      passwordResetExpires: { $gt: Date.now() }
    });

    if (!user) throw ApiError.badRequest('Invalid or expired reset token');

    // check password history (sequential, short-circuits on first match)
    for (const old of (user.passwordHistory || [])) {
      if (await bcrypt.compare(newPassword, old.hash)) {
        throw ApiError.passwordReuse('Cannot reuse previous passwords');
      }
    }

    const previousPasswordHash = user.password;
    user.password = newPassword;

    await user.recordPasswordHistory(previousPasswordHash);
    user.revokeAllRefreshTokens(); // session invalidate
    user.passwordResetToken = undefined;
    user.passwordResetExpires = undefined;
    await this.logAudit({
      userId: user._id,
      action: 'password_reset',
      status: 'success'
    });

    await user.save();
    return user;
  }

  /* ---------------------------------------------
        GENERATE BACKUP CODES
  --------------------------------------------- */
  async generateBackupCodes(userId, mfaService) {
    const user = await User.findById(userId);
    if (!user) throw ApiError.notFound();

    const codes = mfaService.generateBackupCodes();

    await user.setBackupCodes(codes.map(c => ({ hash: c.hash })));
    await user.save();

    await this.logAudit({
      userId,
      action: 'backup_codes_generated',
      status: 'success'
    });

    return codes.map(c => c.raw); // show only once
  }



  /* ---------------------------------------------
        UPDATE PROFILE (SAFE)
  --------------------------------------------- */
  async updateProfile(userId, updates) {
    const user = await User.findById(userId);
    if (!user) throw ApiError.notFound();

    await user.safeUpdate(updates);
    await this.logAudit({
      userId: user._id,
      action: 'profile_update',
      status: 'success'
    });

    return user;
  }

  /* ---------------------------------------------
        GENERATE ACCESS + REFRESH TOKEN (ROTATION)
  --------------------------------------------- */
  async generateTokens(user) {
    const accessToken = jwt.sign(
      {
        id: user._id,
        email: user.email,
        role: user.role,
        sessionVersion: user.sessionVersion || 0
      },
      this.config.env.JWT_SECRET,
      { expiresIn: this.config.accessTokenExpiry || '1h' }
    );

    const refreshToken = this.generateSecureToken();
    const expiresAt =
      Date.now() +
      (this.config.refreshTokenDays || 7) * 24 * 60 * 60 * 1000;

    user.addRefreshToken(refreshToken, expiresAt);
    await user.save();

    // prune expired refresh tokens in background
    await user.pruneExpiredRefreshTokens();

    return { accessToken, refreshToken };
  }

  /* ---------------------------------------------
        SECURE RANDOM TOKEN
  --------------------------------------------- */
  generateSecureToken() {
    return crypto.randomBytes(32).toString('hex');
  }

  /* ---------------------------------------------
        ATOMIC LOGIN ATTEMPT INCREMENT
  --------------------------------------------- */
  async incrementLoginAttempts(user) {
    if (this.config?.features?.securityAttempts === false) {
      return;
    }

    const MAX = this.config.maxLoginAttempts || 5;
    const now = Date.now();
    const lockUntil = now + 60 * 60 * 1000;

    // Perform atomic increment in DB to prevent concurrent race conditions
    const updatedUser = await User.findOneAndUpdate(
      { _id: user._id },
      { $inc: { loginAttempts: 1 } },
      { new: true }
    );

    if (updatedUser && updatedUser.loginAttempts >= MAX) {
      updatedUser.lockUntil = lockUntil;
      await updatedUser.save();
      await this.emailService.sendAccountLockEmail(updatedUser);
      await this.logAudit({
        userId: updatedUser._id,
        action: 'account_locked',
        status: 'success'
      });
    }

    // Sync local user instance state
    user.loginAttempts = updatedUser ? updatedUser.loginAttempts : (user.loginAttempts + 1);
    if (user.loginAttempts >= MAX) {
      user.lockUntil = lockUntil;
    }
  }

  /* ---------------------------------------------
        LOGOUT
  --------------------------------------------- */
  async logout(userId, sessionId, refreshToken = null) {
    const user = await User.findById(userId);
    if (!user) throw ApiError.notFound();

    await user.revokeSession(sessionId);
    // Also revoke the refresh token so it cannot be reused
    if (refreshToken) {
      await user.revokeRefreshToken(refreshToken);
    }
    await user.save();

    await this.logAudit({
      userId,
      action: 'logout',
      status: 'success'
    });

    return true;
  }

  async handleSocialLogin(provider, profile) {
    if (!profile) {
      throw ApiError.badRequest('Social profile is required');
    }

    const primaryEmail = profile.emails?.[0]?.value;
    if (!primaryEmail) {
      throw ApiError.badRequest('Social provider did not return an email');
    }

    let user = await User.findOne({ email: primaryEmail });

    if (!user) {
      user = new User({
        email: primaryEmail,
        password: this.generateSecureToken(),
        isVerified: true,
        customFields: {
          socialProvider: provider,
          socialId: profile.id,
          name: profile.displayName
        }
      });
      await user.save();
    } else {
      user.customFields = {
        ...(user.customFields || {}),
        socialProvider: provider,
        socialId: profile.id
      };
      if (profile.displayName) {
        user.customFields.name = profile.displayName;
      }
      await user.save();
    }

    return user;
  }

  /* ---------------------------------------------
        REGENERATE SESSION ID ON LOGIN
  --------------------------------------------- */
  async regenerateSessionIdOnLogin(user) {
    // Opt-in only — bumping sessionVersion on every login invalidates all
    // existing sessions, which breaks normal multi-session usage.
    if (this.config?.session?.regenerateSessionIdOnLogin === true) {
      user.sessionVersion = (user.sessionVersion || 0) + 1;
      await user.save();
    }
  }



  /* ---------------------------------------------
        CUSTOM FIELD EXTRACTION
  --------------------------------------------- */
  extractCustomFields(data) {
    const reserved = ['email', 'password', 'role'];
    const fields = {};

    for (const key of Object.keys(data)) {
      if (!reserved.includes(key)) {
        fields[key] = data[key];
      }
    }

    return fields;
  }

  /* ---------------------------------------------
        SOCIAL ACCOUNT LINKING
  --------------------------------------------- */
  async linkSocialAccount(userId, provider, providerId) {
    const user = await User.findById(userId);
    if (!user) throw ApiError.notFound('User not found');

    // Check if already linked
    const existing = user.linkedAccounts?.find(
      a => a.provider === provider && a.providerId === providerId
    );
    if (existing) {
      return { alreadyLinked: true, account: existing, user };
    }

    await user.linkSocialAccount(provider, providerId, user.email);
    await user.save();

    await this.logAudit({
      userId: user._id,
      action: 'account_linked',
      status: 'success',
      details: { provider }
    });

    return { linked: true, user };
  }

  async unlinkSocialAccount(userId, provider) {
    const user = await User.findById(userId);
    if (!user) throw ApiError.notFound('User not found');

    const linkedBefore = user.linkedAccounts?.some(a => a.provider === provider);

    await user.unlinkSocialAccount(provider);
    await user.save();

    await this.logAudit({
      userId: user._id,
      action: 'account_unlinked',
      status: 'success',
      details: { provider }
    });

    return { unlinked: true, user };
  }

  /* ---------------------------------------------
        EMAIL OTP LOGIN (PASSWORDLESS)
  --------------------------------------------- */
  async requestEmailOtp(email, deviceInfo = {}) {
    const user = await User.findOne({ email });
    if (!user) {
      // Do NOT reveal account existence
      return { sent: true };
    }

    if (user.isBanned) {
      throw ApiError.forbidden('Account is banned');
    }

    const otp = this.config.otpService.generateCode();
    await user.setEmailOtp(otp.hash, this.config.otpService.ttlMs);

    await this.emailService.sendEmailOtp(user, otp.code);
    await this.logAudit({
      userId: user._id,
      action: 'email_otp_request',
      status: 'success',
      details: { ip: deviceInfo.ip, userAgent: deviceInfo.userAgent }
    });

    return { sent: true };
  }

  async verifyEmailOtp(email, code, deviceInfo = {}) {
    const user = await User.findOne({ email });
    if (!user) throw ApiError.invalidCredentials('Invalid or expired code');

    if (user.isBanned) {
      throw ApiError.forbidden('Account is banned');
    }

    const ok = await user.verifyEmailOtp(code, this.config.otpService);
    if (!ok) throw ApiError.invalidCredentials('Invalid or expired code');

    // Successful OTP login — regenerate session id, create session, issue tokens
    await this.regenerateSessionIdOnLogin(user);
    const session = await this.config.sessionService.createSession(user, deviceInfo);
    if (session) {
      await this.config.sessionService.touchSession(user, session.sessionId);
    }

    const tokens = await this.generateTokens(user);
    await this.logAudit({
      userId: user._id,
      action: 'login',
      status: 'success',
      details: { method: 'email_otp' }
    });

    return { ...tokens, user, method: 'email_otp' };
  }

  /* ---------------------------------------------
        ADMIN USER MANAGEMENT
  --------------------------------------------- */
  async listUsers({ page = 1, limit = 50, search = '', role } = {}) {
    const query = {};
    if (search) {
      query.$or = [
        { email: { $regex: search, $options: 'i' } },
        { 'customFields.name': { $regex: search, $options: 'i' } }
      ];
    }
    if (role) query.role = role;

    const skip = (page - 1) * limit;
    const [users, total] = await Promise.all([
      User.find(query)
        .select('-password -passwordHistory -refreshTokens -emailOtpHash -emailOtpExpires')
        .sort({ createdAt: -1 })
        .skip(skip)
        .limit(limit),
      User.countDocuments(query)
    ]);

    return {
      users,
      total,
      page,
      pages: Math.ceil(total / limit)
    };
  }

  async banUser(userId, reason = '') {
    const user = await User.findById(userId);
    if (!user) throw ApiError.notFound('User not found');
    if (user.role === 'admin') throw ApiError.forbidden('Cannot ban an admin');

    await user.ban(reason);
    // Revoke every active API key so a banned account can't call the API
    if (this.config.apiKeyService) {
      await this.config.apiKeyService.revokeAllForUser(user._id);
    }
    await this.logAudit({
      userId: user._id,
      action: 'user_banned',
      status: 'success',
      details: { reason }
    });

    return user;
  }

  async unbanUser(userId) {
    const user = await User.findById(userId);
    if (!user) throw ApiError.notFound('User not found');

    await user.unban();
    await this.logAudit({
      userId: user._id,
      action: 'user_unbanned',
      status: 'success'
    });

    return user;
  }

  async setUserRole(userId, role) {
    const allowed = ['user', 'admin', 'moderator'];
    if (!allowed.includes(role)) {
      throw ApiError.validation('Invalid role');
    }

    const user = await User.findById(userId);
    if (!user) throw ApiError.notFound('User not found');

    user.role = role;
    // Role change should invalidate existing sessions
    user.sessionVersion = (user.sessionVersion || 0) + 1;
    await user.save();

    await this.logAudit({
      userId: user._id,
      action: 'role_changed',
      status: 'success',
      details: { role }
    });

    return user;
  }

  async deleteUser(userId) {
    const user = await User.findById(userId);
    if (!user) throw ApiError.notFound('User not found');
    if (user.role === 'admin') throw ApiError.forbidden('Cannot delete an admin');

    await user.deleteOne();
    await this.logAudit({
      userId,
      action: 'user_deleted',
      status: 'success'
    });

    return { deleted: true };
  }

  /* ---------------------------------------------
        PASSKEYS (WEBAUTHN / FIDO2)
  --------------------------------------------- */
  async beginPasskeyRegistration(userId, displayName) {
    const user = await User.findById(userId);
    if (!user) throw ApiError.notFound('User not found');

    const { options, challenge } = await this.config.passkeyService.beginRegistration(user, displayName);
    return { options, challenge };
  }

  async completePasskeyRegistration(userId, response, displayName) {
    const user = await User.findById(userId);
    if (!user) throw ApiError.notFound('User not found');

    const credential = await this.config.passkeyService.completeRegistration(user, response, displayName);
    await this.logAudit({
      userId,
      action: 'passkey_registered',
      status: 'success',
      details: { name: credential.name }
    });

    return { registered: true, credential };
  }

  async beginPasskeyLogin(email, deviceInfo = {}) {
    const user = await User.findOne({ email });
    if (!user) throw ApiError.badRequest('No passkeys registered');
    if (user.isBanned) throw ApiError.forbidden('Account is banned');
    if (!(user.passkeys || []).length) {
      throw ApiError.badRequest('No passkeys registered for this user');
    }

    const { options, challenge } = await this.config.passkeyService.beginAuthentication(user);
    return { options, challenge };
  }

  async verifyPasskeyLogin(email, response, deviceInfo = {}) {
    const user = await User.findOne({ email });
    if (!user) throw ApiError.badRequest('No passkeys registered');
    if (user.isBanned) throw ApiError.forbidden('Account is banned');

    await this.config.passkeyService.completeAuthentication(user, response);

    await this.regenerateSessionIdOnLogin(user);
    const session = await this.config.sessionService.createSession(user, deviceInfo);
    if (session) {
      await this.config.sessionService.touchSession(user, session.sessionId);
    }

    const tokens = await this.generateTokens(user);
    await this.logAudit({
      userId: user._id,
      action: 'login',
      status: 'success',
      details: { method: 'passkey' }
    });

    return { ...tokens, user, method: 'passkey' };
  }

  async removePasskey(userId, credentialId) {
    const user = await User.findById(userId);
    if (!user) throw ApiError.notFound('User not found');

    const remaining = await this.config.passkeyService.removePasskey(user, credentialId);
    await this.logAudit({
      userId,
      action: 'passkey_removed',
      status: 'success',
      details: { credentialId }
    });

    return { remaining };
  }

  /* ---------------------------------------------
        API KEY MANAGEMENT (v2.6.0)
  --------------------------------------------- */
  async createApiKey(userId, { name, scopes, expiresAt } = {}) {
    const user = await User.findById(userId);
    if (!user) throw ApiError.notFound('User not found');
    if (user.isBanned) throw ApiError.forbidden('Account is banned');

    const { apiKey, rawKey } = await this.config.apiKeyService.create(user._id, {
      name, scopes, expiresAt
    });
    await this.logAudit({
      userId,
      action: 'api_key_created',
      status: 'success',
      details: { name: apiKey.name, prefix: apiKey.prefix, scopes: apiKey.scopes }
    });

    return { ...apiKey, rawKey };
  }

  async listApiKeys(userId) {
    const user = await User.findById(userId);
    if (!user) throw ApiError.notFound('User not found');
    return this.config.apiKeyService.list(userId);
  }

  async revokeApiKey(userId, keyId, reason) {
    const user = await User.findById(userId);
    if (!user) throw ApiError.notFound('User not found');

    const revoked = await this.config.apiKeyService.revoke(userId, keyId, reason);
    if (!revoked) throw ApiError.notFound('API key not found');
    await this.logAudit({
      userId,
      action: 'api_key_revoked',
      status: 'success',
      details: { keyId, reason: revoked.revokedAt ? (reason || 'user') : undefined }
    });

    return { revoked: true, key: revoked };
  }

  /* ---------------------------------------------
        MULTI-TENANT ORGANIZATIONS & TEAMS (v2.8.0)
  --------------------------------------------- */
  async createOrganization(userId, { name, slug } = {}) {
    const user = await User.findById(userId);
    if (!user) throw ApiError.notFound('User not found');
    if (user.isBanned) throw ApiError.forbidden('Account is banned');

    const result = await this.config.organizationService.create(user._id, { name, slug });
    await this.logAudit({
      userId,
      action: 'organization_created',
      status: 'success',
      details: { slug: result.organization.slug }
    });
    return result;
  }

  async listOrganizations(userId) {
    const user = await User.findById(userId);
    if (!user) throw ApiError.notFound('User not found');
    return this.config.organizationService.listForUser(user._id);
  }

  async getOrganizationMembership(orgId, userId) {
    const user = await User.findById(userId);
    if (!user) throw ApiError.notFound('User not found');
    return this.config.organizationService.getMembership(orgId, user._id);
  }

  async inviteOrganizationMember(orgId, actorId, { email, role } = {}) {
    const user = await User.findById(actorId);
    if (!user) throw ApiError.notFound('User not found');

    const result = await this.config.organizationService.inviteMember(orgId, user._id, { email, role });
    await this.logAudit({
      userId: user._id,
      action: 'member_invited',
      status: 'success',
      details: { orgId, email: result.invite.email, role: result.invite.role }
    });
    return result;
  }

  async acceptOrganizationInvite(token, userId) {
    const user = await User.findById(userId);
    if (!user) throw ApiError.notFound('User not found');
    if (user.isBanned) throw ApiError.forbidden('Account is banned');

    const result = await this.config.organizationService.acceptInvite(token, user);
    await this.logAudit({
      userId: user._id,
      action: 'invite_accepted',
      status: 'success',
      details: { orgId: result.organization.id, role: result.membership.role }
    });
    return result;
  }

  async removeOrganizationMember(orgId, actorId, memberId) {
    const user = await User.findById(actorId);
    if (!user) throw ApiError.notFound('User not found');

    const result = await this.config.organizationService.removeMember(orgId, user._id, memberId);
    await this.logAudit({
      userId: user._id,
      action: 'member_removed',
      status: 'success',
      details: { orgId, memberId: result.userId }
    });
    return { removed: true, member: result };
  }

  async checkOrganizationPermission(orgId, userId, permission) {
    const user = await User.findById(userId);
    if (!user) throw ApiError.notFound('User not found');
    return this.config.organizationService.checkPermission(orgId, user._id, permission);
  }

  async deleteOrganization(orgId, actorId) {
    const user = await User.findById(actorId);
    if (!user) throw ApiError.notFound('User not found');

    const result = await this.config.organizationService.deleteOrganization(orgId, user._id);
    await this.logAudit({
      userId: user._id,
      action: 'organization_deleted',
      status: 'success',
      details: { orgId, slug: result.organization.slug, memberCount: result.organization.memberCount }
    });
    return result;
  }

  /* ---------------------------------------------
        OAUTH DEVICE GRANT (RFC 8628) — v2.6.0
  --------------------------------------------- */

  /**
   * Device requests a code. Returns the device_code (secret) plus the
   * user_code the human types at the verification URI.
   */
  async deviceAuthorize({ deviceId, clientIp } = {}) {
    const grant = await this.config.deviceAuthService.createGrant({
      deviceId, clientIp
    });
    await this.logAudit({
      action: 'device_code_issued',
      status: 'success',
      details: { deviceId: deviceId || null, userCode: grant.user_code }
    });
    return grant;
  }

  /**
   * Logged-in user approves a user_code (typed at /auth/device/verify).
   * The device then polls /auth/device/token with its device_code.
   */
  async deviceApprove(userId, userCode, deviceId) {
    const user = await User.findById(userId);
    if (!user) throw ApiError.notFound('User not found');
    if (user.isBanned) throw ApiError.forbidden('Account is banned');

    const approval = await this.config.deviceAuthService.approve(userCode, user, deviceId);
    await this.logAudit({
      userId,
      action: 'device_code_approved',
      status: 'success',
      details: { userCode: approval.userCode, deviceId: deviceId || null }
    });
    return { approved: true, userCode: approval.userCode };
  }

  /**
   * Device polls with its device_code. Either:
   *   { status: 'pending' | 'slow_down' }
   *   { status: 'authorized', user, tokens }  — tokens issued exactly once
   */
  async deviceToken(deviceCode, deviceInfo = {}) {
    const result = await this.config.deviceAuthService.poll(deviceCode);

    if (result.status === 'pending' || result.status === 'slow_down') {
      return { status: result.status, interval: result.interval };
    }

    // authorized — mint tokens once, then mark verified (single-use)
    const user = await User.findById(result.user);
    if (!user || user.isBanned) {
      await this.config.deviceAuthService.markVerified(deviceCode);
      throw ApiError.unauthorized('Device code owner is not available');
    }

    await this.regenerateSessionIdOnLogin(user);
    const session = await this.config.sessionService.createSession(user, deviceInfo);
    if (session) await this.config.sessionService.touchSession(user, session.sessionId);

    const tokens = await this.generateTokens(user);
    await this.config.deviceAuthService.markVerified(deviceCode);
    await this.logAudit({
      userId: user._id,
      action: 'login',
      status: 'success',
      details: { method: 'device_grant', deviceId: deviceInfo.deviceId || null }
    });

    return { status: 'authorized', user, ...tokens };
  }
}

module.exports = AuthService;
