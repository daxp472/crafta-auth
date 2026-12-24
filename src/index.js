const passport = require('passport');
const cookieParser = require('cookie-parser');
const csrf = require('csurf');
const crypto = require('crypto');
const helmet = require("helmet");
const mongoose = require("mongoose");
const jwt = require('jsonwebtoken');

const GoogleStrategy = require('passport-google-oauth20').Strategy;
const FacebookStrategy = require('passport-facebook').Strategy;
const GitHubStrategy = require('passport-github2').Strategy;
const AuthService = require('./services/auth.service');
const RoleService = require('./services/role.service');
const AuditService = require('./services/audit.service');
const SessionService = require('./services/session.service');
const WebhookService = require('./services/webhook.service');
const PasswordlessService = require('./services/passwordless.service');
const OTPService = require('./services/otp.service');
const PasskeyService = require('./services/passkey.service');
const ApiKeyService = require('./services/api-key.service');
const DeviceAuthService = require('./services/device-auth.service');
const OrganizationService = require('./services/organization.service');
const MFAService = require('./utils/mfa');
const PasswordPolicy = require('./utils/password-policy');
const createAuthMiddleware = require('./middlewares/auth.middleware');
const corsMiddleware = require('./middlewares/cors.middleware');
const validators = require('./middlewares/validation.middleware');
const { createLogger } = require('./utils/logger');
const ApiError = require('./utils/api-error');
const { getPasswordStrength } = require('./utils/password-strength');
const { runAdaptiveTests, inferFeatureFlags, testCatalog } = require('./testing/adaptive-runner');


const defaultConfig = {
  strategy: 'jwt',
  fields: ['email', 'password'],
  routes: {
    register: '/register',
    login: '/login',
    verify: '/verify',
    forgotPassword: '/forgot-password',
    resetPassword: '/reset-password',
    refreshToken: '/refresh-token',
    profile: '/profile',
    twoFactor: '/2fa',
    roles: '/roles',
    permissions: '/permissions',
    magicLink: '/auth/magic-link',
    magicLinkVerify: '/auth/magic-link/verify'
  },
  mongoUrl: process.env.MONGODB_URI || 'mongodb://localhost:27017/forge-auth',
  maxLoginAttempts: 5,
  emailVerification: true,
  loginAlerts: true,
  passwordPolicy: {
    minLength: 8,
    requireUppercase: true,
    requireNumbers: true,
    requireSpecialChars: true,
    expiryDays: 90
  },
  smtp: null,
  social: {
    google: null,
    facebook: null,
    github: null
  },
  features: {
    emailVerification: true,
    loginAlerts: true,
    securityAttempts: true,
    rateLimit: true,
    auditLogs: true,
    twoFactor: true,
    csrf: false,
    passwordless: false,
    webhooks: false,
    emailOtp: false,
    adminPanel: false,
    passkeys: false,
    apiKeys: false,
    deviceAuth: false,
    refreshSecurity: false,
    organizations: false
  },
  env: {
    JWT_SECRET: process.env.JWT_SECRET || 'crafta-auth-dev-secret'
  },
  accessTokenExpiry: '1h',
  refreshTokenDays: 7,
  cors: {
    origin: '*',
    credentials: true
  },
  webhooks: null,
  session: {
    maxSessions: 5,
    sessionExpiryMs: 30 * 24 * 60 * 60 * 1000,
    warningThresholdMs: 5 * 60 * 1000
  }
};

function auth(config = {}) {
  const finalConfig = {
    ...defaultConfig,
    ...config,
    routes: { ...defaultConfig.routes, ...(config.routes || {}) },
    passwordPolicy: { ...defaultConfig.passwordPolicy, ...(config.passwordPolicy || {}) },
    social: { ...defaultConfig.social, ...(config.social || {}) },
    limits: { ...(config.limits || {}) },
    features: { ...defaultConfig.features, ...(config.features || {}) },
    cors: { ...defaultConfig.cors, ...(config.cors || {}) },
    session: { ...defaultConfig.session, ...(config.session || {}) }
  };

  finalConfig.env = { ...(defaultConfig.env || {}), ...(config.env || process.env) };
  const logger = createLogger(finalConfig.logging !== false);

  const featureBools = {
    emailVerification: config.emailVerification,
    loginAlerts: config.loginAlerts,
    csrf: config.enableCSRF
  };

  Object.keys(featureBools).forEach((key) => {
    if (typeof featureBools[key] === 'boolean') {
      finalConfig.features[key] = featureBools[key];
    }
  });

  finalConfig.emailVerification = finalConfig.features.emailVerification;
  finalConfig.loginAlerts = finalConfig.features.loginAlerts;
  finalConfig.enableCSRF = finalConfig.features.csrf;

  if (finalConfig.features.securityAttempts === false) {
    finalConfig.loginAlerts = false;
    finalConfig.features.loginAlerts = false;
  }

  if (finalConfig.env?.JWT_SECRET === 'crafta-auth-dev-secret') {
    logger.logWarn('JWT_SECRET not provided; using development default secret. Set env.JWT_SECRET in production.');
  }

  const smtpEnabled = !!(
    finalConfig.smtp &&
    finalConfig.smtp.host &&
    finalConfig.smtp.port &&
    finalConfig.smtp.auth &&
    finalConfig.smtp.auth.user &&
    finalConfig.smtp.auth.pass &&
    finalConfig.smtp.from
  );

  if (!smtpEnabled && finalConfig.features.emailVerification) {
    logger.logWarn('SMTP not configured; emailVerification auto-disabled.');
    finalConfig.features.emailVerification = false;
    finalConfig.emailVerification = false;
  }

  if (!smtpEnabled && finalConfig.features.loginAlerts) {
    logger.logWarn('SMTP not configured; loginAlerts auto-disabled.');
    finalConfig.features.loginAlerts = false;
    finalConfig.loginAlerts = false;
  }

  // Passwordless requires SMTP for magic link delivery
  if (finalConfig.features.passwordless && !smtpEnabled) {
    logger.logWarn('SMTP not configured; passwordless (magic links) auto-disabled.');
    finalConfig.features.passwordless = false;
  }

  // ------------------------------------------
  // MongoDB Connection — support external connections
  // ------------------------------------------
  const connectDB = () => {
    mongoose.connect(finalConfig.mongoUrl)
      .then(() => logger.logSuccess("MongoDB connected"))
      .catch(err => {
        logger.logError(`MongoDB connection error: ${err.message}`);
        setTimeout(connectDB, 5000);
      });
  };

  if (finalConfig.mongooseConnection) {
    // Allow host app to pass an existing mongoose connection
    logger.logInfo("Using provided mongoose connection");
  } else if (mongoose.connection.readyState === 0) {
    connectDB();
    mongoose.connection.on('disconnected', () => {
      logger.logWarn("MongoDB disconnected, attempting to reconnect...");
      connectDB();
    });
  } else {
    logger.logInfo("Using existing mongoose connection");
  }
  // ------------------------------------------

  const auditService = finalConfig.features.auditLogs ? new AuditService() : null;
  const mfaService = new MFAService();
  const sessionService = new SessionService(finalConfig);
  const webhookService = new WebhookService(finalConfig);
  const otpService = new OTPService(finalConfig);
  const passkeyService = finalConfig.features.passkeys
    ? new PasskeyService(finalConfig)
    : null;
  const apiKeyService = finalConfig.features.apiKeys
    ? new ApiKeyService(finalConfig)
    : null;
  const deviceAuthService = finalConfig.features.deviceAuth
    ? new DeviceAuthService(finalConfig)
    : null;
  const organizationService = finalConfig.features.organizations
    ? new OrganizationService(finalConfig)
    : null;

  // Pass shared services into AuthService config so it can log/audit correctly
  const authService = new AuthService({
    ...finalConfig,
    auditService,
    mfaService,
    sessionService,
    webhookService,
    otpService,
    passkeyService,
    apiKeyService,
    deviceAuthService,
    organizationService
  });
  const roleService = new RoleService();
  const passwordPolicy = new PasswordPolicy(finalConfig.passwordPolicy);
  const passwordlessService = finalConfig.features.passwordless
    ? new PasswordlessService({ ...finalConfig, emailService: authService.emailService })
    : null;

  const { rateLimiter, limiterFor, verifyToken, checkRole, checkOwnershipOrAdmin } = createAuthMiddleware(finalConfig);

  if (finalConfig.social && finalConfig.social.google) {
    passport.use(new GoogleStrategy(finalConfig.social.google,
      async (accessToken, refreshToken, profile, done) => {
        try {
          const user = await authService.handleSocialLogin('google', profile);
          done(null, user);
        } catch (err) {
          done(err);
        }
      }
    ));
  }

  return function (app) {
    const safeAudit = async (entry) => {
      if (!auditService) return;
      try {
        await auditService.logActivity(entry);
      } catch (err) {
        logger.logWarn(`Audit logging failed: ${err.message}`);
      }
    };

    const safeWebhook = async (event, data) => {
      if (!finalConfig.features.webhooks) return;
      try {
        await webhookService.emit(event, data);
      } catch (err) {
        logger.logWarn(`Webhook delivery failed: ${err.message}`);
      }
    };

    // ------------------------------------------
    // SESSION TIMEOUT WARNING MIDDLEWARE
    // ------------------------------------------
    const warningThresholdMs = finalConfig.session?.warningThresholdMs || 5 * 60 * 1000;
    app.use((req, res, next) => {
      const authHeader = req.headers.authorization;
      if (authHeader && authHeader.startsWith('Bearer ')) {
        const token = authHeader.split(' ')[1];
        try {
          const decoded = jwt.decode(token);
          if (decoded && decoded.exp) {
            const timeLeft = decoded.exp * 1000 - Date.now();
            if (timeLeft > 0 && timeLeft < warningThresholdMs) {
              res.setHeader('X-Session-Expires-In', Math.floor(timeLeft / 1000));
            }
          }
        } catch (err) {
          // Ignore decoding errors in middleware
        }
      }
      next();
    });

    app.use(cookieParser());

    // CORS — applied before routes
    app.use(corsMiddleware(finalConfig));

    if (finalConfig.enableCSRF) {
      const csrfProtection = csrf({ cookie: true });
      app.use(csrfProtection);

      app.get('/csrf-token', (req, res) => {
        res.json({ csrfToken: req.csrfToken() });
      });
    }

    app.use(passport.initialize());
    app.use(rateLimiter);
    app.use(helmet({
      contentSecurityPolicy: false,
      crossOriginEmbedderPolicy: false,
    }));

    app.authService = authService;
    app.roleService = roleService;
    app.auditService = auditService;
    app.mfaService = mfaService;
    app.sessionService = sessionService;
    app.webhookService = webhookService;
    app.passwordlessService = passwordlessService;
    app.otpService = otpService;
    app.passkeyService = passkeyService;
    app.apiKeyService = apiKeyService;
    app.deviceAuthService = deviceAuthService;
    app.organizationService = organizationService;
    app.passwordPolicy = passwordPolicy;
    app.authLogger = logger;

    // ------------------------------------------
    // HEALTH CHECK
    // ------------------------------------------
    app.get('/auth/health', async (req, res) => {
      const dbState = mongoose.connection.readyState;
      const dbStatus = dbState === 1 ? 'connected' : dbState === 2 ? 'connecting' : 'disconnected';

      // Get active session count
      let activeSessions = 0;
      if (mongoose.connection.readyState === 1) {
        try {
          activeSessions = await mongoose.connection.db.collection('users').aggregate([
            { $match: { sessions: { $exists: true, $not: { $size: 0 } } } },
            { $unwind: '$sessions' },
            { $match: { 'sessions.createdAt': { $gte: new Date(Date.now() - 30 * 24 * 60 * 60 * 1000) } } },
            { $group: { _id: '$_id', count: { $sum: 1 } } },
            { $group: { _id: null, total: { $sum: '$count' } } }
          ]).toArray();
          activeSessions = activeSessions[0]?.total || 0;
        } catch (err) {
          logger.logWarn(`Failed to count active sessions: ${err.message}`);
        }
      }

      // Get memory usage
      const memoryUsage = process.memoryUsage();

      // Get uptime
      const uptime = process.uptime();

      res.json({
        success: true,
        status: 'ok',
        db: dbStatus,
        version: require('../package.json').version,
        uptime: `${Math.floor(uptime / 3600)}h ${Math.floor((uptime % 3600) / 60)}m`,
        activeSessions,
        memoryUsage: {
          rss: `${Math.round(memoryUsage.rss / 1024 / 1024)}MB`,
          heapTotal: `${Math.round(memoryUsage.heapTotal / 1024 / 1024)}MB`,
          heapUsed: `${Math.round(memoryUsage.heapUsed / 1024 / 1024)}MB`
        },
        features: {
          emailVerification: finalConfig.features.emailVerification,
          twoFactor: finalConfig.features.twoFactor,
          passwordless: finalConfig.features.passwordless,
          auditLogs: finalConfig.features.auditLogs,
          webhooks: finalConfig.features.webhooks,
          csrf: finalConfig.features.csrf,
          rateLimit: finalConfig.features.rateLimit
        }
      });
    });

    // EMAIL VERIFICATION
    app.get(
      finalConfig.routes.verify,
      async (req, res, next) => {
        try {
          const token = req.query.token;
          const user = await authService.verifyEmail(token);

          res.json({
            success: true,
            message: 'Email verified successfully',
            userId: user._id
          });
        } catch (err) {
          next(err);
        }
      }
    );

    // REGISTER
    app.post(
      finalConfig.routes.register,
      limiterFor('register'),
      validators.registerValidator,
      validators.handleValidation,
      async (req, res, next) => {
        try {
          const { isValid, errors } = passwordPolicy.validate(req.body.password, {
            email: req.body.email,
            name: req.body.name
          });

          if (!isValid) {
            throw ApiError.passwordPolicy('Password policy violation', errors);
          }

          const user = await authService.register(req.body);
          await safeAudit({
            userId: user._id,
            action: 'register',
            ipAddress: req.ip,
            userAgent: req.headers['user-agent'],
            status: 'success'
          });
          await safeWebhook('user.registered', { userId: user._id, email: user.email });

          logger.logSuccess('User registered');
          res.status(201).json({ success: true, message: 'Registration successful' });
        } catch (err) {
          logger.logError(`Register failed: ${err.message}`);
          next(err);
        }
      }
    );

    // LOGIN
    app.post(
      finalConfig.routes.login,
      limiterFor('login'),
      validators.loginValidator,
      validators.handleValidation,
      async (req, res, next) => {
        try {
          const deviceInfo = { userAgent: req.headers['user-agent'], ip: req.ip };
          const result = await authService.login(req.body.email, req.body.password, deviceInfo);

          await safeAudit({
            userId: result.user?._id,
            action: 'login',
            ipAddress: req.ip,
            userAgent: req.headers['user-agent'],
            status: 'success'
          });
          await safeWebhook('user.login', { userId: result.user?._id });

          logger.logSuccess('Login successful');
          res.json({ success: true, ...result });
        } catch (err) {
          await safeAudit({
            action: 'login',
            ipAddress: req.ip,
            userAgent: req.headers['user-agent'],
            status: 'failure',
            details: { error: err.message }
          });
          logger.logError(`Login failed: ${err.message}`);
          next(err);
        }
      }
    );

    // 2FA
    if (finalConfig.features.twoFactor !== false) {
      app.post(
        finalConfig.routes.twoFactor,
        limiterFor('2fa'),
        validators.twoFAValidator,
        validators.handleValidation,
        async (req, res, next) => {
          try {
            const result = await authService.verify2FA(req.body.userId, req.body.code);
            await safeAudit({ userId: result.user._id, action: '2fa_verify', status: 'success' });
            logger.logSuccess('2FA verified');
            res.json({ success: true, ...result });
          } catch (err) {
            logger.logError(`2FA failed: ${err.message}`);
            next(err);
          }
        }
      );
    }

    // PASSWORDLESS / MAGIC LINK
    if (finalConfig.features.passwordless && passwordlessService) {
      app.post(
        finalConfig.routes.magicLink,
        limiterFor('login'),
        async (req, res, next) => {
          try {
            const email = req.body.email;
            if (!email) throw ApiError.validation('Email is required');
            const baseUrl = finalConfig.baseUrl || `${req.protocol}://${req.get('host')}`;
            await passwordlessService.requestMagicLink(email, baseUrl);
            res.json({ success: true, message: 'Magic link sent if email exists' });
          } catch (err) {
            next(err);
          }
        }
      );

      app.get(
        finalConfig.routes.magicLinkVerify,
        async (req, res, next) => {
          try {
            const token = req.query.token;
            if (!token) throw ApiError.invalidToken('Magic link token is required');
            const user = await passwordlessService.verifyMagicLink(token);
            const tokens = await authService.generateTokens(user);
            await safeAudit({ userId: user._id, action: 'login', status: 'success', details: { method: 'magic_link' } });
            await safeWebhook('user.login', { userId: user._id, method: 'magic_link' });
            res.json({ success: true, ...tokens, user });
          } catch (err) {
            next(err);
          }
        }
      );
    }

    // EMAIL OTP LOGIN (PASSWORDLESS)
    if (finalConfig.features.emailOtp === true) {
      // Request OTP code
      app.post(
        '/auth/otp/request',
        limiterFor('login'),
        validators.emailOtpRequestValidator,
        validators.handleValidation,
        async (req, res, next) => {
          try {
            const deviceInfo = { userAgent: req.headers['user-agent'], ip: req.ip };
            await authService.requestEmailOtp(req.body.email, deviceInfo);
            res.json({ success: true, message: 'OTP code sent if email exists' });
          } catch (err) {
            logger.logError(`OTP request failed: ${err.message}`);
            next(err);
          }
        }
      );

      // Verify OTP -> login
      app.post(
        '/auth/otp/verify',
        limiterFor('login'),
        validators.emailOtpVerifyValidator,
        validators.handleValidation,
        async (req, res, next) => {
          try {
            const deviceInfo = { userAgent: req.headers['user-agent'], ip: req.ip };
            const result = await authService.verifyEmailOtp(req.body.email, req.body.code, deviceInfo);
            await safeAudit({
              userId: result.user?._id,
              action: 'login',
              ipAddress: req.ip,
              userAgent: req.headers['user-agent'],
              status: 'success',
              details: { method: 'email_otp' }
            });
            await safeWebhook('user.login', { userId: result.user?._id, method: 'email_otp' });
            logger.logSuccess('Email OTP login successful');
            res.json({ success: true, ...result });
          } catch (err) {
            logger.logError(`OTP verify failed: ${err.message}`);
            next(err);
          }
        }
      );
    }

    // PASSKEYS (WEBAUTHN / FIDO2 PASSWORDLESS)
    if (finalConfig.features.passkeys === true) {
      // Begin registration (returns WebAuthn options for the browser)
      app.post(
        '/auth/passkeys/register/begin',
        verifyToken,
        async (req, res, next) => {
          try {
            const result = await authService.beginPasskeyRegistration(req.user._id, req.body.name);
            res.json({ success: true, ...result });
          } catch (err) {
            logger.logError(`Passkey registration begin failed: ${err.message}`);
            next(err);
          }
        }
      );

      // Complete registration (store the credential)
      app.post(
        '/auth/passkeys/register/complete',
        verifyToken,
        async (req, res, next) => {
          try {
            const result = await authService.completePasskeyRegistration(req.user._id, req.body.response, req.body.name);
            await safeWebhook('user.passkey_registered', { userId: req.user._id });
            logger.logSuccess('Passkey registered');
            res.json({ success: true, ...result });
          } catch (err) {
            logger.logError(`Passkey registration failed: ${err.message}`);
            next(err);
          }
        }
      );

      // Begin login (passwordless: identify by email, returns WebAuthn options)
      app.post(
        '/auth/passkeys/login/begin',
        limiterFor('login'),
        validators.emailOtpRequestValidator,
        validators.handleValidation,
        async (req, res, next) => {
          try {
            const result = await authService.beginPasskeyLogin(req.body.email, { ip: req.ip });
            res.json({ success: true, ...result });
          } catch (err) {
            logger.logError(`Passkey login begin failed: ${err.message}`);
            next(err);
          }
        }
      );

      // Verify login -> issue tokens
      app.post(
        '/auth/passkeys/login/verify',
        limiterFor('login'),
        async (req, res, next) => {
          try {
            const deviceInfo = { userAgent: req.headers['user-agent'], ip: req.ip };
            const result = await authService.verifyPasskeyLogin(req.body.email, req.body.response, deviceInfo);
            await safeAudit({
              userId: result.user?._id,
              action: 'login',
              ipAddress: req.ip,
              userAgent: req.headers['user-agent'],
              status: 'success',
              details: { method: 'passkey' }
            });
            await safeWebhook('user.login', { userId: result.user?._id, method: 'passkey' });
            logger.logSuccess('Passkey login successful');
            res.json({ success: true, ...result });
          } catch (err) {
            logger.logError(`Passkey login failed: ${err.message}`);
            next(err);
          }
        }
      );

      // List registered passkeys for the user
      app.get(
        '/auth/passkeys',
        verifyToken,
        async (req, res, next) => {
          try {
            res.json({ success: true, passkeys: (req.user.passkeys || []).map(p => ({ id: p.id, name: p.name, signCount: p.signCount, createdAt: p.createdAt })) });
          } catch (err) {
            next(err);
          }
        }
      );

      // Remove a passkey credential
      app.delete(
        '/auth/passkeys/:credentialId',
        verifyToken,
        async (req, res, next) => {
          try {
            const result = await authService.removePasskey(req.user._id, req.params.credentialId);
            await safeWebhook('user.passkey_removed', { userId: req.user._id, credentialId: req.params.credentialId });
            res.json({ success: true, ...result });
          } catch (err) {
            logger.logError(`Passkey removal failed: ${err.message}`);
            next(err);
          }
        }
      );
    }

    // API KEY MANAGEMENT (v2.6.0)
    if (finalConfig.features.apiKeys === true) {
      // Create a new API key (raw key returned exactly once)
      app.post(
        '/auth/api-keys',
        verifyToken,
        limiterFor('register'),
        async (req, res, next) => {
          try {
            const result = await authService.createApiKey(req.user._id, {
              name: req.body.name,
              scopes: req.body.scopes,
              expiresAt: req.body.expiresAt
            });
            await safeWebhook('user.api_key_created', { userId: req.user._id, name: result.name, prefix: result.prefix });
            logger.logSuccess('API key created');
            res.json({ success: true, ...result });
          } catch (err) {
            next(err);
          }
        }
      );

      // List the user's API keys
      app.get(
        '/auth/api-keys',
        verifyToken,
        async (req, res, next) => {
          try {
            const keys = await authService.listApiKeys(req.user._id);
            res.json({ success: true, apiKeys: keys });
          } catch (err) {
            next(err);
          }
        }
      );

      // Revoke an API key
      app.delete(
        '/auth/api-keys/:keyId',
        verifyToken,
        async (req, res, next) => {
          try {
            const result = await authService.revokeApiKey(req.user._id, req.params.keyId, req.body.reason);
            await safeWebhook('user.api_key_revoked', { userId: req.user._id, keyId: req.params.keyId });
            res.json({ success: true, ...result });
          } catch (err) {
            next(err);
          }
        }
      );

      // Expose the X-Api-Key authentication middleware for userland routes:
      //   app.use('/api/data', app.apiKeyService.apiKeyAuth('read'), handler)
      // (middleware factory lives on app.apiKeyService.apiKeyAuth())
    }

    // OAUTH DEVICE GRANT / RFC 8628 (v2.6.0)
    if (finalConfig.features.deviceAuth === true) {
      // Device requests a code pair (headless client: CLI, TV, kiosk)
      app.post(
        '/auth/device/authorize',
        limiterFor('login'),
        async (req, res, next) => {
          try {
            const grant = await authService.deviceAuthorize({
              deviceId: req.body.deviceId,
              clientIp: req.ip
            });
            res.json({ success: true, ...grant });
          } catch (err) {
            next(err);
          }
        }
      );

      // Logged-in user approves the user code (from the verification page)
      app.post(
        '/auth/device/approve',
        verifyToken,
        limiterFor('login'),
        async (req, res, next) => {
          try {
            const result = await authService.deviceApprove(
              req.user._id,
              req.body.userCode,
              req.body.deviceId
            );
            await safeWebhook('user.device_code_approved', { userId: req.user._id, userCode: result.userCode });
            logger.logSuccess('Device code approved');
            res.json({ success: true, ...result });
          } catch (err) {
            next(err);
          }
        }
      );

      // Device polls with its device code -> tokens once approved (RFC 8628 §3.4)
      app.post(
        '/auth/device/token',
        limiterFor('refresh'),
        async (req, res, next) => {
          try {
            const result = await authService.deviceToken(req.body.device_code, {
              ip: req.ip,
              deviceId: req.body.deviceId
            });

            if (result.status === 'pending' || result.status === 'slow_down') {
              // RFC 8628 polling responses: 400 + error code, not a success
              return res.status(400).json({
                error: result.status === 'slow_down' ? 'slow_down' : 'authorization_pending',
                interval: result.interval
              });
            }

            await safeWebhook('user.device_grant_authorized', { userId: result.user._id });
            return res.json({
              success: true,
              access_token: result.accessToken,
              refresh_token: result.refreshToken,
              token_type: 'Bearer',
              user: { id: result.user._id, email: result.user.email, role: result.user.role }
            });
          } catch (err) {
            // RFC 8628 errors: 400 with error field (unknown/expired/used code)
            const status = err.code && String(err.code).startsWith('AUTH_DEVICE') ? 400 : (err.status || 500);
            return res.status(status).json({
              error: err.details && err.details.error ? err.details.error : 'invalid_request',
              message: err.message
            });
          }
        }
      );

      // Prune expired/used grant records (admin-protected maintenance endpoint)
      app.post(
        '/auth/device/prune',
        verifyToken,
        checkRole(['admin']),
        async (req, res, next) => {
          try {
            const pruned = await deviceAuthService.pruneExpired();
            res.json({ success: true, pruned });
          } catch (err) {
            next(err);
          }
        }
      );
    }

    // MULTI-TENANT ORGANIZATIONS & TEAMS (v2.8.0)
    if (finalConfig.features.organizations === true) {
      // Create a new organization (caller becomes owner)
      app.post(
        '/auth/organizations',
        verifyToken,
        limiterFor('register'),
        async (req, res, next) => {
          try {
            const result = await organizationService.create(req.user._id, {
              name: req.body.name,
              slug: req.body.slug
            });
            await safeAudit({ userId: req.user._id, action: 'organization_created', status: 'success', details: { slug: result.organization.slug } });
            res.json({ success: true, ...result });
          } catch (err) {
            next(err);
          }
        }
      );

      // List the caller's organizations
      app.get(
        '/auth/organizations',
        verifyToken,
        async (req, res, next) => {
          try {
            const organizations = await organizationService.listForUser(req.user._id);
            res.json({ success: true, organizations });
          } catch (err) {
            next(err);
          }
        }
      );

      // Fetch an org + the caller's membership inside it
      app.get(
        '/auth/organizations/:orgId',
        verifyToken,
        async (req, res, next) => {
          try {
            const { organization, membership } = await organizationService.getMembership(req.params.orgId, req.user._id);
            if (!organization) throw ApiError.notFound('Organization not found');
            res.json({ success: true, organization, membership });
          } catch (err) {
            next(err);
          }
        }
      );

      // Invite a teammate by email (raw token returned exactly once)
      app.post(
        '/auth/organizations/:orgId/invites',
        verifyToken,
        limiterFor('register'),
        async (req, res, next) => {
          try {
            const result = await organizationService.inviteMember(req.params.orgId, req.user._id, {
              email: req.body.email,
              role: req.body.role
            });
            await safeAudit({ userId: req.user._id, action: 'member_invited', status: 'success', details: { orgId: req.params.orgId, email: result.invite.email } });
            res.json({ success: true, ...result });
          } catch (err) {
            next(err);
          }
        }
      );

      // Accept a pending invite (token + the user's email must match the invite)
      app.post(
        '/auth/organizations/invites/accept',
        verifyToken,
        limiterFor('register'),
        async (req, res, next) => {
          try {
            const result = await organizationService.acceptInvite(req.body.token, req.user);
            await safeAudit({ userId: req.user._id, action: 'invite_accepted', status: 'success', details: { orgId: result.organization.id, role: result.membership.role } });
            res.json({ success: true, ...result });
          } catch (err) {
            next(err);
          }
        }
      );

      // Remove a member (owners/admins only; the org owner can never be removed)
      app.delete(
        '/auth/organizations/:orgId/members/:memberId',
        verifyToken,
        async (req, res, next) => {
          try {
            const result = await organizationService.removeMember(req.params.orgId, req.user._id, req.params.memberId);
            await safeAudit({ userId: req.user._id, action: 'member_removed', status: 'success', details: { orgId: req.params.orgId, memberId: req.params.memberId } });
            res.json({ success: true, ...result });
          } catch (err) {
            next(err);
          }
        }
      );

      // Switch active org context (verifies membership before returning context)
      app.post(
        '/auth/organizations/:orgId/switch',
        verifyToken,
        async (req, res, next) => {
          try {
            const result = await organizationService.switchOrganization(req.params.orgId, req.user._id);
            res.json({ success: true, ...result });
          } catch (err) {
            next(err);
          }
        }
      );

      // Dissolve the organization (owner only; removes members + invites + doc)
      app.delete(
        '/auth/organizations/:orgId',
        verifyToken,
        async (req, res, next) => {
          try {
            const result = await organizationService.deleteOrganization(req.params.orgId, req.user._id);
            await safeAudit({ userId: req.user._id, action: 'organization_deleted', status: 'success', details: { orgId: req.params.orgId, slug: result.organization.slug } });
            res.json({ success: true, ...result });
          } catch (err) {
            next(err);
          }
        }
      );

      // Check a permission in an org context
      app.get(
        '/auth/organizations/:orgId/permissions/:permission',
        verifyToken,
        async (req, res, next) => {
          try {
            const allowed = await organizationService.checkPermission(req.params.orgId, req.user._id, req.params.permission);
            res.json({ success: true, allowed });
          } catch (err) {
            next(err);
          }
        }
      );
    }

    // FORGOT PASSWORD
    app.post(
      finalConfig.routes.forgotPassword,
      limiterFor('forgotPassword'),
      validators.forgotPasswordValidator,
      validators.handleValidation,
      async (req, res, next) => {
        try {
          await authService.forgotPassword(req.body.email);
          logger.logInfo('Password reset email triggered');
          res.json({ success: true, message: 'Password reset email sent if user exists' });
        } catch (err) {
          logger.logError(`Forgot password failed: ${err.message}`);
          next(err);
        }
      }
    );

    // RESET PASSWORD
    app.post(
      finalConfig.routes.resetPassword,
      validators.resetPasswordValidator,
      validators.handleValidation,
      async (req, res, next) => {
        try {
          await authService.resetPassword(req.body.token, req.body.newPassword);
          await safeAudit({ action: 'password_reset', status: 'success' });
          await safeWebhook('user.password_changed', { token: req.body.token });
          logger.logSuccess('Password reset completed');
          res.json({ success: true, message: 'Password reset successful' });
        } catch (err) {
          logger.logError(`Reset password failed: ${err.message}`);
          next(err);
        }
      }
    );

    // REFRESH TOKEN
    app.post(
      finalConfig.routes.refreshToken,
      limiterFor('refreshToken'),
      validators.refreshTokenValidator,
      validators.handleValidation,
      async (req, res, next) => {
        try {
          const result = await authService.refreshToken(req.body.refreshToken);
          logger.logSuccess('Token refreshed');
          res.json({ success: true, ...result });
        } catch (err) {
          logger.logError(`Refresh token failed: ${err.message}`);
          next(err);
        }
      }
    );

    // LOGOUT
    app.post(
      '/logout',
      verifyToken,
      async (req, res, next) => {
        try {
          await authService.logout(req.user.id, req.body.sessionId, req.body.refreshToken);
          await safeAudit({ userId: req.user.id, action: 'logout', status: 'success' });
          await safeWebhook('user.logout', { userId: req.user.id });
          res.json({ success: true, message: 'Logged out successfully' });
        } catch (err) {
          next(err);
        }
      }
    );

    // LOGOUT ALL DEVICES
    app.post(
      '/logout-all',
      verifyToken,
      async (req, res, next) => {
        try {
          const User = require('./models/user');
          const user = await User.findById(req.user.id);
          if (!user) throw ApiError.notFound('User not found');
          await sessionService.revokeAllSessions(user);
          await user.revokeAllRefreshTokens();
          await safeAudit({ userId: req.user.id, action: 'logout', status: 'success', details: { all: true } });
          res.json({ success: true, message: 'All sessions revoked' });
        } catch (err) {
          next(err);
        }
      }
    );

    // UPDATE PROFILE
    app.put(
      finalConfig.routes.profile,
      verifyToken,
      checkOwnershipOrAdmin((req) => req.user.id),
      validators.profileUpdateValidator,
      validators.handleValidation,
      async (req, res, next) => {
        try {
          const user = await authService.updateProfile(req.user.id, req.body);
          await safeAudit({ userId: user._id, action: 'profile_update', status: 'success' });
          logger.logSuccess('Profile updated');
          res.json({ success: true, user });
        } catch (err) {
          logger.logError(`Profile update failed: ${err.message}`);
          next(err);
        }
      }
    );

    // CREATE ROLE (ADMIN)
    app.post('/roles', verifyToken, checkRole(['admin']), async (req, res, next) => {
      try {
        const role = await roleService.createRole(req.body);
        res.status(201).json({ success: true, role });
      } catch (err) {
        next(err);
      }
    });

    // GOOGLE OAUTH
    if (finalConfig.social && finalConfig.social.google) {
      passport.use(new GoogleStrategy(finalConfig.social.google,
        async (accessToken, refreshToken, profile, done) => {
          try {
            const user = await authService.handleSocialLogin('google', profile);
            done(null, user);
          } catch (err) {
            done(err);
          }
        }
      ));

      app.get('/auth/google', passport.authenticate('google', { scope: ['profile', 'email'] }));

      app.get('/auth/google/callback',
        passport.authenticate('google', { session: false }),
        async (req, res, next) => {
          try {
            const tokens = await authService.generateTokens(req.user);
            await safeAudit({
              userId: req.user._id,
              action: 'social_login',
              status: 'success',
              details: { provider: 'google' }
            });
            await safeWebhook('user.login', { userId: req.user._id, method: 'social', provider: 'google' });
            logger.logSuccess('Google OAuth success');
            res.json({ success: true, accessToken: tokens.accessToken, refreshToken: tokens.refreshToken, user: req.user });
          } catch (err) {
            logger.logError(`Google OAuth failed: ${err.message}`);
            next(err);
          }
        });
    }

    // FACEBOOK OAUTH
    if (finalConfig.social && finalConfig.social.facebook) {
      passport.use(new FacebookStrategy(finalConfig.social.facebook,
        async (accessToken, refreshToken, profile, done) => {
          try {
            const user = await authService.handleSocialLogin('facebook', profile);
            done(null, user);
          } catch (err) {
            done(err);
          }
        }
      ));

      app.get('/auth/facebook', passport.authenticate('facebook', { scope: ['email'] }));

      app.get('/auth/facebook/callback',
        passport.authenticate('facebook', { session: false }),
        async (req, res, next) => {
          try {
            const tokens = await authService.generateTokens(req.user);
            await safeAudit({
              userId: req.user._id,
              action: 'social_login',
              status: 'success',
              details: { provider: 'facebook' }
            });
            await safeWebhook('user.login', { userId: req.user._id, method: 'social', provider: 'facebook' });
            logger.logSuccess('Facebook OAuth success');
            res.json({ success: true, accessToken: tokens.accessToken, refreshToken: tokens.refreshToken, user: req.user });
          } catch (err) {
            logger.logError(`Facebook OAuth failed: ${err.message}`);
            next(err);
          }
        });
    }

    // GITHUB OAUTH
    if (finalConfig.social && finalConfig.social.github) {
      passport.use(new GitHubStrategy(finalConfig.social.github,
        async (accessToken, refreshToken, profile, done) => {
          try {
            const user = await authService.handleSocialLogin('github', profile);
            done(null, user);
          } catch (err) {
            done(err);
          }
        }
      ));

      app.get('/auth/github', passport.authenticate('github', { scope: ['user:email'] }));

      app.get('/auth/github/callback',
        passport.authenticate('github', { session: false }),
        async (req, res, next) => {
          try {
            const tokens = await authService.generateTokens(req.user);
            await safeAudit({
              userId: req.user._id,
              action: 'social_login',
              status: 'success',
              details: { provider: 'github' }
            });
            await safeWebhook('user.login', { userId: req.user._id, method: 'social', provider: 'github' });
            logger.logSuccess('GitHub OAuth success');
            res.json({ success: true, accessToken: tokens.accessToken, refreshToken: tokens.refreshToken, user: req.user });
          } catch (err) {
            logger.logError(`GitHub OAuth failed: ${err.message}`);
            next(err);
          }
        });
    }

    // ------------------------------------------
    // SOCIAL ACCOUNT LINKING
    // ------------------------------------------
    if (finalConfig.features.socialAccountLinking === true) {
      // Link social account
      app.post(
        finalConfig.routes.accountsLink || '/accounts/link',
        verifyToken,
        validators.accountLinkValidator,
        validators.handleValidation,
        async (req, res, next) => {
          try {
            const { provider, providerId } = req.body;
            const user = await authService.linkSocialAccount(req.user.id, provider, providerId);
            await safeAudit({
              userId: req.user.id,
              action: 'account_linked',
              status: 'success',
              details: { provider }
            });
            logger.logSuccess(`Account linked: ${provider}`);
            res.json({ success: true, user });
          } catch (err) {
            logger.logError(`Account linking failed: ${err.message}`);
            next(err);
          }
        }
      );

      // Unlink social account
      app.delete(
        ':provider/unlink',
        verifyToken,
        validators.accountUnlinkValidator,
        async (req, res, next) => {
          try {
            const { provider } = req.params;
            const user = await authService.unlinkSocialAccount(req.user.id, provider);
            await safeAudit({
              userId: req.user.id,
              action: 'account_unlinked',
              status: 'success',
              details: { provider }
            });
            logger.logSuccess(`Account unlinked: ${provider}`);
            res.json({ success: true, message: `Account ${provider} unlinked` });
          } catch (err) {
            logger.logError(`Account unlinking failed: ${err.message}`);
            next(err);
          }
        }
      );
    }

    // ------------------------------------------
    // SESSION MANAGEMENT
    // ------------------------------------------
    if (finalConfig.features.sessionManagement === true) {
      // List all user sessions
      app.get(
        finalConfig.routes.listSessions || '/profile/sessions',
        verifyToken,
        async (req, res, next) => {
          try {
            const User = require('./models/user');
            const user = await User.findById(req.user.id).select('sessions');
            if (!user) throw ApiError.notFound('User not found');

            // Filter valid sessions only
            const validSessions = (user.sessions || []).filter(s =>
              !s.expiresAt || new Date(s.expiresAt) > new Date()
            );

            res.json({ success: true, sessions: validSessions });
          } catch (err) {
            logger.logError(`Failed to list sessions: ${err.message}`);
            next(err);
          }
        }
      );

      // Trust a device (skip 2FA for trusted device)
      app.post(
        ':sessionId/trust',
        verifyToken,
        validators.trustDeviceValidator,
        validators.handleValidation,
        async (req, res, next) => {
          try {
            const User = require('./models/user');
            const user = await User.findById(req.user.id);
            if (!user) throw ApiError.notFound('User not found');

            // Find the session
            const session = (user.sessions || []).find(s => s.sessionId === req.body.sessionId);
            if (!session) throw ApiError.notFound('Session not found');

            // Extract device identifier from session or create new one
            const deviceId = crypto.randomBytes(16).toString('hex');
            await user.trustDevice(deviceId, session.userAgent, session.ip, req.body.ttlDays || 30);

            await safeAudit({
              userId: req.user.id,
              action: 'device_trusted',
              status: 'success',
              details: { deviceId, ttlDays: req.body.ttlDays || 30 }
            });

            res.json({
              success: true,
              message: 'Device trusted successfully',
              deviceId
            });
          } catch (err) {
            logger.logError(`Failed to trust device: ${err.message}`);
            next(err);
          }
        }
      );

      // Revoke a specific session
      app.delete(
        'sessions/:id',
        verifyToken,
        async (req, res, next) => {
          try {
            const User = require('./models/user');
            const user = await User.findById(req.user.id);
            if (!user) throw ApiError.notFound('User not found');

            await sessionService.revokeSession(user, req.params.id);
            await user.revokeRefreshToken(req.body.refreshToken);

            await safeAudit({
              userId: req.user.id,
              action: 'session_revoked',
              status: 'success',
              details: { sessionId: req.params.id }
            });

            res.json({ success: true, message: 'Session revoked' });
          } catch (err) {
            logger.logError(`Failed to revoke session: ${err.message}`);
            next(err);
          }
        }
      );
    }

    // ------------------------------------------
    // PASSWORD STRENGTH METER
    // ------------------------------------------
    if (finalConfig.features.passwordStrengthMeter === true) {
      app.get(
        '/password-strength',
        validators.passwordStrengthValidator,
        async (req, res, next) => {
          try {
            const password = req.query.password || req.body.password;
            if (!password) {
              return res.status(400).json({
                success: false,
                error: 'Password parameter required'
              });
            }

            const score = getPasswordStrength(password);
            const strengthLabels = ['very-weak', 'weak', 'fair', 'moderate', 'strong'];
            const strength = strengthLabels[score] || 'very-weak';

            res.json({
              success: true,
              score,
              strength,
              feedback: {
                score: 0,
                suggestions: score < 4 ? ['Add more characters', 'Use mixed case', 'Add numbers', 'Add symbols'] : []
              }
            });
          } catch (err) {
            logger.logError(`Password strength check failed: ${err.message}`);
            next(err);
          }
        }
      );
    }

    // ------------------------------------------
    // ADMIN USER MANAGEMENT
    // ------------------------------------------
    if (finalConfig.features.adminPanel === true) {
      // List users (paginated, searchable)
      app.get(
        '/admin/users',
        verifyToken,
        checkRole(['admin']),
        async (req, res, next) => {
          try {
            const { page, limit, search, role } = req.query;
            const result = await authService.listUsers({
              page: parseInt(page) || 1,
              limit: parseInt(limit) || 50,
              search: search || '',
              role: role || ''
            });
            res.json({ success: true, ...result });
          } catch (err) {
            logger.logError(`Admin list users failed: ${err.message}`);
            next(err);
          }
        }
      );

      // Ban user
      app.post(
        '/admin/users/:id/ban',
        verifyToken,
        checkRole(['admin']),
        validators.adminBanValidator,
        validators.handleValidation,
        async (req, res, next) => {
          try {
            const user = await authService.banUser(req.params.id, req.body.reason || '');
            await safeAudit({
              userId: user._id,
              action: 'user_banned',
              status: 'success',
              details: { byAdmin: req.user.id, reason: req.body.reason || '' }
            });
            logger.logSuccess(`User banned: ${user.email}`);
            res.json({ success: true, message: 'User banned', user: { id: user._id, email: user.email } });
          } catch (err) {
            logger.logError(`Admin ban user failed: ${err.message}`);
            next(err);
          }
        }
      );

      // Unban user
      app.post(
        '/admin/users/:id/unban',
        verifyToken,
        checkRole(['admin']),
        validators.adminIdParamValidator,
        validators.handleValidation,
        async (req, res, next) => {
          try {
            const user = await authService.unbanUser(req.params.id);
            await safeAudit({
              userId: user._id,
              action: 'user_unbanned',
              status: 'success',
              details: { byAdmin: req.user.id }
            });
            logger.logSuccess(`User unbanned: ${user.email}`);
            res.json({ success: true, message: 'User unbanned', user: { id: user._id, email: user.email } });
          } catch (err) {
            logger.logError(`Admin unban user failed: ${err.message}`);
            next(err);
          }
        }
      );

      // Set user role
      app.patch(
        '/admin/users/:id/role',
        verifyToken,
        checkRole(['admin']),
        validators.adminRoleValidator,
        validators.handleValidation,
        async (req, res, next) => {
          try {
            const user = await authService.setUserRole(req.params.id, req.body.role);
            await safeAudit({
              userId: user._id,
              action: 'role_changed',
              status: 'success',
              details: { role: req.body.role, byAdmin: req.user.id }
            });
            logger.logSuccess(`Role changed for ${user.email} to ${req.body.role}`);
            res.json({ success: true, message: 'Role updated', user: { id: user._id, email: user.email, role: user.role } });
          } catch (err) {
            logger.logError(`Admin set role failed: ${err.message}`);
            next(err);
          }
        }
      );

      // Delete user
      app.delete(
        '/admin/users/:id',
        verifyToken,
        checkRole(['admin']),
        validators.adminIdParamValidator,
        validators.handleValidation,
        async (req, res, next) => {
          try {
            const result = await authService.deleteUser(req.params.id);
            await safeAudit({
              userId: req.params.id,
              action: 'user_deleted',
              status: 'success',
              details: { byAdmin: req.user.id }
            });
            logger.logSuccess(`User deleted: ${req.params.id}`);
            res.json({ success: true, ...result });
          } catch (err) {
            logger.logError(`Admin delete user failed: ${err.message}`);
            next(err);
          }
        }
      );
    }

    // ------------------------------------------
    // STANDARDIZED ERROR HANDLER
    // ------------------------------------------
    app.use((err, req, res, next) => {
      // Normalize any error into our ApiError shape
      const apiErr = ApiError.normalize(err);

      // Log stack only in development
      if (process.env.NODE_ENV === 'development' || process.env.NODE_ENV === undefined) {
        logger.logError(`[${apiErr.code}] ${apiErr.message}`);
      } else {
        // In production, only log server errors with stack
        if (apiErr.status >= 500) {
          logger.logError(`[${apiErr.code}] ${apiErr.message}`);
        }
      }

      const response = {
        success: false,
        code: apiErr.code,
        error: apiErr.message
      };

      if (apiErr.details) {
        response.details = apiErr.details;
      }

      res.status(apiErr.status).json(response);
    });
  };
}

module.exports = { auth, ApiError, getPasswordStrength, runAdaptiveTests, inferFeatureFlags, testCatalog };
