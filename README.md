# @dax-crafta/auth

Production-ready authentication library for Crafta apps, featuring plug-and-play defaults, robust security, and clean JSON-based customization.

[![npm version](https://img.shields.io/npm/v/@dax-crafta/auth.svg)](https://www.npmjs.com/package/@dax-crafta/auth)
[![npm downloads](https://img.shields.io/npm/dm/@dax-crafta/auth.svg)](https://www.npmjs.com/package/@dax-crafta/auth)
[![License](https://img.shields.io/npm/l/@dax-crafta/auth.svg)](https://github.com/NPM-crafta/crafta-auth/blob/main/LICENSE)

## Features
1. **JWT Authentication**: Secure sessions with automatic refresh token rotation.
2. **Standard Routes**: Built-in register, login, verify email, forgot/reset password, and refresh routes.
3. **Multi-Factor Authentication (MFA)**: Optional TOTP-based 2FA with backup codes support.
4. **RBAC**: Role-Based Access Control service to manage permissions and roles.
5. **Rate Limiting**: Route-level protection for sensitive endpoints (login, register, 2FA).
6. **Password Policy**: Strict policy enforcement with password history checks and strength validation.
7. **Google OAuth**: Optional social login integration.
8. **Audit Logs**: Comprehensive logging to MongoDB and local files.
9. **Session Management**: Full session control with per-user session limits and global logout.
10. **Webhooks**: Real-time event notifications for auth lifecycle events (registered, login, logout, password change).
11. **Passwordless Login**: Magic link authentication.
12. **Standardized Error Handling**: Unified error format with 20 distinct `AUTH_*` codes.
13. **CORS Middleware**: Explicit origin whitelisting for secure cross-origin requests.
14. **Customizable Fields**: Flexible user model customization.
15. **Social Account Linking**: Link Google/GitHub/Facebook to existing password accounts.
16. **Device Trust**: Trusted devices can skip 2FA requirements.
17. **Password Strength Meter**: Real-time password strength feedback API.
18. **Email OTP Login**: Passwordless sign-in via 6-digit one-time email codes.
19. **Admin User Management**: List, ban/unban, role change, and delete users from an admin API.
20. **Social OAuth**: Fully wired Google, Facebook, and GitHub login flows.
21. **Passkeys (WebAuthn)**: Passwordless FIDO2 login — Face ID, Touch ID, Windows Hello, security keys. Multiple passkeys per user, full server-side signature verification, zero added dependencies.
22. **API Key Management**: Per-user, scoped API keys (`X-Api-Key`). Keys are hashed at rest (SHA-256), shown once at creation, and can be listed, revoked, and mass-revoked on account ban.
23. **OAuth Device Authorization (RFC 8628)**: Headless login for CLIs, TVs, and kiosks — type a short user code on any device, poll with the device code, get tokens when approved.
24. **Refresh-Token Replay Detection (v2.7.0)**: With `features.refreshSecurity`, rotated refresh tokens are marked (not deleted), so if a used token is presented again the whole token family is revoked, all live JWTs are invalidated via session-version bump, an audit event and webhook fire, and the request is rejected with `AUTH_REFRESH_REUSED`.
25. **Organizations & Multi-Tenancy (v2.8.0)**: With `features.organizations`, users create organizations, invite teammates by email (opaque invite token returned once), and manage owner/admin/member roles with fine-grained permission checks (incl. owner-only org dissolution in v2.8.1). Zero new dependencies.

## Install
```bash
npm install @dax-crafta/auth
```

## Minimal Setup
```javascript
const { crafta } = require('crafta');
const { auth } = require('@dax-crafta/auth');

const app = crafta();

auth({
  env: {
    JWT_SECRET: process.env.JWT_SECRET || 'dev-secret-123'
  },
  mongoUrl: process.env.MONGO_URL || 'mongodb://127.0.0.1:27017/crafta-auth-demo'
})(app);

app.listen(3000, () => console.log('Server running on http://localhost:3000'));
```

## Configuration Options
The library is configured via a single object passed to the `auth()` function:

```javascript
auth({
  strategy: 'jwt', // Currently defaults to 'jwt'
  fields: ['name', 'email', 'password'],
  routes: { /* Custom route paths */ },
  passwordPolicy: {
    minLength: 8,
    requireUppercase: true,
    requireNumbers: true,
    requireSpecialChars: true,
    expiryDays: 90
  },
  limits: {
    loginMax: 10,
    registerMax: 20
  }
})(app);
```

## Feature Toggles
Enable or disable features via the `features` object:

```javascript
auth({
  features: {
    emailVerification: true,
    twoFactor: true,
    passwordless: false,
    auditLogs: true,
    webhooks: false,
    rateLimit: true,
    csrf: false,
    emailOtp: false,
    adminPanel: false,
    passkeys: false,
    apiKeys: false,
    deviceAuth: false,
    refreshSecurity: false,
    organizations: false
  },
  passkeys: {
    relyingPartyName: 'My App',
    relyingPartyId: 'myapp.com',
    ttlMs: 600000
  },
  apiKeys: {
    maxPerUser: 10,
    defaultTtlDays: 90
  },
  deviceAuth: {
    expiresIn: 600,
    interval: 5
  },
  organizations: {
    maxPerUser: 5,
    inviteTtlDays: 7
  }
})(app);
```

## API Key Usage
With `features.apiKeys: true`, protect any route with the built-in middleware:
```javascript
app.use('/api/data', app.apiKeyService.apiKeyAuth('read'), (req, res) => {
  // req.user and req.apiKey are attached
});
```

## Organizations Usage
With `features.organizations: true`, `app.organizationService` is available:
```javascript
const { organization, membership } = await app.organizationService
  .getMembership(orgId, req.user._id);

if (!(await app.organizationService.checkPermission(orgId, req.user._id, 'billing:edit'))) {
  return res.status(403).json({ success: false, message: 'billing:edit permission required' });
}
```
Routes (all require `verifyToken`):
- `POST /auth/organizations` — create an org (caller becomes owner)
- `GET /auth/organizations` — list the caller's orgs
- `GET /auth/organizations/:orgId` — fetch org + caller's membership
- `POST /auth/organizations/:orgId/invites` — invite by email (raw token returned once)
- `POST /auth/organizations/invites/accept` — accept an invite (email must match)
- `DELETE /auth/organizations/:orgId/members/:memberId` — remove a member
- `POST /auth/organizations/:orgId/switch` — verify membership & return active context
- `GET /auth/organizations/:orgId/permissions/:permission` — permission check
- `DELETE /auth/organizations/:orgId` — dissolve the org (owner only; removes all members & invites)

Config: `features.organizations: true`, `organizations: { maxPerUser (default 5), inviteTtlDays (default 7) }`
Audit events: `organization_created`, `member_invited`, `invite_accepted`, `member_removed`.
Zero new dependencies (built-in crypto only).

## Email Setup
Configure SMTP to enable email-based features (Verification, Forgot Password, Magic Links, Login Alerts):

```javascript
auth({
  smtp: {
    host: process.env.SMTP_HOST,
    port: 587,
    auth: {
      user: process.env.SMTP_USER,
      pass: process.env.SMTP_PASS
    },
    from: process.env.SMTP_FROM
  },
  baseUrl: 'http://localhost:3000'
})(app);
```

## Google OAuth Setup
```javascript
auth({
  social: {
    google: {
      clientID: process.env.GOOGLE_CLIENT_ID,
      clientSecret: process.env.GOOGLE_CLIENT_SECRET,
      callbackURL: 'http://localhost:3000/auth/google/callback'
    }
  }
})(app);
```

## Social Account Linking
Link social accounts (Google, GitHub, Facebook) to existing password accounts:
```javascript
// Link Google account
await app.authService.linkSocialAccount(userId, 'google', 'google-provider-id');

// Unlink account
await app.authService.unlinkSocialAccount(userId, 'google');
```

## Device Trust Setup
Enable trusted devices that can skip 2FA:
```javascript
auth({
  features: {
    sessionManagement: true
  }
})(app);
```

## Password Strength Meter
Enable the password strength API endpoint:
```javascript
auth({
  features: {
    passwordStrengthMeter: true
  }
})(app);

// GET /password-strength?password=mypassword
// Returns: { success: true, score: 2, strength: "fair" }
```

## RBAC Quick Use
Access the role service directly from your app instance:

```javascript
// Check permission
const allowed = await app.roleService.checkPermission('admin', 'users', 'delete');

// Create role
await app.roleService.createRole({
  name: 'editor',
  permissions: [{ resource: 'posts', actions: ['create', 'update'] }]
});
```

## Environment Variables
- `JWT_SECRET`: Secret key for signing tokens.
- `MONGO_URL`: MongoDB connection string.
- `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM`: SMTP configuration.
- `BASE_URL`: Base URL for email links.
- `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`: Google OAuth credentials.

## Troubleshooting
- **401 Unauthorized**: Check if `Authorization: Bearer <accessToken>` header is present and valid.
- **Password policy errors**: Ensure passwords meet length, uppercase, number, and special character requirements.
- **Email issues**: Verify SMTP configuration; features relying on email will automatically disable if SMTP is misconfigured.

## Error Codes
| Code | Description | HTTP Status |
| :--- | :--- | :--- |
| `AUTH_BAD_REQUEST` | Generic bad request error | 400 |
| `AUTH_VALIDATION` | Invalid request data | 400 |
| `AUTH_PASSWORD_POLICY` | Password policy violation | 400 |
| `AUTH_PASSWORD_REUSE` | Cannot reuse previous passwords | 400 |
| `AUTH_SOCIAL_FAILED` | Social login failure | 400 |
| `AUTH_INVALID_ID` | Invalid resource identifier | 400 |
| `AUTH_UNAUTHORIZED` | Authentication required | 401 |
| `AUTH_INVALID_CREDENTIALS` | Invalid email or password | 401 |
| `AUTH_INVALID_TOKEN` | Token invalid or missing | 401 |
| `AUTH_REFRESH_REUSED` | Rotated refresh token re-presented; all sessions revoked (v2.7.0) | 401 |
| `AUTH_EXPIRED_TOKEN` | Token expired | 401 |
| `AUTH_2FA_FAILED` | Invalid 2FA code | 401 |
| `AUTH_FORBIDDEN` | Insufficient permissions | 403 |
| `AUTH_ACCOUNT_LOCKED` | Account locked due to failed attempts | 403 |
| `AUTH_EMAIL_NOT_VERIFIED` | Email verification required | 403 |
| `AUTH_2FA_REQUIRED` | 2FA code input required | 403 |
| `AUTH_NOT_FOUND` | Resource not found | 404 |
| `AUTH_CONFLICT` | Resource already exists | 409 |
| `AUTH_RATE_LIMITED` | Too many requests | 429 |
| `AUTH_SMTP_DISABLED` | Email delivery service disabled | 503 |
| `AUTH_INTERNAL` | Unexpected internal error | 500 |

## License
MIT © Dax Crafta
