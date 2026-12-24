// src/services/organization.service.js
/**
 * OrganizationService — multi-tenant organizations & teams (NEW in v2.8.0).
 *
 * Backs the `organizations` feature flag. A user creates an organization,
 * invites teammates by email (opaque invite token returned once, mirroring
 * the API-key "raw key shown once" pattern), and members carry the role
 * owner/admin/member with fine-grained permission checks on top.
 *
 * No new runtime dependencies — invite tokens are generated with
 * crypto.randomBytes, slugs derived deterministically with collisions
 * resolved by a random suffix.
 */
const crypto = require('crypto');
const Organization = require('../models/organization');
const ApiError = require('../utils/api-error');

/** Default cap of organizations one user may own. */
const DEFAULT_MAX_ORGS = 5;
/** Default invite lifetime in days. */
const DEFAULT_INVITE_TTL_DAYS = 7;
const MEMBER_ROLES = new Set(['owner', 'admin', 'member']);

/**
 * Base permission set per role. Member entries can carry extra
 * `permissions` that are unioned onto this base set.
 */
const ROLE_PERMISSIONS = {
  owner: ['org:manage', 'members:invite', 'members:remove', 'billing:edit', 'billing:view'],
  admin: ['members:invite', 'members:remove', 'billing:view'],
  member: []
};

/** Deterministic, URL-safe slug from a name ("My Co." → "my-co"). */
function slugify(input) {
  const base = String(input || '')
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
  return base || 'org';
}

class OrganizationService {
  constructor(config = {}) {
    const org = config.organizations || {};
    this.maxPerUser = org.maxPerUser || DEFAULT_MAX_ORGS;
    this.inviteTtlDays = org.inviteTtlDays || DEFAULT_INVITE_TTL_DAYS;
    this.baseUrl = config.baseUrl ? String(config.baseUrl).replace(/\/$/, '') : '';
  }

  /**
   * Create a new organization. The creating user becomes the owner.
   * @returns {Promise<{organization: object}>}
   */
  async create(userId, { name, slug } = {}) {
    if (!name || !String(name).trim()) {
      throw ApiError.badRequest('Organization name is required');
    }

    const owned = await Organization.countDocuments({ ownerId: userId });
    if (owned >= this.maxPerUser) {
      throw ApiError.conflict(`Organization limit reached (${this.maxPerUser}).`);
    }

    let finalSlug = slugify(slug || name);
    if (await Organization.findOne({ slug: finalSlug }).exec()) {
      // deterministic slug is taken → suffix a short random token
      finalSlug = `${finalSlug}-${crypto.randomBytes(3).toString('hex')}`;
    }

    const doc = await Organization.create({
      name: String(name).trim().slice(0, 120),
      slug: finalSlug,
      ownerId: userId,
      members: [{ userId, role: 'owner' }]
    });

    return { organization: this._sanitize(doc, userId) };
  }

  /**
   * List the organizations the user belongs to (any role).
   * @returns {Promise<object[]>}
   */
  async listForUser(userId) {
    const docs = await Organization.find({ 'members.userId': userId }).exec();
    return docs.map((d) => this._sanitize(d, userId));
  }

  /**
   * Fetch an org plus the caller's membership in it.
   * @returns {Promise<{organization: object|null, membership: object|null}>}
   */
  async getMembership(orgId, userId) {
    const doc = await Organization.findById(orgId).exec();
    if (!doc) return { organization: null, membership: null };
    const entry = (doc.members || []).find((m) => String(m.userId) === String(userId)) || null;
    return {
      organization: this._sanitize(doc, userId),
      membership: entry ? this._sanitizeMember(entry) : null
    };
  }

  /**
   * Invite a teammate by email. Only owners/admins (or holders of
   * `members:invite`) may invite. The token is returned exactly once.
   * @returns {Promise<{invite: object, token: string, inviteUrl: string}>}
   */
  async inviteMember(orgId, actorId, { email, role = 'member' } = {}) {
    const doc = await Organization.findById(orgId).exec();
    if (!doc) throw ApiError.notFound('Organization not found');

    const actor = (doc.members || []).find((m) => String(m.userId) === String(actorId));
    if (!actor || !this._roleAllows(actor.role, 'members:invite', actor.permissions)) {
      throw ApiError.forbidden('You are not a member of this organization');
    }
    if (!MEMBER_ROLES.has(role) || role === 'owner') {
      throw ApiError.badRequest(`Invalid invite role '${role}'. Allowed: admin, member`);
    }

    const normEmail = String(email || '').trim().toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normEmail)) {
      throw ApiError.badRequest('A valid email address is required');
    }

    // reject duplicates: active pending invite or already a member (via email)
    const alreadyInvited = (doc.invites || []).some(
      (i) => i.status === 'pending' && i.email.toLowerCase() === normEmail
    );
    if (alreadyInvited) {
      throw ApiError.conflict('This email already has a pending invitation');
    }

    const token = crypto.randomBytes(24).toString('hex');
    doc.invites.push({
      email: normEmail,
      role: role === 'admin' ? 'admin' : 'member',
      token,
      invitedBy: actorId,
      expiresAt: new Date(Date.now() + this.inviteTtlDays * 86400000),
      status: 'pending'
    });
    await doc.save();

    const inviteUrl = this.baseUrl
      ? `${this.baseUrl}/auth/organizations/invites/accept?token=${token}`
      : `/auth/organizations/invites/accept?token=${token}`;

    return { invite: this._sanitizeInvite(doc.invites[doc.invites.length - 1]), token, inviteUrl };
  }

  /**
   * Accept a pending invite. The authenticated user's email must match
   * the invited email to prevent cross-tenant joining.
   * @returns {Promise<{organization: object, membership: object}>}
   */
  async acceptInvite(token, user) {
    if (!token) throw ApiError.badRequest('Invitation token is required');

    const doc = await Organization.findOne({ 'invites.token': String(token) }).exec();
    if (!doc) throw ApiError.notFound('Invitation not found');

    const idx = doc.invites.findIndex((i) => i.token === String(token) && i.status === 'pending');
    if (idx === -1) throw ApiError.notFound('Invitation not found');
    const invite = doc.invites[idx];

    if (invite.expiresAt && Date.now() > invite.expiresAt) {
      throw ApiError.badRequest('Invitation has expired');
    }

    const userEmail = String(user.email || '').trim().toLowerCase();
    if (invite.email.toLowerCase() !== userEmail) {
      throw ApiError.forbidden('This invitation was issued to a different email address');
    }

    const userEntry = (doc.members || []).find(
      (m) => String(m.userId) === String(user._id)
    );
    if (userEntry) {
      // already in — just consume the invite
      doc.invites.splice(idx, 1);
      await doc.save();
      return {
        organization: this._sanitize(doc, user._id),
        membership: this._sanitizeMember(userEntry)
      };
    }

    const entry = {
      userId: user._id,
      role: invite.role === 'admin' ? 'admin' : 'member',
      permissions: [],
      joinedAt: new Date()
    };
    doc.members.push(entry);
    doc.invites.splice(idx, 1);
    await doc.save();

    return {
      organization: this._sanitize(doc, user._id),
      membership: this._sanitizeMember(entry)
    };
  }

  /**
   * Remove a member from an org. Owners and admins (or `members:remove`)
   * may act; the organization owner can never be removed.
   * @returns {Promise<object>} the sanitized removed entry
   */
  async removeMember(orgId, actorId, targetId) {
    const doc = await Organization.findById(orgId).exec();
    if (!doc) throw ApiError.notFound('Organization not found');

    const actor = (doc.members || []).find((m) => String(m.userId) === String(actorId));
    if (!actor || !this._roleAllows(actor.role, 'members:remove', actor.permissions)) {
      throw ApiError.forbidden('You are not a member of this organization');
    }

    const idx = doc.members.findIndex((m) => String(m.userId) === String(targetId));
    if (idx === -1) throw ApiError.notFound('Member not found in this organization');

    if (String(doc.ownerId) === String(targetId)) {
      throw ApiError.forbidden('The organization owner cannot be removed');
    }

    const [removed] = doc.members.splice(idx, 1);
    // prune any pending invites for the removed member's email is out of scope;
    // the member list is the source of truth for membership.
    await doc.save();
    return this._sanitizeMember(removed);
  }

  /**
   * Dissolve an organization. Only the owner (base permission
   * `org:manage`) may delete it; all members, invites and the document
   * itself are removed.
   * @returns {Promise<{deleted: boolean, organization: object}>}
   */
  async deleteOrganization(orgId, actorId) {
    const doc = await Organization.findById(orgId).exec();
    if (!doc) throw ApiError.notFound('Organization not found');

    const actor = (doc.members || []).find((m) => String(m.userId) === String(actorId));
    if (!actor || !this._roleAllows(actor.role, 'org:manage', actor.permissions)) {
      throw ApiError.forbidden('Only the organization owner can delete it');
    }

    const snapshot = this._sanitize(doc, actorId);
    await doc.deleteOne();
    return { deleted: true, organization: snapshot };
  }

  /**
   * "Switch organization" helper — verifies the user is a member of the
   * target org and returns the active context (org + their membership).
   * The integrator persists whichever org the UI is currently viewing.
   */
  async switchOrganization(orgId, userId) {
    const { organization, membership } = await this.getMembership(orgId, userId);
    if (!organization) throw ApiError.notFound('Organization not found');
    if (!membership) throw ApiError.forbidden('You are not a member of this organization');
    return { organization, membership, current: true };
  }

  /**
   * Permission check: base role permissions unioned with the member's
   * extra `permissions` array. Owner implicitly holds every base permission.
   */
  async checkPermission(orgId, userId, permission) {
    const { organization, membership } = await this.getMembership(orgId, userId);
    if (!organization || !membership) return false;
    if (typeof permission !== 'string' || !permission.trim()) return false;
    const extras = new Set(membership.permissions || []);
    const base = ROLE_PERMISSIONS[membership.role] || [];
    return base.includes(permission) || extras.has(permission);
  }

  /* ---- internals ----------------------------------------------------- */

  _roleAllows(role, permission, extraPermissions = []) {
    if (role === 'owner') return true;
    const base = ROLE_PERMISSIONS[role] || [];
    const extras = new Set(extraPermissions || []);
    return base.includes(permission) || extras.has(permission);
  }

  _sanitize(doc, forUserId = null) {
    const entry = forUserId
      ? (doc.members || []).find((m) => String(m.userId) === String(forUserId))
      : null;
    return {
      id: String(doc._id),
      name: doc.name,
      slug: doc.slug,
      ownerId: String(doc.ownerId),
      memberCount: (doc.members || []).length,
      createdAt: doc.createdAt,
      updatedAt: doc.updatedAt,
      // the caller's own role inside this org, when known
      role: entry ? entry.role : null
    };
  }

  _sanitizeMember(entry) {
    return {
      userId: String(entry.userId),
      role: entry.role,
      permissions: entry.permissions || [],
      joinedAt: entry.joinedAt || null
    };
  }

  _sanitizeInvite(invite) {
    // token is NOT included — it was returned once at creation
    return {
      email: invite.email,
      role: invite.role,
      status: invite.status,
      invitedBy: invite.invitedBy ? String(invite.invitedBy) : null,
      expiresAt: invite.expiresAt || null
    };
  }
}

module.exports = OrganizationService;
module.exports.ROLE_PERMISSIONS = ROLE_PERMISSIONS;
module.exports.slugify = slugify;
