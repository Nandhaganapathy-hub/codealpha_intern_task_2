const validator = require('validator');
const pool = require('../config/db');
const { decrypt, encrypt } = require('../config/crypto');

// ============================================================
// GET CURRENT USER PROFILE (decrypts sensitive fields)
// ============================================================
async function getProfile(req, res) {
  const { userId } = req.user;

  try {
    const result = await pool.query(
      `SELECT id, full_name, username, email_encrypted, phone_encrypted, role, created_at, updated_at
       FROM users WHERE id = $1 AND is_active = TRUE`,
      [userId]
    );

    const user = result.rows[0];
    if (!user) return res.status(404).json({ success: false, message: 'User not found.' });

    // Decrypt sensitive fields for authorized user
    const profile = {
      id: user.id,
      fullName: user.full_name,
      username: user.username,
      email: user.email_encrypted ? decrypt(user.email_encrypted) : null,
      phone: user.phone_encrypted ? decrypt(user.phone_encrypted) : null,
      emailEncrypted: user.email_encrypted,   // Raw encrypted value (for display)
      phoneEncrypted: user.phone_encrypted,   // Raw encrypted value (for display)
      role: user.role,
      createdAt: user.created_at,
      updatedAt: user.updated_at
    };

    return res.status(200).json({ success: true, profile });
  } catch (err) {
    console.error('Get profile error:', err);
    return res.status(500).json({ success: false, message: 'Failed to retrieve profile.' });
  }
}

// ============================================================
// UPDATE PROFILE
// ============================================================
async function updateProfile(req, res) {
  const { userId, username } = req.user;
  const { fullName, phone } = req.body;
  const ip = req.ip || req.headers['x-forwarded-for'] || 'unknown';

  if (!fullName || fullName.trim().length < 2) {
    return res.status(400).json({ success: false, message: 'Full name must be at least 2 characters.' });
  }

  if (phone && !validator.isMobilePhone(phone, 'any', { strictMode: false })) {
    return res.status(400).json({ success: false, message: 'Invalid phone number format.' });
  }

  try {
    const phoneEncrypted = phone ? encrypt(phone) : null;

    const result = await pool.query(
      `UPDATE users
       SET full_name = $1, phone_encrypted = COALESCE($2, phone_encrypted), updated_at = NOW()
       WHERE id = $3
       RETURNING id, full_name, username, updated_at`,
      [fullName.trim(), phoneEncrypted, userId]
    );

    const updated = result.rows[0];

    await pool.query(
      `INSERT INTO security_logs (event_type, description, severity, username, ip_address)
       VALUES ($1, $2, $3, $4, $5)`,
      ['PROFILE_UPDATED', `Profile updated for user: ${username}`, 'info', username, ip]
    );

    return res.status(200).json({
      success: true,
      message: 'Profile updated successfully.',
      user: { id: updated.id, fullName: updated.full_name, username: updated.username }
    });
  } catch (err) {
    console.error('Update profile error:', err);
    return res.status(500).json({ success: false, message: 'Failed to update profile.' });
  }
}

// ============================================================
// GET USER LOGIN HISTORY
// ============================================================
async function getLoginHistory(req, res) {
  const { username } = req.user;

  try {
    const result = await pool.query(
      `SELECT id, login_time, status, ip_address, failure_reason
       FROM login_history
       WHERE username = $1
       ORDER BY login_time DESC
       LIMIT 20`,
      [username]
    );

    return res.status(200).json({ success: true, history: result.rows });
  } catch (err) {
    console.error('Get login history error:', err);
    return res.status(500).json({ success: false, message: 'Failed to retrieve login history.' });
  }
}

// ============================================================
// GET ACTIVE SESSIONS
// ============================================================
async function getActiveSessions(req, res) {
  const { userId } = req.user;

  try {
    const result = await pool.query(
      `SELECT id, session_id, created_at, expires_at, ip_address
       FROM active_sessions
       WHERE user_id = $1 AND expires_at > NOW()
       ORDER BY created_at DESC`,
      [userId]
    );

    return res.status(200).json({ success: true, sessions: result.rows });
  } catch (err) {
    console.error('Get sessions error:', err);
    return res.status(500).json({ success: false, message: 'Failed to retrieve sessions.' });
  }
}

module.exports = { getProfile, updateProfile, getLoginHistory, getActiveSessions };
