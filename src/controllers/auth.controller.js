const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');
const validator = require('validator');
const pool = require('../config/db');
const { encrypt, decrypt } = require('../config/crypto');

// ============================================================
// REGISTER
// ============================================================
async function register(req, res) {
  const { fullName, username, email, phone, password } = req.body;
  const ip = req.ip || req.headers['x-forwarded-for'] || 'unknown';

  // --- Validation ---
  if (!fullName || !username || !email || !password) {
    return res.status(400).json({ success: false, message: 'Full name, username, email, and password are required.' });
  }

  if (!validator.isEmail(email)) {
    return res.status(400).json({ success: false, message: 'Invalid email address format.' });
  }

  if (username.length < 3 || username.length > 50) {
    return res.status(400).json({ success: false, message: 'Username must be 3–50 characters.' });
  }

  if (!/^[a-zA-Z0-9_]+$/.test(username)) {
    return res.status(400).json({ success: false, message: 'Username may only contain letters, numbers, and underscores.' });
  }

  if (password.length < 8) {
    return res.status(400).json({ success: false, message: 'Password must be at least 8 characters.' });
  }

  if (!/(?=.*[A-Z])(?=.*[0-9])(?=.*[^A-Za-z0-9])/.test(password)) {
    return res.status(400).json({
      success: false,
      message: 'Password must contain at least one uppercase letter, one number, and one special character.'
    });
  }

  if (phone && !validator.isMobilePhone(phone, 'any', { strictMode: false })) {
    return res.status(400).json({ success: false, message: 'Invalid phone number format.' });
  }

  try {
    // --- Check for duplicate username ---
    const existingUser = await pool.query(
      'SELECT id FROM users WHERE username = $1',
      [username.toLowerCase()]
    );

    if (existingUser.rows.length > 0) {
      return res.status(409).json({ success: false, message: 'Username already taken.' });
    }

    // --- AES-256 Encrypt sensitive fields ---
    const emailEncrypted = encrypt(email.toLowerCase());
    const phoneEncrypted = phone ? encrypt(phone) : null;

    // --- Hash password with bcrypt (12 rounds) ---
    const passwordHash = await bcrypt.hash(password, 12);

    // --- Insert user ---
    const result = await pool.query(
      `INSERT INTO users (id, full_name, username, email_encrypted, phone_encrypted, password_hash)
       VALUES ($1, $2, $3, $4, $5, $6)
       RETURNING id, username, full_name, created_at`,
      [uuidv4(), fullName.trim(), username.toLowerCase(), emailEncrypted, phoneEncrypted, passwordHash]
    );

    const user = result.rows[0];

    // --- Log registration ---
    await pool.query(
      `INSERT INTO security_logs (event_type, description, severity, username, ip_address)
       VALUES ($1, $2, $3, $4, $5)`,
      ['USER_REGISTERED', `New user registered: ${username}`, 'info', username, ip]
    );

    return res.status(201).json({
      success: true,
      message: 'Registration successful! You can now log in.',
      user: { id: user.id, username: user.username, fullName: user.full_name }
    });

  } catch (err) {
    console.error('Register error:', err);
    return res.status(500).json({ success: false, message: 'Registration failed. Please try again.' });
  }
}

// ============================================================
// LOGIN
// ============================================================
async function login(req, res) {
  const { username, password } = req.body;
  const ip = req.ip || req.headers['x-forwarded-for'] || 'unknown';
  const userAgent = req.headers['user-agent'] || 'unknown';

  if (!username || !password) {
    return res.status(400).json({ success: false, message: 'Username and password are required.' });
  }

  try {
    const result = await pool.query(
      `SELECT id, username, full_name, password_hash, role, is_active, failed_login_attempts, locked_until
       FROM users WHERE username = $1`,
      [username.toLowerCase()]
    );

    const user = result.rows[0];

    // --- Log login attempt ---
    async function logLogin(status, failureReason = null) {
      await pool.query(
        `INSERT INTO login_history (username, user_id, status, ip_address, user_agent, failure_reason)
         VALUES ($1, $2, $3, $4, $5, $6)`,
        [username, user?.id || null, status, ip, userAgent, failureReason]
      );
    }

    if (!user) {
      await logLogin('failed', 'User not found');
      return res.status(401).json({ success: false, message: 'Invalid username or password.' });
    }

    // --- Check account lockout ---
    if (user.locked_until && new Date(user.locked_until) > new Date()) {
      const remainingMs = new Date(user.locked_until) - new Date();
      const remainingMin = Math.ceil(remainingMs / 60000);
      await logLogin('blocked', 'Account locked');
      return res.status(423).json({
        success: false,
        error: 'ACCOUNT_LOCKED',
        message: `Account is locked. Try again in ${remainingMin} minute(s).`
      });
    }

    if (!user.is_active) {
      await logLogin('blocked', 'Account inactive');
      return res.status(403).json({ success: false, message: 'Account has been deactivated.' });
    }

    // --- Verify password ---
    const passwordMatch = await bcrypt.compare(password, user.password_hash);

    if (!passwordMatch) {
      // Increment failed attempts
      const attempts = user.failed_login_attempts + 1;
      const lockUntil = attempts >= 5
        ? new Date(Date.now() + parseInt(process.env.LOCKOUT_DURATION_MINUTES || 15) * 60 * 1000)
        : null;

      await pool.query(
        `UPDATE users SET failed_login_attempts = $1, locked_until = $2 WHERE id = $3`,
        [attempts, lockUntil, user.id]
      );

      await logLogin('failed', 'Wrong password');

      if (lockUntil) {
        // Log security event for lockout
        await pool.query(
          `INSERT INTO security_logs (event_type, description, severity, username, ip_address)
           VALUES ($1, $2, $3, $4, $5)`,
          ['ACCOUNT_LOCKED', `Account locked after 5 failed attempts: ${username}`, 'warning', username, ip]
        );
        return res.status(423).json({
          success: false,
          error: 'ACCOUNT_LOCKED',
          message: 'Too many failed attempts. Account locked for 15 minutes.'
        });
      }

      return res.status(401).json({
        success: false,
        message: `Invalid username or password. ${5 - attempts} attempt(s) remaining.`
      });
    }

    // --- Successful login — reset failed attempts ---
    await pool.query(
      `UPDATE users SET failed_login_attempts = 0, locked_until = NULL WHERE id = $1`,
      [user.id]
    );

    // --- Generate session ID and JWT ---
    const sessionId = uuidv4();
    const expiresAt = new Date(Date.now() + 2 * 60 * 60 * 1000); // 2 hours

    const token = jwt.sign(
      { userId: user.id, username: user.username, role: user.role, sessionId },
      process.env.JWT_SECRET,
      { expiresIn: process.env.JWT_EXPIRES_IN || '2h' }
    );

    // --- Store session in DB ---
    await pool.query(
      `INSERT INTO active_sessions (user_id, session_id, expires_at, ip_address, user_agent)
       VALUES ($1, $2, $3, $4, $5)`,
      [user.id, sessionId, expiresAt, ip, userAgent]
    );

    await logLogin('success');

    // --- Log security event ---
    await pool.query(
      `INSERT INTO security_logs (event_type, description, severity, username, ip_address)
       VALUES ($1, $2, $3, $4, $5)`,
      ['USER_LOGIN', `Successful login: ${username}`, 'info', username, ip]
    );

    return res.status(200).json({
      success: true,
      message: 'Login successful.',
      token,
      user: {
        id: user.id,
        username: user.username,
        fullName: user.full_name,
        role: user.role
      },
      expiresAt: expiresAt.toISOString()
    });

  } catch (err) {
    console.error('Login error:', err);
    return res.status(500).json({ success: false, message: 'Login failed. Please try again.' });
  }
}

// ============================================================
// LOGOUT
// ============================================================
async function logout(req, res) {
  const { sessionId, userId, username } = req.user;
  const ip = req.ip || req.headers['x-forwarded-for'] || 'unknown';

  try {
    await pool.query(
      `DELETE FROM active_sessions WHERE session_id = $1 AND user_id = $2`,
      [sessionId, userId]
    );

    await pool.query(
      `INSERT INTO security_logs (event_type, description, severity, username, ip_address)
       VALUES ($1, $2, $3, $4, $5)`,
      ['USER_LOGOUT', `User logged out: ${username}`, 'info', username, ip]
    );

    return res.status(200).json({ success: true, message: 'Logged out successfully.' });
  } catch (err) {
    console.error('Logout error:', err);
    return res.status(500).json({ success: false, message: 'Logout failed.' });
  }
}

// ============================================================
// CHANGE PASSWORD
// ============================================================
async function changePassword(req, res) {
  const { currentPassword, newPassword } = req.body;
  const { userId, username, sessionId } = req.user;

  if (!currentPassword || !newPassword) {
    return res.status(400).json({ success: false, message: 'Current and new password are required.' });
  }

  if (newPassword.length < 8 || !/(?=.*[A-Z])(?=.*[0-9])(?=.*[^A-Za-z0-9])/.test(newPassword)) {
    return res.status(400).json({
      success: false,
      message: 'New password must be at least 8 characters with uppercase, number, and special character.'
    });
  }

  try {
    const result = await pool.query('SELECT password_hash FROM users WHERE id = $1', [userId]);
    const user = result.rows[0];

    if (!user) return res.status(404).json({ success: false, message: 'User not found.' });

    const match = await bcrypt.compare(currentPassword, user.password_hash);
    if (!match) {
      return res.status(401).json({ success: false, message: 'Current password is incorrect.' });
    }

    const newHash = await bcrypt.hash(newPassword, 12);
    await pool.query('UPDATE users SET password_hash = $1 WHERE id = $2', [newHash, userId]);

    // Invalidate all sessions (security best practice)
    await pool.query('DELETE FROM active_sessions WHERE user_id = $1', [userId]);

    await pool.query(
      `INSERT INTO security_logs (event_type, description, severity, username)
       VALUES ($1, $2, $3, $4)`,
      ['PASSWORD_CHANGED', `Password changed for user: ${username}`, 'warning', username]
    );

    return res.status(200).json({
      success: true,
      message: 'Password changed successfully. Please log in again.'
    });
  } catch (err) {
    console.error('Change password error:', err);
    return res.status(500).json({ success: false, message: 'Password change failed.' });
  }
}

module.exports = { register, login, logout, changePassword };
