const jwt = require('jsonwebtoken');
const pool = require('../config/db');

/**
 * Verify JWT token and attach user info to req.user
 * Validates that the session still exists in the database.
 */
async function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.startsWith('Bearer ')
    ? authHeader.slice(7)
    : null;

  if (!token) {
    return res.status(401).json({
      success: false,
      error: 'NO_TOKEN',
      message: 'Access denied. No capability token provided.'
    });
  }

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    // Verify session is still active in the database
    const sessionResult = await pool.query(
      `SELECT id FROM active_sessions
       WHERE session_id = $1 AND user_id = $2 AND expires_at > NOW()`,
      [decoded.sessionId, decoded.userId]
    );

    if (sessionResult.rows.length === 0) {
      return res.status(401).json({
        success: false,
        error: 'INVALID_SESSION',
        message: 'Session expired or revoked. Please log in again.'
      });
    }

    // Check if user is still active
    const userResult = await pool.query(
      `SELECT id, username, role, is_active FROM users WHERE id = $1`,
      [decoded.userId]
    );

    if (!userResult.rows[0] || !userResult.rows[0].is_active) {
      return res.status(401).json({
        success: false,
        error: 'USER_INACTIVE',
        message: 'Account is inactive. Contact administrator.'
      });
    }

    req.user = {
      userId: decoded.userId,
      username: decoded.username,
      role: decoded.role,
      sessionId: decoded.sessionId
    };

    next();
  } catch (err) {
    if (err.name === 'TokenExpiredError') {
      return res.status(401).json({
        success: false,
        error: 'TOKEN_EXPIRED',
        message: 'Capability token has expired. Please log in again.'
      });
    }
    if (err.name === 'JsonWebTokenError') {
      return res.status(401).json({
        success: false,
        error: 'INVALID_TOKEN',
        message: 'Invalid capability token.'
      });
    }
    console.error('Auth middleware error:', err);
    return res.status(500).json({ success: false, message: 'Authentication error.' });
  }
}

/**
 * Middleware to require admin role.
 * Must be used AFTER authenticateToken.
 */
function requireAdmin(req, res, next) {
  if (!req.user || req.user.role !== 'admin') {
    return res.status(403).json({
      success: false,
      error: 'FORBIDDEN',
      message: 'Access denied. Administrator privileges required.'
    });
  }
  next();
}

module.exports = { authenticateToken, requireAdmin };
