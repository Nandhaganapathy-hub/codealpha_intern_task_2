const rateLimit = require('express-rate-limit');
const pool = require('../config/db');

/**
 * General API rate limiter — prevents brute force on all endpoints
 */
const generalLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 200,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    error: 'RATE_LIMIT',
    message: 'Too many requests. Please try again later.'
  }
});

/**
 * Login-specific rate limiter — 5 attempts per 15 minutes
 */
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  skipSuccessfulRequests: true,
  standardHeaders: true,
  legacyHeaders: false,
  handler: async (req, res) => {
    const ip = req.ip || req.headers['x-forwarded-for'] || 'unknown';
    const username = req.body?.username || 'unknown';

    // Log to security_logs
    try {
      await pool.query(
        `INSERT INTO security_logs (event_type, description, severity, username, ip_address)
         VALUES ($1, $2, $3, $4, $5)`,
        [
          'BRUTE_FORCE_BLOCKED',
          `Excessive login attempts detected for user: ${username}`,
          'critical',
          username,
          ip
        ]
      );
    } catch (err) {
      console.error('Failed to log brute force attempt:', err.message);
    }

    console.warn(`🚨 Brute force blocked: ${username} from ${ip}`);

    res.status(429).json({
      success: false,
      error: 'TOO_MANY_ATTEMPTS',
      message: '⚠️ Too many failed login attempts. Please wait 15 minutes before trying again.'
    });
  }
});

/**
 * Registration rate limiter — prevent mass registration
 */
const registerLimiter = rateLimit({
  windowMs: 60 * 60 * 1000, // 1 hour
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    error: 'RATE_LIMIT',
    message: 'Too many registration attempts. Please try again later.'
  }
});

module.exports = { generalLimiter, loginLimiter, registerLimiter };
