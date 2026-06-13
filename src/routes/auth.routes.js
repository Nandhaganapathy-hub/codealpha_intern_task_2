const express = require('express');
const router = express.Router();
const { register, login, logout, changePassword } = require('../controllers/auth.controller');
const { authenticateToken } = require('../middleware/authMiddleware');
const { loginLimiter, registerLimiter } = require('../middleware/rateLimiter');
const { sqlInjectionDetector } = require('../middleware/sqlInjectionDetector');

// Public routes (with injection detection)
router.post('/register', registerLimiter, sqlInjectionDetector, register);
router.post('/login', loginLimiter, sqlInjectionDetector, login);

// Protected routes
router.post('/logout', authenticateToken, logout);
router.put('/change-password', authenticateToken, sqlInjectionDetector, changePassword);

// Token validation check
router.get('/verify', authenticateToken, (req, res) => {
  res.status(200).json({
    success: true,
    message: 'Token is valid.',
    user: req.user
  });
});

module.exports = router;
