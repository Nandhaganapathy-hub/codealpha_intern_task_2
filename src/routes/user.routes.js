const express = require('express');
const router = express.Router();
const { getProfile, updateProfile, getLoginHistory, getActiveSessions } = require('../controllers/user.controller');
const { authenticateToken } = require('../middleware/authMiddleware');
const { sqlInjectionDetector } = require('../middleware/sqlInjectionDetector');

// All user routes require a valid JWT
router.use(authenticateToken);

router.get('/profile', getProfile);
router.put('/profile', sqlInjectionDetector, updateProfile);
router.get('/login-history', getLoginHistory);
router.get('/sessions', getActiveSessions);

module.exports = router;
