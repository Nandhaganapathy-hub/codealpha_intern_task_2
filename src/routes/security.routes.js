const express = require('express');
const router = express.Router();
const { getSecurityStatus, getMonitoringFeed, getAlerts } = require('../controllers/security.controller');
const { authenticateToken, requireAdmin } = require('../middleware/authMiddleware');

router.get('/status', authenticateToken, getSecurityStatus);
router.get('/alerts', authenticateToken, requireAdmin, getAlerts);
router.get('/monitoring', authenticateToken, requireAdmin, getMonitoringFeed);

module.exports = router;
