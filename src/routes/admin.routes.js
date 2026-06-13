const express = require('express');
const router = express.Router();
const {
  getDashboardStats,
  getAllUsers,
  getLoginHistory,
  getInjectionLogs,
  getSecurityLogs,
  getActiveSessions,
  toggleUserStatus
} = require('../controllers/admin.controller');
const { authenticateToken, requireAdmin } = require('../middleware/authMiddleware');

// All admin routes require valid JWT + admin role
router.use(authenticateToken);
router.use(requireAdmin);

router.get('/stats', getDashboardStats);
router.get('/users', getAllUsers);
router.put('/users/:userId/toggle', toggleUserStatus);
router.get('/login-history', getLoginHistory);
router.get('/injection-logs', getInjectionLogs);
router.get('/security-logs', getSecurityLogs);
router.get('/sessions', getActiveSessions);

module.exports = router;
