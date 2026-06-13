const pool = require('../config/db');
const { decrypt } = require('../config/crypto');

// ============================================================
// DASHBOARD STATS
// ============================================================
async function getDashboardStats(req, res) {
  try {
    const [usersResult, loginStats, injectionCount, activeSessionsCount, alertCount] =
      await Promise.all([
        pool.query('SELECT COUNT(*) as total FROM users WHERE role = $1', ['user']),
        pool.query(`
          SELECT
            COUNT(*) FILTER (WHERE status = 'success') as successful_logins,
            COUNT(*) FILTER (WHERE status = 'failed') as failed_logins
          FROM login_history
          WHERE login_time > NOW() - INTERVAL '24 hours'
        `),
        pool.query(`SELECT COUNT(*) as total FROM sql_injection_logs
                    WHERE detection_time > NOW() - INTERVAL '24 hours'`),
        pool.query(`SELECT COUNT(*) as total FROM active_sessions WHERE expires_at > NOW()`),
        pool.query(`SELECT COUNT(*) as total FROM security_logs
                    WHERE severity = 'critical' AND timestamp > NOW() - INTERVAL '24 hours'`)
      ]);

    return res.status(200).json({
      success: true,
      stats: {
        totalUsers: parseInt(usersResult.rows[0].total),
        successfulLogins: parseInt(loginStats.rows[0].successful_logins),
        failedLogins: parseInt(loginStats.rows[0].failed_logins),
        activeSessions: parseInt(activeSessionsCount.rows[0].total),
        sqlInjectionAttempts: parseInt(injectionCount.rows[0].total),
        securityAlerts: parseInt(alertCount.rows[0].total)
      }
    });
  } catch (err) {
    console.error('Dashboard stats error:', err);
    return res.status(500).json({ success: false, message: 'Failed to load dashboard stats.' });
  }
}

// ============================================================
// GET ALL USERS (with decrypted fields for admin)
// ============================================================
async function getAllUsers(req, res) {
  const { search, page = 1, limit = 20 } = req.query;
  const offset = (parseInt(page) - 1) * parseInt(limit);

  try {
    let query = `
      SELECT id, full_name, username, email_encrypted, phone_encrypted, role, is_active, created_at,
             failed_login_attempts
      FROM users
    `;
    const params = [];

    if (search) {
      params.push(`%${search.toLowerCase()}%`);
      query += ` WHERE LOWER(username) LIKE $1 OR LOWER(full_name) LIKE $1`;
    }

    query += ` ORDER BY created_at DESC LIMIT $${params.length + 1} OFFSET $${params.length + 2}`;
    params.push(parseInt(limit), offset);

    const result = await pool.query(query, params);

    const countQuery = search
      ? `SELECT COUNT(*) FROM users WHERE LOWER(username) LIKE $1 OR LOWER(full_name) LIKE $1`
      : 'SELECT COUNT(*) FROM users';
    const countParams = search ? [`%${search.toLowerCase()}%`] : [];
    const countResult = await pool.query(countQuery, countParams);

    // Decrypt email for admin display
    const users = result.rows.map(u => ({
      id: u.id,
      fullName: u.full_name,
      username: u.username,
      email: u.email_encrypted ? decrypt(u.email_encrypted) : null,
      emailEncrypted: u.email_encrypted,
      phone: u.phone_encrypted ? decrypt(u.phone_encrypted) : null,
      phoneEncrypted: u.phone_encrypted,
      role: u.role,
      isActive: u.is_active,
      failedLoginAttempts: u.failed_login_attempts,
      createdAt: u.created_at
    }));

    return res.status(200).json({
      success: true,
      users,
      total: parseInt(countResult.rows[0].count),
      page: parseInt(page),
      limit: parseInt(limit)
    });
  } catch (err) {
    console.error('Get all users error:', err);
    return res.status(500).json({ success: false, message: 'Failed to retrieve users.' });
  }
}

// ============================================================
// GET LOGIN HISTORY (admin)
// ============================================================
async function getLoginHistory(req, res) {
  const { page = 1, limit = 50, status, dateFrom, dateTo } = req.query;
  const offset = (parseInt(page) - 1) * parseInt(limit);

  try {
    let conditions = [];
    let params = [];

    if (status) {
      params.push(status);
      conditions.push(`lh.status = $${params.length}`);
    }
    if (dateFrom) {
      params.push(dateFrom);
      conditions.push(`lh.login_time >= $${params.length}`);
    }
    if (dateTo) {
      params.push(dateTo);
      conditions.push(`lh.login_time <= $${params.length}`);
    }

    const where = conditions.length ? `WHERE ${conditions.join(' AND ')}` : '';

    const result = await pool.query(
      `SELECT id, username, login_time, status, ip_address, failure_reason
       FROM login_history lh
       ${where}
       ORDER BY login_time DESC
       LIMIT $${params.length + 1} OFFSET $${params.length + 2}`,
      [...params, parseInt(limit), offset]
    );

    const countResult = await pool.query(
      `SELECT COUNT(*) FROM login_history lh ${where}`, params
    );

    return res.status(200).json({
      success: true,
      history: result.rows,
      total: parseInt(countResult.rows[0].count)
    });
  } catch (err) {
    console.error('Admin login history error:', err);
    return res.status(500).json({ success: false, message: 'Failed to retrieve login history.' });
  }
}

// ============================================================
// GET SQL INJECTION LOGS (admin)
// ============================================================
async function getInjectionLogs(req, res) {
  const { page = 1, limit = 50, dateFrom, dateTo } = req.query;
  const offset = (parseInt(page) - 1) * parseInt(limit);

  try {
    let conditions = [];
    let params = [];

    if (dateFrom) { params.push(dateFrom); conditions.push(`detection_time >= $${params.length}`); }
    if (dateTo)   { params.push(dateTo);   conditions.push(`detection_time <= $${params.length}`); }

    const where = conditions.length ? `WHERE ${conditions.join(' AND ')}` : '';

    const result = await pool.query(
      `SELECT id, attack_payload, attack_type, endpoint, method, ip_address, username, detection_time, status
       FROM sql_injection_logs
       ${where}
       ORDER BY detection_time DESC
       LIMIT $${params.length + 1} OFFSET $${params.length + 2}`,
      [...params, parseInt(limit), offset]
    );

    const countResult = await pool.query(
      `SELECT COUNT(*) FROM sql_injection_logs ${where}`, params
    );

    return res.status(200).json({
      success: true,
      logs: result.rows,
      total: parseInt(countResult.rows[0].count)
    });
  } catch (err) {
    console.error('Injection logs error:', err);
    return res.status(500).json({ success: false, message: 'Failed to retrieve injection logs.' });
  }
}

// ============================================================
// GET SECURITY LOGS (admin)
// ============================================================
async function getSecurityLogs(req, res) {
  const { page = 1, limit = 50, severity, eventType, dateFrom, dateTo } = req.query;
  const offset = (parseInt(page) - 1) * parseInt(limit);

  try {
    let conditions = [];
    let params = [];

    if (severity)  { params.push(severity);  conditions.push(`severity = $${params.length}`); }
    if (eventType) { params.push(eventType); conditions.push(`event_type = $${params.length}`); }
    if (dateFrom)  { params.push(dateFrom);  conditions.push(`timestamp >= $${params.length}`); }
    if (dateTo)    { params.push(dateTo);    conditions.push(`timestamp <= $${params.length}`); }

    const where = conditions.length ? `WHERE ${conditions.join(' AND ')}` : '';

    const result = await pool.query(
      `SELECT id, event_type, description, severity, username, ip_address, timestamp
       FROM security_logs
       ${where}
       ORDER BY timestamp DESC
       LIMIT $${params.length + 1} OFFSET $${params.length + 2}`,
      [...params, parseInt(limit), offset]
    );

    const countResult = await pool.query(
      `SELECT COUNT(*) FROM security_logs ${where}`, params
    );

    return res.status(200).json({
      success: true,
      logs: result.rows,
      total: parseInt(countResult.rows[0].count)
    });
  } catch (err) {
    console.error('Security logs error:', err);
    return res.status(500).json({ success: false, message: 'Failed to retrieve security logs.' });
  }
}

// ============================================================
// GET ACTIVE SESSIONS (admin)
// ============================================================
async function getActiveSessions(req, res) {
  try {
    const result = await pool.query(
      `SELECT s.id, s.session_id, s.created_at, s.expires_at, s.ip_address,
              u.username, u.full_name, u.role
       FROM active_sessions s
       JOIN users u ON s.user_id = u.id
       WHERE s.expires_at > NOW()
       ORDER BY s.created_at DESC`
    );

    return res.status(200).json({ success: true, sessions: result.rows });
  } catch (err) {
    console.error('Active sessions error:', err);
    return res.status(500).json({ success: false, message: 'Failed to retrieve sessions.' });
  }
}

// ============================================================
// TOGGLE USER ACTIVE STATUS (admin)
// ============================================================
async function toggleUserStatus(req, res) {
  const { userId } = req.params;
  const { username: adminUsername } = req.user;

  try {
    const result = await pool.query(
      `UPDATE users SET is_active = NOT is_active WHERE id = $1
       RETURNING id, username, is_active`,
      [userId]
    );

    if (!result.rows[0]) {
      return res.status(404).json({ success: false, message: 'User not found.' });
    }

    const { username, is_active } = result.rows[0];

    await pool.query(
      `INSERT INTO security_logs (event_type, description, severity, username)
       VALUES ($1, $2, $3, $4)`,
      [
        is_active ? 'USER_ACTIVATED' : 'USER_DEACTIVATED',
        `Admin ${adminUsername} ${is_active ? 'activated' : 'deactivated'} user: ${username}`,
        'warning',
        adminUsername
      ]
    );

    return res.status(200).json({
      success: true,
      message: `User ${username} has been ${is_active ? 'activated' : 'deactivated'}.`,
      isActive: is_active
    });
  } catch (err) {
    console.error('Toggle user status error:', err);
    return res.status(500).json({ success: false, message: 'Failed to update user status.' });
  }
}

module.exports = {
  getDashboardStats,
  getAllUsers,
  getLoginHistory,
  getInjectionLogs,
  getSecurityLogs,
  getActiveSessions,
  toggleUserStatus
};
