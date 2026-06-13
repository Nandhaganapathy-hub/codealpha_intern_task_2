const pool = require('../config/db');

// ============================================================
// SECURITY STATUS (for current user)
// ============================================================
async function getSecurityStatus(req, res) {
  const { userId, username } = req.user;

  try {
    const [sessionCount, recentLogins, recentAlerts] = await Promise.all([
      pool.query(
        `SELECT COUNT(*) as total FROM active_sessions
         WHERE user_id = $1 AND expires_at > NOW()`,
        [userId]
      ),
      pool.query(
        `SELECT login_time, status, ip_address, failure_reason
         FROM login_history
         WHERE username = $1
         ORDER BY login_time DESC LIMIT 5`,
        [username]
      ),
      pool.query(
        `SELECT event_type, description, severity, timestamp
         FROM security_logs
         WHERE username = $1
         ORDER BY timestamp DESC LIMIT 10`,
        [username]
      )
    ]);

    return res.status(200).json({
      success: true,
      status: {
        activeSessions: parseInt(sessionCount.rows[0].total),
        encryptionEnabled: true,
        jwtProtected: true,
        sqlInjectionProtected: true,
        recentLogins: recentLogins.rows,
        recentAlerts: recentAlerts.rows
      }
    });
  } catch (err) {
    console.error('Security status error:', err);
    return res.status(500).json({ success: false, message: 'Failed to retrieve security status.' });
  }
}

// ============================================================
// REAL-TIME MONITORING FEED (admin)
// ============================================================
async function getMonitoringFeed(req, res) {
  try {
    const [recentLogins, recentAttacks, recentAlerts, systemStatus] = await Promise.all([
      pool.query(`
        SELECT lh.username, lh.login_time, lh.status, lh.ip_address
        FROM login_history lh
        ORDER BY login_time DESC LIMIT 10
      `),
      pool.query(`
        SELECT attack_payload, attack_type, endpoint, ip_address, username, detection_time
        FROM sql_injection_logs
        ORDER BY detection_time DESC LIMIT 10
      `),
      pool.query(`
        SELECT event_type, description, severity, username, ip_address, timestamp
        FROM security_logs
        WHERE severity IN ('warning', 'critical')
        ORDER BY timestamp DESC LIMIT 10
      `),
      pool.query(`
        SELECT
          (SELECT COUNT(*) FROM users WHERE is_active = TRUE) as active_users,
          (SELECT COUNT(*) FROM active_sessions WHERE expires_at > NOW()) as active_sessions,
          (SELECT COUNT(*) FROM sql_injection_logs WHERE detection_time > NOW() - INTERVAL '1 hour') as attacks_last_hour,
          (SELECT COUNT(*) FROM security_logs WHERE severity = 'critical' AND timestamp > NOW() - INTERVAL '1 hour') as critical_alerts_last_hour
      `)
    ]);

    return res.status(200).json({
      success: true,
      feed: {
        recentLogins: recentLogins.rows,
        recentAttacks: recentAttacks.rows,
        recentAlerts: recentAlerts.rows,
        systemStatus: systemStatus.rows[0]
      }
    });
  } catch (err) {
    console.error('Monitoring feed error:', err);
    return res.status(500).json({ success: false, message: 'Failed to retrieve monitoring feed.' });
  }
}

// ============================================================
// ALERT SUMMARY
// ============================================================
async function getAlerts(req, res) {
  try {
    const result = await pool.query(`
      SELECT id, event_type, description, severity, username, ip_address, timestamp
      FROM security_logs
      WHERE severity IN ('warning', 'critical')
        AND timestamp > NOW() - INTERVAL '24 hours'
      ORDER BY timestamp DESC
      LIMIT 50
    `);

    const injectionAlerts = await pool.query(`
      SELECT id, attack_type, ip_address, username, detection_time
      FROM sql_injection_logs
      WHERE detection_time > NOW() - INTERVAL '24 hours'
      ORDER BY detection_time DESC
      LIMIT 20
    `);

    return res.status(200).json({
      success: true,
      alerts: result.rows,
      injectionAlerts: injectionAlerts.rows
    });
  } catch (err) {
    console.error('Alerts error:', err);
    return res.status(500).json({ success: false, message: 'Failed to retrieve alerts.' });
  }
}

module.exports = { getSecurityStatus, getMonitoringFeed, getAlerts };
