const pool = require('../config/db');

// ============================================================
// SQL INJECTION DETECTION PATTERNS
// ============================================================
const INJECTION_PATTERNS = [
  { pattern: /'\s*OR\s*'?1'?\s*=\s*'?1/i,        type: 'TAUTOLOGY',       description: "Classic OR 1=1 bypass" },
  { pattern: /'\s*OR\s*'?.*'?\s*=\s*'?/i,         type: 'TAUTOLOGY',       description: "OR-based tautology" },
  { pattern: /UNION\s+(ALL\s+)?SELECT/i,           type: 'UNION_SELECT',    description: "UNION SELECT injection" },
  { pattern: /DROP\s+TABLE/i,                      type: 'DDL_ATTACK',      description: "DROP TABLE command" },
  { pattern: /DROP\s+DATABASE/i,                   type: 'DDL_ATTACK',      description: "DROP DATABASE command" },
  { pattern: /ALTER\s+TABLE/i,                     type: 'DDL_ATTACK',      description: "ALTER TABLE command" },
  { pattern: /CREATE\s+TABLE/i,                    type: 'DDL_ATTACK',      description: "CREATE TABLE command" },
  { pattern: /TRUNCATE\s+TABLE/i,                  type: 'DDL_ATTACK',      description: "TRUNCATE TABLE command" },
  { pattern: /INSERT\s+INTO/i,                     type: 'DML_ATTACK',      description: "INSERT INTO injection" },
  { pattern: /DELETE\s+FROM/i,                     type: 'DML_ATTACK',      description: "DELETE FROM injection" },
  { pattern: /UPDATE\s+\w+\s+SET/i,               type: 'DML_ATTACK',      description: "UPDATE SET injection" },
  { pattern: /--\s*/,                              type: 'COMMENT_ATTACK',  description: "SQL comment (--)" },
  { pattern: /\/\*[\s\S]*?\*\//,                  type: 'COMMENT_ATTACK',  description: "SQL block comment" },
  { pattern: /#\s*$/m,                             type: 'COMMENT_ATTACK',  description: "SQL hash comment" },
  { pattern: /xp_cmdshell/i,                      type: 'EXEC_ATTACK',     description: "xp_cmdshell execution" },
  { pattern: /EXEC\s*\(/i,                         type: 'EXEC_ATTACK',     description: "SQL EXEC call" },
  { pattern: /EXECUTE\s*\(/i,                      type: 'EXEC_ATTACK',     description: "SQL EXECUTE call" },
  { pattern: /CAST\s*\(.*AS\s+/i,                 type: 'TYPE_CASTING',    description: "CAST type conversion" },
  { pattern: /CONVERT\s*\(/i,                      type: 'TYPE_CASTING',    description: "CONVERT function" },
  { pattern: /SLEEP\s*\(\d+\)/i,                  type: 'TIME_BASED',      description: "Time-based blind (SLEEP)" },
  { pattern: /BENCHMARK\s*\(/i,                    type: 'TIME_BASED',      description: "Time-based blind (BENCHMARK)" },
  { pattern: /WAITFOR\s+DELAY/i,                   type: 'TIME_BASED',      description: "Time-based blind (WAITFOR)" },
  { pattern: /0x[0-9a-fA-F]+/,                    type: 'HEX_ENCODING',    description: "Hex-encoded payload" },
  { pattern: /CHAR\s*\(\d+\)/i,                    type: 'CHAR_ENCODING',   description: "CHAR() obfuscation" },
  { pattern: /INFORMATION_SCHEMA/i,               type: 'SCHEMA_PROBE',    description: "Schema enumeration" },
  { pattern: /SYS\.(TABLES|COLUMNS|OBJECTS)/i,    type: 'SCHEMA_PROBE',    description: "System table probe" },
  { pattern: /LOAD_FILE\s*\(/i,                    type: 'FILE_ACCESS',     description: "File read attempt" },
  { pattern: /INTO\s+OUTFILE/i,                    type: 'FILE_ACCESS',     description: "File write attempt" },
  { pattern: /INTO\s+DUMPFILE/i,                   type: 'FILE_ACCESS',     description: "File dump attempt" },
  { pattern: /HAVING\s+\d+\s*=\s*\d+/i,           type: 'ERROR_BASED',     description: "HAVING error-based injection" },
  { pattern: /GROUP\s+BY\s+.*HAVING/i,             type: 'ERROR_BASED',     description: "GROUP BY HAVING injection" },
];

/**
 * Extract all string values from a request object recursively.
 */
function extractValues(obj, values = []) {
  if (!obj) return values;
  for (const val of Object.values(obj)) {
    if (typeof val === 'string') {
      values.push(val);
    } else if (typeof val === 'object' && val !== null) {
      extractValues(val, values);
    }
  }
  return values;
}

/**
 * Scan a string for SQL injection patterns.
 * Returns { detected: boolean, match: object | null }
 */
function scanForInjection(value) {
  for (const { pattern, type, description } of INJECTION_PATTERNS) {
    if (pattern.test(value)) {
      return { detected: true, type, description, matched: value };
    }
  }
  return { detected: false };
}

/**
 * Log SQL injection attempt to the database.
 */
async function logInjectionAttempt({ payload, type, endpoint, method, ip, userAgent, username }) {
  try {
    await pool.query(
      `INSERT INTO sql_injection_logs (attack_payload, attack_type, endpoint, method, ip_address, user_agent, username)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [payload, type, endpoint, method, ip, userAgent, username || null]
    );

    // Also write to security_logs for the monitoring dashboard
    await pool.query(
      `INSERT INTO security_logs (event_type, description, severity, username, ip_address, metadata)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [
        'SQL_INJECTION_ATTEMPT',
        `SQL injection detected: ${type} — ${payload.substring(0, 100)}`,
        'critical',
        username || null,
        ip,
        JSON.stringify({ type, endpoint, method })
      ]
    );
  } catch (err) {
    console.error('Failed to log injection attempt:', err.message);
  }
}

/**
 * Express middleware — SQL Injection Detector
 * Scans body, query, and params for injection patterns.
 */
async function sqlInjectionDetector(req, res, next) {
  const sources = [req.body, req.query, req.params];
  const allValues = sources.flatMap(src => extractValues(src));
  const endpoint = req.originalUrl;
  const method = req.method;
  const ip = req.ip || req.headers['x-forwarded-for'] || 'unknown';
  const userAgent = req.headers['user-agent'] || 'unknown';
  const username = req.body?.username || null;

  for (const value of allValues) {
    const result = scanForInjection(value);

    if (result.detected) {
      // Log the attack asynchronously (don't block the response)
      logInjectionAttempt({
        payload: value,
        type: result.type,
        endpoint,
        method,
        ip,
        userAgent,
        username
      }).catch(() => {});

      console.warn(`🚨 SQL Injection blocked: [${result.type}] "${value.substring(0, 80)}" from ${ip}`);

      return res.status(403).json({
        success: false,
        error: 'INJECTION_DETECTED',
        message: '⚠️ SQL injection attempt detected and blocked. This incident has been logged.',
        type: result.type,
        description: result.description
      });
    }
  }

  next();
}

module.exports = { sqlInjectionDetector, scanForInjection, INJECTION_PATTERNS };
