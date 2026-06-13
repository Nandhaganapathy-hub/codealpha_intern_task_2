require('dotenv').config();
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const { generalLimiter } = require('./src/middleware/rateLimiter');

const authRoutes     = require('./src/routes/auth.routes');
const userRoutes     = require('./src/routes/user.routes');
const adminRoutes    = require('./src/routes/admin.routes');
const securityRoutes = require('./src/routes/security.routes');

const app = express();
const PORT = process.env.PORT || 5000;

// ============================================================
// SECURITY HEADERS (helmet)
// ============================================================
app.use(helmet({
  contentSecurityPolicy: false,  // handled by frontend
  crossOriginEmbedderPolicy: false
}));

// ============================================================
// CORS
// ============================================================
app.use(cors({
  origin: [
    process.env.FRONTEND_URL || 'http://localhost:5173',
    'https://localhost:5173'
  ],
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization'],
  credentials: true
}));

// ============================================================
// BODY PARSING
// ============================================================
app.use(express.json({ limit: '10kb' }));
app.use(express.urlencoded({ extended: true, limit: '10kb' }));

// ============================================================
// TRUST PROXY (for accurate IP behind Render/Heroku)
// ============================================================
app.set('trust proxy', 1);

// ============================================================
// GENERAL RATE LIMITER
// ============================================================
app.use('/api/', generalLimiter);

// ============================================================
// ROUTES
// ============================================================
app.use('/api/auth',     authRoutes);
app.use('/api/users',    userRoutes);
app.use('/api/admin',    adminRoutes);
app.use('/api/security', securityRoutes);

// ============================================================
// HEALTH CHECK
// ============================================================
app.get('/api/health', (req, res) => {
  res.status(200).json({
    success: true,
    status: 'online',
    timestamp: new Date().toISOString(),
    environment: process.env.NODE_ENV,
    security: {
      aes256: 'enabled',
      jwtAuth: 'enabled',
      sqlInjectionDetection: 'enabled',
      rateLimiting: 'enabled',
      helmetHeaders: 'enabled'
    }
  });
});

// ============================================================
// 404 HANDLER
// ============================================================
app.use((req, res) => {
  res.status(404).json({ success: false, message: `Route ${req.method} ${req.url} not found.` });
});

// ============================================================
// GLOBAL ERROR HANDLER
// ============================================================
app.use((err, req, res, next) => {
  console.error('Unhandled error:', err);
  res.status(500).json({
    success: false,
    message: process.env.NODE_ENV === 'production'
      ? 'Internal server error.'
      : err.message
  });
});

// ============================================================
// START SERVER
// ============================================================
app.listen(PORT, () => {
  console.log(`\n🚀 DLP Security Server running on port ${PORT}`);
  console.log(`🌍 Environment: ${process.env.NODE_ENV}`);
  console.log(`🔐 Security: AES-256 | JWT | SQL Detection | Rate Limiting`);
  console.log(`📋 API Health: http://localhost:${PORT}/api/health\n`);
});

module.exports = app;
