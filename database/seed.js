require('dotenv').config();
const bcrypt = require('bcryptjs');
const { v4: uuidv4 } = require('uuid');
const pool = require('../src/config/db');
const { encrypt } = require('../src/config/crypto');

async function seed() {
  console.log('🌱 Seeding database...');

  try {
    // Check if admin already exists
    const existing = await pool.query(
      "SELECT id FROM users WHERE username = $1",
      [process.env.ADMIN_USERNAME || 'admin']
    );

    if (existing.rows.length > 0) {
      console.log('✅ Admin user already exists. Skipping seed.');
      process.exit(0);
    }

    const passwordHash = await bcrypt.hash(
      process.env.ADMIN_PASSWORD || 'Admin@123',
      12
    );

    const emailEncrypted = encrypt(process.env.ADMIN_EMAIL || 'admin@example.com');
    const phoneEncrypted = encrypt('+1-000-000-0000');

    await pool.query(
      `INSERT INTO users (id, full_name, username, email_encrypted, phone_encrypted, password_hash, role)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [
        uuidv4(),
        'System Administrator',
        process.env.ADMIN_USERNAME || 'admin',
        emailEncrypted,
        phoneEncrypted,
        passwordHash,
        'admin'
      ]
    );

    // Log the seed event
    await pool.query(
      `INSERT INTO security_logs (event_type, description, severity)
       VALUES ($1, $2, $3)`,
      ['SYSTEM_INIT', 'Database seeded with admin account', 'info']
    );

    console.log('✅ Admin user created successfully!');
    console.log(`   Username: ${process.env.ADMIN_USERNAME || 'admin'}`);
    console.log(`   Password: ${process.env.ADMIN_PASSWORD || 'Admin@123'}`);
    console.log('   ⚠️  Change the admin password after first login!');
    process.exit(0);
  } catch (err) {
    console.error('❌ Seed failed:', err.message);
    process.exit(1);
  }
}

seed();
