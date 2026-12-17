const { createApp } = require('./app');
const app = createApp({ secret: process.env.JWT_SECRET, adminPassword: process.env.ADMIN_PASSWORD });
app.listen(3000, '127.0.0.1', () => console.log('AccessGuard running on http://localhost:3000'));
