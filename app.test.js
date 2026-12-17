const test = require('node:test');
const assert = require('node:assert');
const { createApp } = require('./app');

test('roles, audit access and lockout', async t => {
  const server = createApp({ dbFile: ':memory:', adminPassword: 'Admin@12345' }).listen(0);
  t.after(() => server.close());
  const call = async (method, path, body, token) => {
    const r = await fetch(`http://127.0.0.1:${server.address().port}${path}`, {
      method,
      headers: { 'Content-Type': 'application/json', ...(token && { Authorization: `Bearer ${token}` }) },
      body: body && JSON.stringify(body),
    });
    return { status: r.status, data: await r.json() };
  };
  const login = (username, password) => call('POST', '/login', { username, password });
  const asha = { username: 'asha', password: 'Asha@12345' };

  assert.equal((await call('POST', '/register', asha)).status, 201);
  const user = (await login('asha', asha.password)).data.token;
  assert.equal((await call('GET', '/audit', null, user)).status, 403);
  assert.equal((await call('GET', '/profile')).status, 401);

  const admin = (await login('admin', 'Admin@12345')).data.token;
  assert.equal((await call('PUT', '/users/asha/role', { role: 'Auditor' }, admin)).status, 200);
  assert.equal((await call('GET', '/audit', null, user)).status, 200);

  for (let i = 0; i < 5; i++) assert.equal((await login('asha', 'wrong-password')).status, 401);
  assert.equal((await login('asha', asha.password)).status, 423);
});
