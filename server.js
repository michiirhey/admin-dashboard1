const express = require('express');
const cors = require('cors');
const bcrypt = require('bcrypt');
const { v4: uuidv4 } = require('uuid');

const app = express();
const PORT = process.env.PORT || 4000;

app.use(cors());
app.use(express.json());
app.use(express.static('public'));


const admins = [];
const appUsers = [];


const findAdminByEmail = (email) => admins.find(a => a.email === email);


app.post('/api/signup', async (req, res) => {
  const { username, email, password, role } = req.body;
  if (!username || !email || !password) return res.status(400).json({ error: 'Missing fields' });
  if (findAdminByEmail(email)) return res.status(400).json({ error: 'Email already used' });

  const hash = await bcrypt.hash(password, 10);
  const admin = { id: uuidv4(), username, email, passwordHash: hash, role: role || 'admin', createdAt: new Date().toISOString(), meta: {} };
  admins.push(admin);

  const { passwordHash, ...safe } = admin;
  res.json({ ok: true, admin: safe });
});


app.post('/api/login', async (req, res) => {
  const { email, password } = req.body;
  const admin = findAdminByEmail(email);
  if (!admin) return res.status(401).json({ error: 'Invalid credentials' });

  const match = await bcrypt.compare(password, admin.passwordHash);
  if (!match) return res.status(401).json({ error: 'Invalid credentials' });

  const token = uuidv4();
  admin._token = token;
  res.json({ ok: true, token, admin: { id: admin.id, username: admin.username, email: admin.email, role: admin.role } });
});


function requireAuth(req, res, next) {
  const token = req.headers['x-auth-token'];
  if (!token) return res.status(401).json({ error: 'No token' });
  const admin = admins.find(a => a._token === token);
  if (!admin) return res.status(401).json({ error: 'Invalid token' });
  req.admin = admin;
  next();
}


app.get('/api/users', requireAuth, (req, res) => res.json({ ok: true, users: appUsers }));

app.post('/api/users', requireAuth, (req, res) => {
  const { name, email } = req.body;
  if (!name || !email) return res.status(400).json({ error: 'Missing fields' });
  const user = { id: uuidv4(), name, email, createdAt: new Date().toISOString() };
  appUsers.push(user);
  res.json({ ok: true, user });
});

app.delete('/api/users/:id', requireAuth, (req, res) => {
  const idx = appUsers.findIndex(u => u.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: 'Not found' });
  appUsers.splice(idx, 1);
  res.json({ ok: true });
});

app.listen(PORT, () => console.log(`Server running on http://localhost:${PORT}`));
