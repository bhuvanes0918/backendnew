const express = require('express');
const cors = require('cors');
const bcrypt = require('bcrypt');
const { run, all, get, db } = require('./db');
const { generateToken, authenticate } = require('./auth');
const fs = require('fs');

const app = express();
app.use(cors());
app.use(express.json());

// initialize DB schema
const initSql = fs.readFileSync(__dirname + '/init.sql', 'utf8');
db.exec(initSql, (err) => {
  if (err) console.error('Failed to init DB', err);
  else console.log('Database initialized');
});

// Signup
app.post('/api/signup', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'username & password required' });
  const hashed = await bcrypt.hash(password, 10);
  try {
    const result = await run('INSERT INTO users (username, password) VALUES (?, ?)', [username, hashed]);
    const user = { id: result.id, username };
    const token = generateToken(user);
    res.json({ token, user });
  } catch (err) {
    if (err.message && err.message.includes('UNIQUE')) {
      return res.status(400).json({ error: 'username already exists' });
    }
    console.error(err);
    res.status(500).json({ error: 'server error' });
  }
});

// Login
app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'username & password required' });
  const user = await get('SELECT * FROM users WHERE username = ?', [username]);
  if (!user) return res.status(400).json({ error: 'invalid credentials' });
  const ok = await bcrypt.compare(password, user.password);
  if (!ok) return res.status(400).json({ error: 'invalid credentials' });
  const token = generateToken({ id: user.id, username: user.username });
  res.json({ token, user: { id: user.id, username: user.username } });
});

// Protected routes for notes CRUD
app.get('/api/notes', authenticate, async (req, res) => {
  const rows = await all('SELECT * FROM notes WHERE user_id = ? ORDER BY created_at DESC', [req.user.id]);
  res.json(rows);
});

app.post('/api/notes', authenticate, async (req, res) => {
  const { title, content } = req.body;
  if (!title) return res.status(400).json({ error: 'title required' });
  const result = await run('INSERT INTO notes (user_id, title, content) VALUES (?, ?, ?)', [req.user.id, title, content || '']);
  const note = await get('SELECT * FROM notes WHERE id = ?', [result.id]);
  res.json(note);
});

app.put('/api/notes/:id', authenticate, async (req, res) => {
  const id = req.params.id;
  const { title, content } = req.body;
  await run('UPDATE notes SET title = ?, content = ? WHERE id = ? AND user_id = ?', [title, content, id, req.user.id]);
  const note = await get('SELECT * FROM notes WHERE id = ? AND user_id = ?', [id, req.user.id]);
  if (!note) return res.status(404).json({ error: 'not found' });
  res.json(note);
});

app.delete('/api/notes/:id', authenticate, async (req, res) => {
  const id = req.params.id;
  await run('DELETE FROM notes WHERE id = ? AND user_id = ?', [id, req.user.id]);
  res.json({ success: true });
});

const PORT = process.env.PORT || 4000;
app.listen(PORT, () => console.log('Server running on port', PORT));
