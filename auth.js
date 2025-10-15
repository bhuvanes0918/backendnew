const jwt = require('jsonwebtoken');
const SECRET = process.env.JWT_SECRET || 'supersecretkey';
function generateToken(payload) {
  return jwt.sign(payload, SECRET, { expiresIn: '7d' });
}
function authenticate(req, res, next) {
  const header = req.headers.authorization;
  if (!header) return res.status(401).json({ error: 'Missing auth header' });
  const token = header.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Malformed auth header' });
  try {
    const data = jwt.verify(token, SECRET);
    req.user = data; // { id, username }
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Invalid token' });
  }
}
module.exports = { generateToken, authenticate };
