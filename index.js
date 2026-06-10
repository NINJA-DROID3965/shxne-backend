require('dotenv').config();
const express = require('express');
const cors = require('cors');
const { createClient } = require('@supabase/supabase-js');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();
app.use(cors());
app.use(express.json());

// Initialize Supabase client using environment variables from .env file
const supabase = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_KEY);
const JWT_SECRET = process.env.JWT_SECRET;

// Authentication Middleware: Protects API routes
function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1]; // Expects "Bearer TOKEN"
  if (token == null) return res.status(401).json({ error: 'Access denied. No token provided.' });
  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ error: 'Invalid or expired token.' });
    req.user = user;
    next();
  });
}

// Admin Authorization Middleware: Restricts route to admin role only
function requireAdmin(req, res, next) {
  if (req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Admin access required.' });
  }
  next();
}

// --- AUTH ROUTES ---

// POST /api/login: Authenticate user and return a JWT
app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) {
    return res.status(400).json({ error: 'Username and password are required.' });
  }
  // Fetch user from Supabase 'users' table
  const { data: user, error } = await supabase.from('users').select('*').eq('username', username).single();
  if (error || !user) {
    return res.status(401).json({ error: 'Invalid credentials.' });
  }
  // Compare provided password with stored hash
  const validPassword = bcrypt.compareSync(password, user.password_hash);
  if (!validPassword) {
    return res.status(401).json({ error: 'Invalid credentials.' });
  }
  // Generate JWT payload with user ID and role
  const tokenPayload = { id: user.id, role: user.role };
  const token = jwt.sign(tokenPayload, JWT_SECRET, { expiresIn: '24h' });
  // Return token and user details (excluding password hash)
  res.json({
    token: token,
    user: { id: user.id, username: user.username, full_name: user.full_name, role: user.role }
  });
});

// POST /api/logout: Placeholder logout (stateless JWT, client discards token)
app.post('/api/logout', authenticateToken, (req, res) => {
  res.json({ success: true, message: 'Token is now invalid client-side.' });
});

// --- DASHBOARD ROUTE ---

// GET /api/dashboard: Return aggregated repair counts
app.get('/api/dashboard', authenticateToken, async (req, res) => {
  const { data: repairs, error } = await supabase.from('repairs').select('*');
  if (error) return res.status(500).json({ error: error.message });
  const total = repairs.length;
  const active = repairs.filter(r => !['Completed', 'Delivered', 'Cancelled'].includes(r.status)).length;
  const completed = repairs.filter(r => r.status === 'Completed' || r.status === 'Delivered').length;
  res.json({
    job_order_count: repairs.filter(r => r.category === 'Job Order').length,
    buffer_count: repairs.filter(r => r.category === 'Buffer').length,
    backjob_count: repairs.filter(r => r.category === 'Backjob').length,
    active_repairs: active,
    completed_repairs: completed,
    total_repairs: total
  });
});

// --- REPAIR CRUD ROUTES ---

// GET /api/repairs: Fetch all repairs with customer and technician details
app.get('/api/repairs', authenticateToken, async (req, res) => {
  const { data: repairs, error } = await supabase
    .from('repairs')
    .select('*, customer:customers(*), technician:users(id, full_name)')
    .order('id', { ascending: false });
  if (error) return res.status(500).json({ error: error.message });
  // Map response to format expected by frontend (device object, missing_parts string)
  const formatted = repairs.map(r => ({
    ...r,
    device: { brand: r.brand, model: r.model, serial_number: r.serial_number }
  }));
  res.json({ repairs: formatted });
});

// POST /api/repairs: Create a new repair record
app.post('/api/repairs', authenticateToken, async (req, res) => {
  const { customer_name, customer_contact, customer_id, ...repairData } = req.body;
  let finalCustomerId = customer_id;
  // If no customer_id, create a new customer record first
  if (!finalCustomerId) {
    const { data: newCust, error: custErr } = await supabase
      .from('customers')
      .insert({ full_name: customer_name || 'Walk-in', contact_number: customer_contact || 'N/A' })
      .select().single();
    if (custErr) return res.status(500).json({ error: custErr.message });
    finalCustomerId = newCust.id;
  }
  // Generate ticket number (SHX-00001 format)
  const { count } = await supabase.from('repairs').select('*', { count: 'exact', head: true });
  const ticketNum = `SHX-${String((count || 0) + 1).padStart(5, '0')}`;
  // Insert repair record
  const { data: newRepair, error } = await supabase
    .from('repairs')
    .insert({
      ...repairData,
      ticket_number: ticketNum,
      customer_id: finalCustomerId,
      date_received: new Date().toISOString().slice(0, 10)
    })
    .select().single();
  if (error) return res.status(500).json({ error: error.message });
  res.status(201).json(newRepair);
});

// PUT /api/repairs/:id: Update an existing repair record
app.put('/api/repairs/:id', authenticateToken, async (req, res) => {
  const { id } = req.params;
  const { data, error } = await supabase
    .from('repairs')
    .update({ ...req.body, updated_at: new Date().toISOString() })
    .eq('id', id)
    .select().single();
  if (error) return res.status(500).json({ error: error.message });
  res.json(data);
});

// DELETE /api/repairs/:id: Delete a repair record (Admin only)
app.delete('/api/repairs/:id', authenticateToken, requireAdmin, async (req, res) => {
  const { id } = req.params;
  const { error } = await supabase.from('repairs').delete().eq('id', id);
  if (error) return res.status(500).json({ error: error.message });
  res.json({ success: true, message: 'Repair record deleted.' });
});

// --- USER MANAGEMENT ROUTES (Admin only) ---

// GET /api/users: Fetch all user accounts
app.get('/api/users', authenticateToken, requireAdmin, async (req, res) => {
  const { data: users, error } = await supabase.from('users').select('*').order('id');
  if (error) return res.status(500).json({ error: error.message });
  res.json({ users });
});

// POST /api/users: Create a new user account
app.post('/api/users', authenticateToken, requireAdmin, async (req, res) => {
  const { username, password, full_name, role, position } = req.body;
  if (!username || !password || !full_name) {
    return res.status(400).json({ error: 'Username, password, and full name are required.' });
  }
  const password_hash = bcrypt.hashSync(password, 10);
  const { data: newUser, error } = await supabase
    .from('users')
    .insert({ username, password_hash, full_name, role: role || 'technician', position: position || '' })
    .select().single();
  if (error) return res.status(500).json({ error: error.message });
  res.status(201).json(newUser);
});

// POST /api/users/:id/force-logout: Placeholder for deactivating a user session
app.post('/api/users/:id/force-logout', authenticateToken, requireAdmin, async (req, res) => {
  // In stateless JWT, real force logout requires a token blacklist.
  // This serves as a placeholder; client-side checks can be added.
  res.json({ success: true, message: 'User forced logout signal sent.' });
});

// --- CUSTOMER ROUTE ---

// POST /api/customers: Create a new customer
app.post('/api/customers', authenticateToken, async (req, res) => {
  const { data: customer, error } = await supabase
    .from('customers')
    .insert(req.body)
    .select().single();
  if (error) return res.status(500).json({ error: error.message });
  res.status(201).json(customer);
});

// Start the server
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`SHXNE Backend API running on port ${PORT}`);
});