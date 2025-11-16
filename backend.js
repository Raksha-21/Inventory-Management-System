// backend.js
// Inventory Management System - Node + Express + SQLite
// Run: npm init -y
//       npm i express sqlite3 bcrypt jsonwebtoken body-parser cors
//       node backend.js

const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const bodyParser = require('body-parser');
const cors = require('cors');

const APP_PORT = 3000;
const JWT_SECRET = 'replace_this_with_a_long_random_secret';

const app = express();
app.use(cors());
app.use(bodyParser.json());

// Use file DB so data persists across restarts. Change ':memory:' to './inventory.db' to persist.
const db = new sqlite3.Database('./inventory.db');

// Helper: run async wrapper for db.run/get/all
function runAsync(sql, params=[]) {
  return new Promise((resolve, reject) =>
    db.run(sql, params, function(err) { if (err) reject(err); else resolve(this); }));
}
function getAsync(sql, params=[]) {
  return new Promise((resolve, reject) =>
    db.get(sql, params, (err,row) => { if (err) reject(err); else resolve(row); }));
}
function allAsync(sql, params=[]) {
  return new Promise((resolve, reject) =>
    db.all(sql, params, (err,rows) => { if (err) reject(err); else resolve(rows); }));
}

// Initialize DB schema
db.serialize(() => {
  // Users
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    role TEXT CHECK(role IN ('ADMIN','STAFF')) NOT NULL DEFAULT 'STAFF',
    email TEXT,
    phone TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
  )`);

  // Categories (optional)
  db.run(`CREATE TABLE IF NOT EXISTS categories (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL
  )`);

  // Suppliers
  db.run(`CREATE TABLE IF NOT EXISTS suppliers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    contact_number TEXT,
    email TEXT,
    address TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
  )`);

  // Products
  db.run(`CREATE TABLE IF NOT EXISTS products (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sku TEXT UNIQUE,
    name TEXT NOT NULL,
    category_id INTEGER,
    supplier_id INTEGER,
    description TEXT,
    purchase_price REAL NOT NULL DEFAULT 0,
    selling_price REAL NOT NULL DEFAULT 0,
    stock_quantity INTEGER NOT NULL DEFAULT 0 CHECK(stock_quantity >= 0),
    reorder_level INTEGER NOT NULL DEFAULT 0,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(category_id) REFERENCES categories(id),
    FOREIGN KEY(supplier_id) REFERENCES suppliers(id)
  )`);

  // Purchases
  db.run(`CREATE TABLE IF NOT EXISTS purchases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    supplier_id INTEGER,
    purchase_date TEXT DEFAULT CURRENT_TIMESTAMP,
    total_amount REAL DEFAULT 0,
    created_by INTEGER,
    FOREIGN KEY(supplier_id) REFERENCES suppliers(id),
    FOREIGN KEY(created_by) REFERENCES users(id)
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS purchase_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    purchase_id INTEGER NOT NULL,
    product_id INTEGER NOT NULL,
    quantity INTEGER NOT NULL CHECK(quantity > 0),
    cost_price REAL NOT NULL,
    subtotal REAL NOT NULL,
    FOREIGN KEY(purchase_id) REFERENCES purchases(id),
    FOREIGN KEY(product_id) REFERENCES products(id)
  )`);

  // Sales
  db.run(`CREATE TABLE IF NOT EXISTS sales (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sale_date TEXT DEFAULT CURRENT_TIMESTAMP,
    customer_name TEXT,
    total_amount REAL DEFAULT 0,
    created_by INTEGER,
    FOREIGN KEY(created_by) REFERENCES users(id)
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS sale_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sale_id INTEGER NOT NULL,
    product_id INTEGER NOT NULL,
    quantity INTEGER NOT NULL CHECK(quantity > 0),
    selling_price REAL NOT NULL,
    subtotal REAL NOT NULL,
    FOREIGN KEY(sale_id) REFERENCES sales(id),
    FOREIGN KEY(product_id) REFERENCES products(id)
  )`);

  // Bills / Payments (generic)
  db.run(`CREATE TABLE IF NOT EXISTS bills (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    reference_type TEXT CHECK(reference_type IN ('PURCHASE','SALE')),
    reference_id INTEGER,
    amount REAL NOT NULL,
    status TEXT CHECK(status IN ('PAID','UNPAID')) DEFAULT 'UNPAID',
    payment_method TEXT,
    payment_date TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
  )`);

  // Seed admin user if not exists
  (async () => {
    const admin = await getAsync(`SELECT * FROM users WHERE username = ?`, ['admin']);
    if (!admin) {
      const hash = await bcrypt.hash('admin123', 10);
      await runAsync(`INSERT INTO users(username,password,role,email) VALUES(?,?,? , ?)`,
                     ['admin', hash, 'ADMIN', 'admin@example.com']);
      console.log('Seeded admin user: username=admin password=admin123');
    }
  })().catch(console.error);
});

// -------------------- AUTH --------------------

function generateToken(user) {
  return jwt.sign({ id: user.id, username: user.username, role: user.role }, JWT_SECRET, { expiresIn: '8h' });
}

function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  if (!authHeader) return res.status(401).json({ error: 'Missing Authorization header' });
  const token = authHeader.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Invalid auth header' });
  jwt.verify(token, JWT_SECRET, (err, payload) => {
    if (err) return res.status(403).json({ error: 'Invalid token' });
    req.user = payload;
    next();
  });
}

function authorizeRoles(...roles) {
  return (req, res, next) => {
    if (!roles.includes(req.user.role)) return res.status(403).json({ error: 'Forbidden' });
    next();
  };
}

// Login
app.post('/api/login', async (req, res) => {
  try {
    const { username, password } = req.body;
    const user = await getAsync(`SELECT * FROM users WHERE username = ?`, [username]);
    if (!user) return res.status(401).json({ error: 'Invalid credentials' });
    const ok = await bcrypt.compare(password, user.password);
    if (!ok) return res.status(401).json({ error: 'Invalid credentials' });
    const token = generateToken(user);
    res.json({ token, role: user.role, username: user.username });
  } catch (err) { res.status(500).json({ error: 'Server error' }); }
});

// Register user (admin only)
app.post('/api/users', authenticateToken, authorizeRoles('ADMIN'), async (req, res) => {
  try {
    const { username, password, role, email, phone } = req.body;
    const hash = await bcrypt.hash(password, 10);
    await runAsync(`INSERT INTO users(username,password,role,email,phone) VALUES(?,?,?,?,?)`,
                   [username, hash, role || 'STAFF', email || null, phone || null]);
    res.status(201).json({ created: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// -------------------- PRODUCTS --------------------

// Create product
app.post('/api/products', authenticateToken, authorizeRoles('ADMIN','STAFF'), async (req, res) => {
  try {
    const { sku, name, category_id, supplier_id, description, purchase_price, selling_price, stock_quantity, reorder_level } = req.body;
    await runAsync(`INSERT INTO products(sku,name,category_id,supplier_id,description,purchase_price,selling_price,stock_quantity,reorder_level,created_at,updated_at)
      VALUES(?,?,?,?,?,?,?,?,?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)`, [sku||null, name, category_id||null, supplier_id||null, description||null, purchase_price||0, selling_price||0, stock_quantity||0, reorder_level||0]);
    res.status(201).json({ created: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// List products with optional search
app.get('/api/products', authenticateToken, async (req, res) => {
  try {
    const { search } = req.query;
    let sql = `SELECT p.*, c.name as category_name, s.name as supplier_name FROM products p
               LEFT JOIN categories c ON p.category_id = c.id
               LEFT JOIN suppliers s ON p.supplier_id = s.id`;
    const params = [];
    if (search) {
      sql += ` WHERE p.name LIKE ? OR p.sku LIKE ? OR p.id = ?`;
      params.push(`%${search}%`, `%${search}%`, search);
    }
    const rows = await allAsync(sql, params);
    res.json(rows);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Get product by id
app.get('/api/products/:id', authenticateToken, async (req, res) => {
  try {
    const id = req.params.id;
    const row = await getAsync(`SELECT * FROM products WHERE id = ?`, [id]);
    if (!row) return res.status(404).json({ error: 'Product not found' });
    res.json(row);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Update product
app.put('/api/products/:id', authenticateToken, authorizeRoles('ADMIN','STAFF'), async (req, res) => {
  try {
    const id = req.params.id;
    const { sku, name, category_id, supplier_id, description, purchase_price, selling_price, stock_quantity, reorder_level } = req.body;
    await runAsync(`UPDATE products SET sku=?, name=?, category_id=?, supplier_id=?, description=?, purchase_price=?, selling_price=?, stock_quantity=?, reorder_level=?, updated_at=CURRENT_TIMESTAMP WHERE id=?`,
                   [sku||null, name, category_id||null, supplier_id||null, description||null, purchase_price||0, selling_price||0, stock_quantity||0, reorder_level||0, id]);
    res.json({ updated: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Delete product (admin only)
app.delete('/api/products/:id', authenticateToken, authorizeRoles('ADMIN'), async (req, res) => {
  try {
    const id = req.params.id;
    await runAsync(`DELETE FROM products WHERE id = ?`, [id]);
    res.json({ deleted: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// -------------------- SUPPLIERS --------------------

app.post('/api/suppliers', authenticateToken, authorizeRoles('ADMIN','STAFF'), async (req, res) => {
  try {
    const { name, contact_number, email, address } = req.body;
    await runAsync(`INSERT INTO suppliers(name, contact_number, email, address) VALUES(?,?,?,?)`, [name, contact_number||null, email||null, address||null]);
    res.status(201).json({ created: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/api/suppliers', authenticateToken, async (req, res) => {
  try {
    const rows = await allAsync(`SELECT * FROM suppliers ORDER BY name`);
    res.json(rows);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// -------------------- PURCHASES (transactional) --------------------

// Create a purchase with items and update stock atomically
app.post('/api/purchases', authenticateToken, authorizeRoles('ADMIN','STAFF'), async (req, res) => {
  const { supplier_id, items } = req.body;
  // items = [{ product_id, quantity, cost_price }]
  if (!Array.isArray(items) || items.length === 0) return res.status(400).json({ error: 'Items required' });
  try {
    await runAsync('BEGIN TRANSACTION');
    const purchaseRes = await runAsync(`INSERT INTO purchases(supplier_id,total_amount,created_by) VALUES(?,0,?)`, [supplier_id||null, req.user.id]);
    const purchaseId = purchaseRes.lastID;
    let total = 0;
    for (const it of items) {
      const qty = parseInt(it.quantity);
      const cost = parseFloat(it.cost_price);
      const subtotal = qty * cost;
      total += subtotal;
      await runAsync(`INSERT INTO purchase_items(purchase_id,product_id,quantity,cost_price,subtotal) VALUES(?,?,?,?,?)`, [purchaseId, it.product_id, qty, cost, subtotal]);
      // increase stock
      await runAsync(`UPDATE products SET stock_quantity = stock_quantity + ?, purchase_price = ?, updated_at=CURRENT_TIMESTAMP WHERE id = ?`, [qty, cost, it.product_id]);
    }
    await runAsync(`UPDATE purchases SET total_amount = ? WHERE id = ?`, [total, purchaseId]);
    await runAsync('COMMIT');
    res.status(201).json({ id: purchaseId, total });
  } catch (err) {
    await runAsync('ROLLBACK').catch(()=>{});
    res.status(500).json({ error: err.message });
  }
});

// List purchases
app.get('/api/purchases', authenticateToken, authorizeRoles('ADMIN','STAFF'), async (req, res) => {
  try {
    const rows = await allAsync(`SELECT p.*, s.name as supplier_name, u.username as created_by_name FROM purchases p
      LEFT JOIN suppliers s ON p.supplier_id = s.id
      LEFT JOIN users u ON p.created_by = u.id ORDER BY p.purchase_date DESC`);
    res.json(rows);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Get purchase items
app.get('/api/purchases/:id/items', authenticateToken, authorizeTokenOrRole, async (req, res) => {
  // helper to allow multiple access styles (defined below)
  try {
    const id = req.params.id;
    const rows = await allAsync(`SELECT pi.*, pr.name as product_name FROM purchase_items pi JOIN products pr ON pi.product_id = pr.id WHERE pi.purchase_id = ?`, [id]);
    res.json(rows);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// -------------------- SALES (transactional) --------------------

// Create sale (check stock and reduce)
app.post('/api/sales', authenticateToken, authorizeRoles('ADMIN','STAFF'), async (req, res) => {
  const { customer_name, items } = req.body;
  // items = [{ product_id, quantity, selling_price }]
  if (!Array.isArray(items) || items.length === 0) return res.status(400).json({ error: 'Items required' });
  try {
    await runAsync('BEGIN TRANSACTION');
    const saleRes = await runAsync(`INSERT INTO sales(customer_name,total_amount,created_by) VALUES(?,0,?)`, [customer_name||null, req.user.id]);
    const saleId = saleRes.lastID;
    let total = 0;
    for (const it of items) {
      const qty = parseInt(it.quantity);
      const price = parseFloat(it.selling_price);
      // check stock
      const prod = await getAsync(`SELECT stock_quantity FROM products WHERE id = ?`, [it.product_id]);
      if (!prod) throw new Error(`Product ${it.product_id} not found`);
      if (prod.stock_quantity < qty) throw new Error(`Insufficient stock for product ${it.product_id}`);
      const subtotal = qty * price;
      total += subtotal;
      await runAsync(`INSERT INTO sale_items(sale_id,product_id,quantity,selling_price,subtotal) VALUES(?,?,?,?,?)`, [saleId, it.product_id, qty, price, subtotal]);
      // reduce stock
      await runAsync(`UPDATE products SET stock_quantity = stock_quantity - ?, updated_at=CURRENT_TIMESTAMP WHERE id = ?`, [qty, it.product_id]);
    }
    await runAsync(`UPDATE sales SET total_amount = ? WHERE id = ?`, [total, saleId]);
    await runAsync('COMMIT');
    res.status(201).json({ id: saleId, total });
  } catch (err) {
    await runAsync('ROLLBACK').catch(()=>{});
    res.status(400).json({ error: err.message });
  }
});

// List sales
app.get('/api/sales', authenticateToken, authorizeRoles('ADMIN','STAFF'), async (req, res) => {
  try {
    const rows = await allAsync(`SELECT s.*, u.username as created_by_name FROM sales s LEFT JOIN users u ON s.created_by = u.id ORDER BY s.sale_date DESC`);
    res.json(rows);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Get sale items
app.get('/api/sales/:id/items', authenticateToken, async (req, res) => {
  try {
    const id = req.params.id;
    const rows = await allAsync(`SELECT si.*, pr.name as product_name FROM sale_items si JOIN products pr ON si.product_id = pr.id WHERE si.sale_id = ?`, [id]);
    res.json(rows);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// -------------------- BILLS --------------------

app.post('/api/bills', authenticateToken, authorizeRoles('ADMIN','STAFF'), async (req, res) => {
  try {
    const { reference_type, reference_id, amount } = req.body;
    await runAsync(`INSERT INTO bills(reference_type,reference_id,amount,status) VALUES(?,?,?,?)`, [reference_type, reference_id, amount, 'UNPAID']);
    res.status(201).json({ created: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/api/bills', authenticateToken, authorizeRoles('ADMIN','STAFF'), async (req, res) => {
  try {
    const rows = await allAsync(`SELECT * FROM bills ORDER BY created_at DESC`);
    res.json(rows);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.put('/api/bills/:id/pay', authenticateToken, authorizeRoles('ADMIN','STAFF'), async (req, res) => {
  try {
    const id = req.params.id;
    const { payment_method } = req.body;
    await runAsync(`UPDATE bills SET status='PAID', payment_method=?, payment_date=CURRENT_TIMESTAMP WHERE id = ?`, [payment_method||null, id]);
    res.json({ paid: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// -------------------- REPORTS --------------------

app.get('/api/reports/low-stock', authenticateToken, authorizeRoles('ADMIN','STAFF'), async (req, res) => {
  try {
    const rows = await allAsync(`SELECT id,name,stock_quantity,reorder_level FROM products WHERE stock_quantity <= reorder_level ORDER BY stock_quantity ASC`);
    res.json(rows);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/api/reports/summary', authenticateToken, authorizeRoles('ADMIN'), async (req, res) => {
  try {
    const totalProducts = (await getAsync(`SELECT COUNT(*) as c FROM products`)).c || 0;
    const totalStockValueRow = await getAsync(`SELECT SUM(stock_quantity * purchase_price) as v FROM products`);
    const totalStockValue = totalStockValueRow.v || 0;
    const salesToday = (await getAsync(`SELECT COUNT(*) as c FROM sales WHERE sale_date LIKE ?`, [new Date().toISOString().slice(0,10) + '%'])).c || 0;
    res.json({ totalProducts, totalStockValue, salesToday });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// -------------------- UTILS --------------------

// Simple middleware used earlier but referenced before definition
async function authorizeTokenOrRole(req, res, next) { next(); } // placeholder

// Start server
app.listen(APP_PORT, () => {
  console.log(`Inventory API running at http://localhost:${APP_PORT}`);
});
