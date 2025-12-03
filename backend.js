const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const bodyParser = require('body-parser');
const cors = require('cors');
const fs = require('fs');

const app = express();
app.use(cors());
app.use(bodyParser.json());

const DB_FILE = 'inventory.db';
const db = new sqlite3.Database(DB_FILE);

db.serialize(() => {
db.run(`PRAGMA foreign_keys = ON;`);

// --- Tables ---
db.run(`CREATE TABLE IF NOT EXISTS Users (
    user_id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('ADMIN','USER'))
  )`);

db.run(`CREATE TABLE IF NOT EXISTS Products (
    product_id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    purchase REAL DEFAULT 0,
    selling REAL DEFAULT 0,
    stock INTEGER DEFAULT 0,
    reorder INTEGER DEFAULT 0
  )`);

db.run(`CREATE TABLE IF NOT EXISTS Suppliers (
    supplier_id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    contact TEXT,
    price REAL DEFAULT 0
  )`);

db.run(`CREATE TABLE IF NOT EXISTS PurchaseOrders (
    order_id INTEGER PRIMARY KEY AUTOINCREMENT,
    product_id INTEGER NOT NULL,
    supplier_id INTEGER,
    quantity INTEGER,
    order_date TEXT DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(product_id) REFERENCES Products(product_id),
    FOREIGN KEY(supplier_id) REFERENCES Suppliers(supplier_id)
  )`);

db.run(`CREATE TABLE IF NOT EXISTS Sales (
    sale_id INTEGER PRIMARY KEY AUTOINCREMENT,
    product_id INTEGER NOT NULL,
    quantity INTEGER NOT NULL,
    selling_price REAL NOT NULL,
    sale_date TEXT DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(product_id) REFERENCES Products(product_id)
  )`);

db.run(`CREATE TABLE IF NOT EXISTS ProductAudit (
    audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
    product_id INTEGER,
    old_stock INTEGER,
    new_stock INTEGER,
    change_time TEXT DEFAULT CURRENT_TIMESTAMP
  )`);

// --- Default Users ---
db.get("SELECT * FROM Users WHERE username='admin'", (err,row) => {
if(!row) db.run("INSERT INTO Users(username,password,role) VALUES ('admin','123','ADMIN')");
});
db.get("SELECT * FROM Users WHERE username='user'", (err,row) => {
if(!row) db.run("INSERT INTO Users(username,password,role) VALUES ('user','123','USER')");
});

// --- Indexes ---
db.run(`CREATE INDEX IF NOT EXISTS idx_po_product ON PurchaseOrders(product_id)`);
db.run(`CREATE INDEX IF NOT EXISTS idx_sales_product ON Sales(product_id)`);

// --- Triggers ---
db.run(`CREATE TRIGGER IF NOT EXISTS trg_after_purchase_insert
    AFTER INSERT ON PurchaseOrders
    FOR EACH ROW
    BEGIN
      UPDATE Products SET stock = stock + NEW.quantity WHERE product_id = NEW.product_id;
    END;`);

db.run(`CREATE TRIGGER IF NOT EXISTS trg_after_sale_insert
    AFTER INSERT ON Sales
    FOR EACH ROW
    BEGIN
      UPDATE Products SET stock = stock - NEW.quantity WHERE product_id = NEW.product_id;
    END;`);

db.run(`CREATE TRIGGER IF NOT EXISTS trg_product_update_audit
    AFTER UPDATE ON Products
    FOR EACH ROW
    WHEN OLD.stock <> NEW.stock
    BEGIN
      INSERT INTO ProductAudit(product_id, old_stock, new_stock)
      VALUES (OLD.product_id, OLD.stock, NEW.stock);
    END;`);

// --- Views ---
db.run(`CREATE VIEW IF NOT EXISTS vw_purchase_orders AS
    SELECT po.order_id, po.product_id, p.name AS product_name,
           po.supplier_id, s.name AS supplier_name, po.quantity, po.order_date
    FROM PurchaseOrders po
    LEFT JOIN Products p ON po.product_id = p.product_id
    LEFT JOIN Suppliers s ON po.supplier_id = s.supplier_id
  `);

db.run(`CREATE VIEW IF NOT EXISTS vw_sales AS
    SELECT s.sale_id, s.product_id, p.name AS product_name,
           s.quantity, s.selling_price, (s.quantity * s.selling_price) AS total_amount, s.sale_date
    FROM Sales s
    JOIN Products p ON s.product_id = p.product_id
  `);

});

// --- AUTH ---
app.post('/login',(req,res)=>{
const {username,password} = req.body;
db.get("SELECT * FROM Users WHERE username=? AND password=?", [username,password], (err,row)=>{
if(err) return res.status(500).json({error:err.message});
if(row) return res.json({role:row.role, user_id:row.user_id});
return res.status(401).json({error:"Invalid username or password"});
});
});

// --- PRODUCTS ---
app.get('/products',(req,res)=>db.all("SELECT * FROM Products",[],(e,r)=>res.json(r)));
app.post('/products',(req,res)=>{
const {name,purchase,selling,stock,reorder}=req.body;
db.run("INSERT INTO Products(name,purchase,selling,stock,reorder) VALUES(?,?,?,?,?)",
[name,purchase||0,selling||0,stock||0,reorder||0], function(err){
if(err) return res.status(500).json({error:err.message});
res.json({message:"Product added",product_id:this.lastID});
});
});

// --- SUPPLIERS ---
app.get('/suppliers',(req,res)=>db.all("SELECT * FROM Suppliers",[],(e,r)=>res.json(r)));
app.post('/suppliers',(req,res)=>{
const {name,contact,price}=req.body;
db.run("INSERT INTO Suppliers(name,contact,price) VALUES(?,?,?)",[name,contact||'',price||0],function(err){
if(err) return res.status(500).json({error:err.message});
res.json({message:"Supplier added",supplier_id:this.lastID});
});
});

// --- PURCHASE ORDERS ---
app.get('/purchase_orders',(req,res)=>{
db.all(`SELECT * FROM vw_purchase_orders ORDER BY order_date DESC`,[],(e,r)=>res.json(r));
});
app.post('/purchase_orders',(req,res)=>{
const {product_id,supplier_id,quantity}=req.body;
if(!product_id||!quantity) return res.status(400).json({error:"product_id and quantity required"});
db.run("INSERT INTO PurchaseOrders(product_id,supplier_id,quantity) VALUES(?,?,?)",[product_id,supplier_id||null,quantity],
function(err){if(err) return res.status(500).json({error:err.message}); res.json({message:"Order added",order_id:this.lastID});});
});

// --- SALES ---
app.get('/sales',(req,res)=>db.all(`SELECT * FROM vw_sales`,[],(e,r)=>res.json(r)));
app.post('/sales',(req,res)=>{
const {product_id,quantity,selling_price}=req.body;
if(!product_id||!quantity||!selling_price) return res.status(400).json({error:"product_id,quantity,selling_price required"});
db.run("INSERT INTO Sales(product_id,quantity,selling_price) VALUES(?,?,?)",[product_id,quantity,selling_price],
function(err){if(err) return res.status(500).json({error:err.message}); res.json({message:"Sale added",sale_id:this.lastID});});
});

// --- BACKUP ---
app.get('/backup',(req,res)=>{
const backup = `inventory_backup_${Date.now()}.db`;
fs.copyFile(DB_FILE,backup,(err)=>{if(err) return res.status(500).json({error:err.message}); res.json({message:"Backup saved",file:backup});});
});

app.listen(3000,()=>console.log("Server running at [http://localhost:3000](http://localhost:3000)"));
