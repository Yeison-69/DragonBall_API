// src/index.js
import express from "express";
import cors from "cors";
import morgan from "morgan";
import helmet from "helmet";
import { v4 as uuidv4 } from "uuid";
import path from "path";
import { fileURLToPath } from "url";
import mysql from "mysql2/promise";
import dotenv from "dotenv";
dotenv.config();

import {
  hashPassword,
  comparePassword,
  generateAccessToken,
  generateRefreshToken,
  verifyToken,
  requireAuth,
  requireRole,
  problem,
} from "./auth.js";

import {
  loginSchema,
  productCreateSchema,
  productPatchSchema,
  orderCreateSchema,
} from "./validators.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const app = express();
app.use(helmet());
app.use(morgan("dev"));
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// CORS
const allowedOrigins = (process.env.CORS_ORIGINS || "http://localhost:3000").split(",").map(s => s.trim());
app.use(cors({
  origin: function(origin, callback){
    if(!origin) return callback(null, true);
    if(allowedOrigins.indexOf(origin) !== -1) return callback(null, true);
    return callback(new Error("CORS not allowed by policy"));
  }
}));

// serve frontend
app.use(express.static(path.join(__dirname, "../public")));

// DB
const pool = mysql.createPool({
  host: process.env.DB_HOST || "localhost",
  user: process.env.DB_USER || "root",
  password: process.env.DB_PASS || "",
  database: process.env.DB_NAME || "dragonball_api",
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0,
});

// JWT secrets
const JWT_SECRET = process.env.JWT_SECRET || "dev_access_secret_change";
const REFRESH_SECRET = process.env.REFRESH_SECRET || "dev_refresh_secret_change";

// utils
const makeETag = (resource) => `"v${resource.version}"`;
const sendProblem = (res, title, detail, status=400) => {
  res.status(status).type("application/problem+json").json({ type: "about:blank", title, status, detail });
};

// ------------------ AUTH routes ------------------
// register
app.post("/v1/auth/register", async (req, res) => {
  try {
    const { username, password, role = "buyer", name } = req.body;
    if (!username || !password) return sendProblem(res, "Invalid input", "username and password required", 400);
    const [rows] = await pool.query("SELECT id FROM users WHERE username = ?", [username]);
    if (rows.length) return sendProblem(res, "Conflict", "username already exists", 409);

    const id = uuidv4();
    const password_hash = await hashPassword(password);
    await pool.query("INSERT INTO users (id, username, password_hash, role, name) VALUES (?, ?, ?, ?, ?)", [id, username, password_hash, role, name || null]);
    res.status(201).json({ id, username, role, name });
  } catch (err) {
    console.error(err);
    sendProblem(res, "Server error", err.message, 500);
  }
});

// login
app.post("/v1/auth/login", async (req, res) => {
  try {
    const parse = loginSchema.safeParse(req.body);
    if (!parse.success) return sendProblem(res, "Invalid payload", JSON.stringify(parse.error.flatten()), 400);
    const { username, password } = parse.data;
    const [rows] = await pool.query("SELECT * FROM users WHERE username = ?", [username]);
    if (rows.length === 0) return sendProblem(res, "Unauthorized", "invalid credentials", 401);
    const user = rows[0];
    const ok = await comparePassword(password, user.password_hash);
    if (!ok) return sendProblem(res, "Unauthorized", "invalid credentials", 401);
    const payload = { id: user.id, username: user.username, role: user.role };
    const accessToken = generateAccessToken(payload, JWT_SECRET, "30m");
    const refreshToken = generateRefreshToken(payload, REFRESH_SECRET, "30d");
    res.json({ accessToken, refreshToken, user: { id: user.id, username: user.username, role: user.role, name: user.name }});
  } catch (err) {
    console.error(err);
    sendProblem(res, "Server error", err.message, 500);
  }
});

// refresh
app.post("/v1/auth/refresh", async (req, res) => {
  try {
    const { refreshToken } = req.body;
    if (!refreshToken) return sendProblem(res, "Bad Request", "refreshToken required", 400);
    const payload = verifyToken(refreshToken, REFRESH_SECRET);
    if (!payload) return sendProblem(res, "Unauthorized", "invalid refresh token", 401);
    const newAccess = generateAccessToken({ id: payload.id, username: payload.username, role: payload.role }, JWT_SECRET, "30m");
    res.json({ accessToken: newAccess });
  } catch (err) {
    console.error(err);
    sendProblem(res, "Server error", err.message, 500);
  }
});

// ------------------ PRODUCTS endpoints (basic) ------------------
// GET products with pagination/filters/search
app.get("/v1/products", async (req, res) => {
  try {
    let page = Math.max(1, Number(req.query.page || 1));
    let limit = Math.min(100, Math.max(1, Number(req.query.limit || 20)));
    const offset = (page - 1) * limit;
    const { q, category, price_min, price_max, is_active, sort } = req.query;
    const where = []; const params = [];
    if (q) { where.push("(name LIKE ? OR description LIKE ?)"); params.push(`%${q}%`, `%${q}%`); }
    if (category) { where.push("category = ?"); params.push(category); }
    if (price_min) { where.push("price >= ?"); params.push(Number(price_min)); }
    if (price_max) { where.push("price <= ?"); params.push(Number(price_max)); }
    if (is_active != null) { where.push("is_active = ?"); params.push(is_active === "1" || is_active === "true" ? 1 : 0); }
    const whereSQL = where.length ? `WHERE ${where.join(" AND ")}` : "";
    const [countRows] = await pool.query(`SELECT COUNT(*) AS total FROM products ${whereSQL}`, params);
    const total = countRows[0].total; const pages = Math.ceil(total/limit);
    let orderBy = "created_at DESC";
    if (sort) {
      const parts = sort.split(",").map(s => s.trim());
      const allowedFields = ["name","price","created_at","category","stock"];
      const orderClauses = [];
      for (const p of parts) {
        const [field, dir] = p.split(":");
        if (!allowedFields.includes(field)) continue;
        orderClauses.push(`${field} ${dir === "asc" ? "ASC" : "DESC"}`);
      }
      if (orderClauses.length) orderBy = orderClauses.join(", ");
    }
    const sql = `SELECT * FROM products ${whereSQL} ORDER BY ${orderBy} LIMIT ? OFFSET ?`;
    const finalParams = [...params, limit, offset];
    const [rows] = await pool.query(sql, finalParams);
    const baseUrl = `${req.protocol}://${req.get("host")}${req.path}`;
    const makeLink = (p) => {
      const qparams = new URLSearchParams({ ...req.query, page: p, limit }).toString();
      return `${baseUrl}?${qparams}`;
    };
    res.json({ meta: { page, limit, total, pages }, links: { self: makeLink(page), next: page < pages ? makeLink(page+1) : null, prev: page > 1 ? makeLink(page-1) : null }, results: rows });
  } catch (err) {
    console.error(err);
    sendProblem(res, "Server error", err.message, 500);
  }
});

// GET product by id (ETag)
app.get("/v1/products/:id", async (req, res) => {
  try {
    const [rows] = await pool.query("SELECT * FROM products WHERE id = ?", [req.params.id]);
    if (rows.length === 0) return sendProblem(res, "Not found", "Product not found", 404);
    const product = rows[0]; res.setHeader("ETag", makeETag(product)); res.json(product);
  } catch (err) {
    console.error(err); sendProblem(res, "Server error", err.message, 500);
  }
});

// POST product (admin/seller)
app.post("/v1/products", requireAuth(JWT_SECRET), requireRole(["admin","seller"]), async (req, res) => {
  try {
    const parse = productCreateSchema.safeParse(req.body);
    if (!parse.success) return sendProblem(res, "Invalid payload", JSON.stringify(parse.error.flatten()), 400);
    const data = parse.data;
    const id = uuidv4();
    await pool.query("INSERT INTO products (id,name,category,price,stock,description,is_active,version) VALUES (?, ?, ?, ?, ?, ?, ?, 1)", [id, data.name, data.category || null, data.price || 0, data.stock || 0, data.description || null, data.is_active ? 1 : 1]);
    const [rows] = await pool.query("SELECT * FROM products WHERE id = ?", [id]);
    res.status(201).setHeader("ETag", makeETag(rows[0])).json(rows[0]);
  } catch (err) {
    console.error(err); sendProblem(res, "Server error", err.message, 500);
  }
});

// PATCH product (If-Match)
app.patch("/v1/products/:id", requireAuth(JWT_SECRET), requireRole(["admin","seller"]), async (req, res) => {
  try {
    const ifMatch = req.headers["if-match"];
    if (!ifMatch) return sendProblem(res, "Precondition Required", "If-Match header required", 428);
    const [rows] = await pool.query("SELECT * FROM products WHERE id = ?", [req.params.id]);
    if (rows.length === 0) return sendProblem(res, "Not found", "Product not found", 404);
    const current = rows[0]; if (ifMatch !== makeETag(current)) return sendProblem(res, "Precondition Failed", "ETag mismatch", 412);
    const parse = productPatchSchema.safeParse(req.body);
    if (!parse.success) return sendProblem(res, "Invalid payload", JSON.stringify(parse.error.flatten()), 400);
    const toUpdate = parse.data;
    const newVersion = current.version + 1;
    const setParts = []; const params = [];
    for (const k of ["name","category","price","stock","description","is_active"]) {
      if (k in toUpdate) { setParts.push(`${k} = ?`); params.push(toUpdate[k]); }
    }
    setParts.push("version = ?"); params.push(newVersion); params.push(req.params.id);
    if (setParts.length === 1) return sendProblem(res, "Bad Request", "No fields to update", 400);
    await pool.query(`UPDATE products SET ${setParts.join(", ")} WHERE id = ?`, params);
    const [updatedRows] = await pool.query("SELECT * FROM products WHERE id = ?", [req.params.id]);
    res.setHeader("ETag", makeETag(updatedRows[0])); res.json(updatedRows[0]);
  } catch (err) {
    console.error(err); sendProblem(res, "Server error", err.message, 500);
  }
});

// DELETE product (soft delete) - admin
app.delete("/v1/products/:id", requireAuth(JWT_SECRET), requireRole(["admin"]), async (req, res) => {
  try {
    const [rows] = await pool.query("SELECT * FROM products WHERE id = ?", [req.params.id]);
    if (rows.length === 0) return sendProblem(res, "Not found", "Product not found", 404);
    await pool.query("UPDATE products SET is_active = 0, version = version + 1 WHERE id = ?", [req.params.id]);
    res.sendStatus(204);
  } catch (err) {
    console.error(err); sendProblem(res, "Server error", err.message, 500);
  }
});

// ------------------ ORDERS endpoints ------------------
// GET orders (RBAC + filters)
app.get("/v1/orders", requireAuth(JWT_SECRET), async (req, res) => {
  try {
    const user = req.user;
    const baseWhere = []; const params = [];
    if (user.role === "buyer") { baseWhere.push("buyer_id = ?"); params.push(user.id); }
    else if (user.role === "seller") { baseWhere.push("seller_id = ?"); params.push(user.id); }
    const { status, buyer_id, seller_id, from, to, total_min, total_max, page = 1, limit = 10, sort } = req.query;
    if (status) { baseWhere.push("status = ?"); params.push(status); }
    if (buyer_id) { baseWhere.push("buyer_id = ?"); params.push(buyer_id); }
    if (seller_id) { baseWhere.push("seller_id = ?"); params.push(seller_id); }
    if (from) { baseWhere.push("created_at >= ?"); params.push(from); }
    if (to) { baseWhere.push("created_at <= ?"); params.push(to); }
    if (total_min) { baseWhere.push("total >= ?"); params.push(Number(total_min)); }
    if (total_max) { baseWhere.push("total <= ?"); params.push(Number(total_max)); }
    const whereSQL = baseWhere.length ? `WHERE ${baseWhere.join(" AND ")}` : "";
    const pageNum = Math.max(1, Number(page)); const lim = Math.min(100, Math.max(1, Number(limit))); const offset = (pageNum - 1) * lim;
    const [countRows] = await pool.query(`SELECT COUNT(*) AS total FROM orders ${whereSQL}`, params);
    const total = countRows[0].total; const pages = Math.ceil(total/lim);
    let orderBy = "created_at DESC";
    if (sort) { const parts = sort.split(",").map(s => s.trim()); const allowed = ["created_at","total","status"]; const clauses = []; for (const p of parts) { const [f,d] = p.split(":"); if (!allowed.includes(f)) continue; clauses.push(`${f} ${d === "asc" ? "ASC" : "DESC"}`); } if (clauses.length) orderBy = clauses.join(", "); }
    const sql = `SELECT * FROM orders ${whereSQL} ORDER BY ${orderBy} LIMIT ? OFFSET ?`;
    const finalParams = [...params, lim, offset];
    const [rows] = await pool.query(sql, finalParams);
    for (const o of rows) {
      const [items] = await pool.query("SELECT oi.*, p.name FROM order_items oi LEFT JOIN products p ON oi.product_id = p.id WHERE oi.order_id = ?", [o.id]);
      o.items = items;
    }
    const baseUrl = `${req.protocol}://${req.get("host")}${req.path}`;
    const makeLink = (p) => {
      const qparams = new URLSearchParams({ ...req.query, page: p, limit: lim }).toString();
      return `${baseUrl}?${qparams}`;
    };
    res.json({ meta: { page: pageNum, limit: lim, total, pages }, links: { self: makeLink(pageNum), next: pageNum < pages ? makeLink(pageNum+1) : null, prev: pageNum > 1 ? makeLink(pageNum-1) : null }, results: rows });
  } catch (err) {
    console.error(err); sendProblem(res, "Server error", err.message, 500);
  }
});

// GET order by id (ETag)
app.get("/v1/orders/:id", requireAuth(JWT_SECRET), async (req, res) => {
  try {
    const [rows] = await pool.query("SELECT * FROM orders WHERE id = ?", [req.params.id]);
    if (rows.length === 0) return sendProblem(res, "Not found", "Order not found", 404);
    const order = rows[0];
    const user = req.user;
    if (user.role === "buyer" && order.buyer_id !== user.id) return sendProblem(res, "Forbidden", "Not allowed", 403);
    if (user.role === "seller" && order.seller_id !== user.id) return sendProblem(res, "Forbidden", "Not allowed", 403);
    const [items] = await pool.query("SELECT oi.*, p.name FROM order_items oi LEFT JOIN products p ON oi.product_id = p.id WHERE oi.order_id = ?", [order.id]);
    order.items = items;
    res.setHeader("ETag", makeETag(order)); res.json(order);
  } catch (err) {
    console.error(err); sendProblem(res, "Server error", err.message, 500);
  }
});

// GET order timeline
app.get("/v1/orders/:id/timeline", requireAuth(JWT_SECRET), async (req, res) => {
  try {
    const [rows] = await pool.query("SELECT * FROM orders WHERE id = ?", [req.params.id]);
    if (rows.length === 0) return sendProblem(res, "Not found", "Order not found", 404);
    const order = rows[0];
    const user = req.user;
    if (user.role === "buyer" && order.buyer_id !== user.id) return sendProblem(res, "Forbidden", "Not allowed", 403);
    if (user.role === "seller" && order.seller_id !== user.id) return sendProblem(res, "Forbidden", "Not allowed", 403);
    const [timeline] = await pool.query("SELECT * FROM timelines WHERE order_id = ? ORDER BY created_at ASC", [req.params.id]);
    res.json(timeline);
  } catch (err) {
    console.error(err); sendProblem(res, "Server error", err.message, 500);
  }
});

// POST create order (buyer) - requires Idempotency-Key
app.post("/v1/orders", requireAuth(JWT_SECRET), requireRole(["buyer"]), async (req, res) => {
  try {
    const idempotencyKey = req.headers["idempotency-key"];
    if (!idempotencyKey) return sendProblem(res, "Precondition Required", "Idempotency-Key header is required", 428);
    const [existing] = await pool.query("SELECT * FROM idempotency_keys WHERE idempotency_key = ?", [idempotencyKey]);
    if (existing.length) {
      const e = existing[0];
      res.setHeader("Content-Type", "application/json");
      return res.status(e.status_code).send(e.response_body);
    }
    const parse = orderCreateSchema.safeParse(req.body);
    if (!parse.success) return sendProblem(res, "Invalid payload", JSON.stringify(parse.error.flatten()), 400);
    const data = parse.data;
    let total = 0;
    const itemsToInsert = [];
    for (const it of data.items) {
      const [prodRows] = await pool.query("SELECT * FROM products WHERE id = ? AND is_active = 1", [it.product_id]);
      if (prodRows.length === 0) return sendProblem(res, "Bad Request", `Product ${it.product_id} not found or inactive`, 400);
      const prod = prodRows[0];
      if (prod.stock < it.quantity) return sendProblem(res, "Bad Request", `Insufficient stock for product ${prod.id}`, 400);
      total += Number(prod.price) * it.quantity;
      itemsToInsert.push({ product: prod, quantity: it.quantity, price: prod.price });
    }
    const orderId = uuidv4();
    const buyerId = req.user.id;
    const sellerId = data.seller_id || null;
    await pool.query("INSERT INTO orders (id, buyer_id, seller_id, status, total, address, version) VALUES (?, ?, ?, 'inicio', ?, ?, 1)", [orderId, buyerId, sellerId, total, JSON.stringify(data.address)]);
    for (const it of itemsToInsert) {
      const id = uuidv4();
      await pool.query("INSERT INTO order_items (id, order_id, product_id, quantity, price) VALUES (?, ?, ?, ?, ?)", [id, orderId, it.product.id, it.quantity, it.price]);
      await pool.query("UPDATE products SET stock = stock - ?, version = version + 1 WHERE id = ?", [it.quantity, it.product.id]);
    }
    await pool.query("INSERT INTO timelines (id, order_id, actor_id, action, notes) VALUES (?, ?, ?, 'create', ?)", [uuidv4(), orderId, buyerId, "Order created"]);
    const responseBody = JSON.stringify({ id: orderId, status: "inicio", total });
    await pool.query("INSERT INTO idempotency_keys (id, idempotency_key, owner_id, request_hash, response_body, status_code) VALUES (?, ?, ?, ?, ?, ?)", [uuidv4(), idempotencyKey, buyerId, null, responseBody, 201]);
    res.status(201).json({ id: orderId, status: "inicio", total });
  } catch (err) {
    console.error(err); sendProblem(res, "Server error", err.message, 500);
  }
});

// PATCH order (If-Match) - editing address while 'inicio' by buyer
app.patch("/v1/orders/:id", requireAuth(JWT_SECRET), async (req, res) => {
  try {
    const ifMatch = req.headers["if-match"];
    if (!ifMatch) return sendProblem(res, "Precondition Required", "If-Match header required", 428);
    const [rows] = await pool.query("SELECT * FROM orders WHERE id = ?", [req.params.id]);
    if (rows.length === 0) return sendProblem(res, "Not found", "Order not found", 404);
    const order = rows[0];
    const user = req.user;
    if (user.role !== "buyer" || user.id !== order.buyer_id) return sendProblem(res, "Forbidden", "Only buyer can edit order", 403);
    if (ifMatch !== makeETag(order)) return sendProblem(res, "Precondition Failed", "ETag mismatch", 412);
    if (order.status !== "inicio") return sendProblem(res, "Bad Request", "Order can only be edited while in 'inicio' state", 400);
    const newAddress = req.body.address;
    if (!newAddress) return sendProblem(res, "Bad Request", "address required", 400);
    const newVersion = order.version + 1;
    await pool.query("UPDATE orders SET address = ?, version = ? WHERE id = ?", [JSON.stringify(newAddress), newVersion, order.id]);
    await pool.query("INSERT INTO timelines (id, order_id, actor_id, action, notes) VALUES (?, ?, ?, 'edit_address', ?)", [uuidv4(), order.id, user.id, "Address updated"]);
    const [updated] = await pool.query("SELECT * FROM orders WHERE id = ?", [order.id]);
    res.setHeader("ETag", makeETag(updated[0])); res.json(updated[0]);
  } catch (err) {
    console.error(err); sendProblem(res, "Server error", err.message, 500);
  }
});

// POST transitions (seller/admin)
app.post("/v1/orders/:id/transitions", requireAuth(JWT_SECRET), async (req, res) => {
  try {
    const { action } = req.body;
    const allowedActions = ["validar","confirmar","llegada"];
    if (!action || !allowedActions.includes(action)) return sendProblem(res, "Bad Request", "Invalid action", 400);
    const [rows] = await pool.query("SELECT * FROM orders WHERE id = ?", [req.params.id]);
    if (rows.length === 0) return sendProblem(res, "Not found", "Order not found", 404);
    const order = rows[0];
    const user = req.user;
    if (user.role === "seller") {
      if (order.seller_id !== user.id) return sendProblem(res, "Forbidden", "Not your order", 403);
    } else if (user.role !== "admin") {
      return sendProblem(res, "Forbidden", "Only seller or admin can perform transitions", 403);
    }
    const stateFlow = { inicio: ["validar"], validacion: ["confirmar"], confirmacion: ["llegada"], llegada: [] };
    const current = order.status;
    const desiredTarget = action === "validar" ? "validacion" : action === "confirmar" ? "confirmacion" : action === "llegada" ? "llegada" : null;
    if (!desiredTarget) return sendProblem(res, "Bad Request", "Unknown transition", 400);
    if (!stateFlow[current].includes(desiredTarget)) return sendProblem(res, "Conflict", `Invalid transition from ${current} to ${desiredTarget}`, 409);
    const newVersion = order.version + 1;
    await pool.query("UPDATE orders SET status = ?, version = ? WHERE id = ?", [desiredTarget, newVersion, order.id]);
    await pool.query("INSERT INTO timelines (id, order_id, actor_id, action, notes) VALUES (?, ?, ?, ?, ?)", [uuidv4(), order.id, user.id, action, req.body.notes || null]);
    const [updated] = await pool.query("SELECT * FROM orders WHERE id = ?", [order.id]);
    res.json(updated[0]);
  } catch (err) {
    console.error(err); sendProblem(res, "Server error", err.message, 500);
  }
});

// ------------------ PERSONAJES (entity example) ------------------
// Validate esquema
import { z } from "zod";
const personajeCreateSchema = z.object({
  nombre: z.string().min(1),
  raza: z.string().min(1),
  universo: z.preprocess((v) => Number(v), z.number().int().positive()),
  transformacion: z.string().optional().nullable(),
  imagen: z.string().url().optional().nullable()
});

// GET personajes (filters/pagination/search)
app.get("/personajes", async (req, res) => {
  try {
    let page = Math.max(1, Number(req.query.page || 1));
    let limit = Math.min(100, Math.max(1, Number(req.query.limit || 20)));
    const offset = (page - 1) * limit;
    const { q, raza, sort } = req.query;
    const where = []; const params = [];
    if (q) { where.push("(nombre LIKE ?)"); params.push(`%${q}%`); }
    if (raza) { where.push("raza = ?"); params.push(raza); }
    if (req.query.universo || req.query.universe) { const u = req.query.universo || req.query.universe; where.push("universo = ?"); params.push(Number(u)); }
    const whereSQL = where.length ? `WHERE ${where.join(" AND ")}` : "";
    const [countRows] = await pool.query(`SELECT COUNT(*) AS total FROM personajes ${whereSQL}`, params);
    const total = countRows[0].total; const pages = Math.ceil(total/limit);
    let orderBy = "created_at DESC";
    if (sort) {
      const parts = sort.split(",").map(s => s.trim());
      const allowed = ["nombre","universo","created_at"];
      const clauses = [];
      for (const p of parts) { const [f,d] = p.split(":"); if (!allowed.includes(f)) continue; clauses.push(`${f} ${d === "asc" ? "ASC" : "DESC"}`); }
      if (clauses.length) orderBy = clauses.join(", ");
    }
    const sql = `SELECT * FROM personajes ${whereSQL} ORDER BY ${orderBy} LIMIT ? OFFSET ?`;
    const finalParams = [...params, limit, offset];
    const [rows] = await pool.query(sql, finalParams);
    const baseUrl = `${req.protocol}://${req.get("host")}${req.path}`;
    const makeLink = (p) => {
      const qparams = new URLSearchParams({ ...req.query, page: p, limit }).toString();
      return `${baseUrl}?${qparams}`;
    };
    res.json({ meta: { page, limit, total, pages }, links: { self: makeLink(page), next: page < pages ? makeLink(page+1) : null, prev: page > 1 ? makeLink(page-1) : null }, results: rows });
  } catch (err) {
    console.error(err); sendProblem(res, "Server error", err.message, 500);
  }
});

// GET personaje by id
app.get("/personajes/:id", async (req, res) => {
  try {
    const [rows] = await pool.query("SELECT * FROM personajes WHERE id = ?", [req.params.id]);
    if (rows.length === 0) return sendProblem(res, "Not found", "Personaje no encontrado", 404);
    const personaje = rows[0];
    res.setHeader("ETag", makeETag(personaje));
    res.json(personaje);
  } catch (err) {
    console.error(err); sendProblem(res, "Server error", err.message, 500);
  }
});

// POST personaje (Idempotency + auth + roles admin|seller)
app.post("/personajes", requireAuth(JWT_SECRET), requireRole(["admin","seller"]), async (req, res) => {
  try {
    const idempotencyKey = req.headers["idempotency-key"];
    if (!idempotencyKey) return sendProblem(res, "Precondition Required", "Idempotency-Key header required", 428);
    const [existing] = await pool.query("SELECT * FROM idempotency_keys WHERE idempotency_key = ?", [idempotencyKey]);
    if (existing.length) {
      const e = existing[0]; res.setHeader("Content-Type", "application/json"); return res.status(e.status_code || 200).send(e.response_body);
    }
    const parse = personajeCreateSchema.safeParse(req.body);
    if (!parse.success) return sendProblem(res, "Invalid payload", JSON.stringify(parse.error.flatten()), 400);
    const data = parse.data;
    const id = uuidv4();
    await pool.query("INSERT INTO personajes (id, nombre, raza, universo, transformacion, imagen, version) VALUES (?, ?, ?, ?, ?, ?, 1)", [id, data.nombre, data.raza, data.universo, data.transformacion || null, data.imagen || null]);
    await pool.query("INSERT INTO timelines (id, personaje_id, actor_id, action, notes) VALUES (?, ?, ?, 'create', ?)", [uuidv4(), id, req.user?.id || null, `Creado por ${req.user?.username}`]);
    const responseBody = JSON.stringify({ id, ...data });
    await pool.query("INSERT INTO idempotency_keys (id, idempotency_key, owner_id, response_body, status_code) VALUES (?, ?, ?, ?, ?)", [uuidv4(), idempotencyKey, req.user?.id || null, responseBody, 201]);
    res.status(201).json({ id, ...data });
  } catch (err) {
    console.error(err); sendProblem(res, "Server error", err.message, 500);
  }
});

// PATCH personaje (If-Match)
app.patch("/personajes/:id", requireAuth(JWT_SECRET), requireRole(["admin","seller"]), async (req, res) => {
  try {
    const ifMatch = req.headers["if-match"];
    if (!ifMatch) return sendProblem(res, "Precondition Required", "If-Match header required", 428);
    const [rows] = await pool.query("SELECT * FROM personajes WHERE id = ?", [req.params.id]);
    if (rows.length === 0) return sendProblem(res, "Not found", "Personaje no encontrado", 404);
    const current = rows[0];
    if (ifMatch !== makeETag(current)) return sendProblem(res, "Precondition Failed", "ETag mismatch", 412);
    const updates = {}; const allowed = ["nombre","raza","universo","transformacion","imagen"];
    for (const k of allowed) { if (k in req.body && req.body[k] != null) updates[k] = req.body[k]; }
    if (Object.keys(updates).length === 0) return sendProblem(res, "Bad Request", "No fields to update", 400);
    const newVersion = current.version + 1; const setParts = []; const params = [];
    for (const k of Object.keys(updates)) { setParts.push(`${k} = ?`); params.push(updates[k]); }
    setParts.push("version = ?"); params.push(newVersion); params.push(req.params.id);
    await pool.query(`UPDATE personajes SET ${setParts.join(", ")} WHERE id = ?`, params);
    await pool.query("INSERT INTO timelines (id, personaje_id, actor_id, action, notes) VALUES (?, ?, ?, 'update', ?)", [uuidv4(), req.params.id, req.user?.id || null, `Actualizado por ${req.user?.username}`]);
    const [updatedRows] = await pool.query("SELECT * FROM personajes WHERE id = ?", [req.params.id]);
    res.setHeader("ETag", makeETag(updatedRows[0])); res.json(updatedRows[0]);
  } catch (err) {
    console.error(err); sendProblem(res, "Server error", err.message, 500);
  }
});

// DELETE personaje (admin only)
app.delete("/personajes/:id", requireAuth(JWT_SECRET), requireRole(["admin"]), async (req, res) => {
  try {
    const [rows] = await pool.query("SELECT * FROM personajes WHERE id = ?", [req.params.id]);
    if (rows.length === 0) return sendProblem(res, "Not found", "Personaje no encontrado", 404);
    await pool.query("DELETE FROM personajes WHERE id = ?", [req.params.id]);
    await pool.query("INSERT INTO timelines (id, personaje_id, actor_id, action, notes) VALUES (?, ?, ?, 'delete', ?)", [uuidv4(), req.params.id, req.user?.id || null, `Eliminado por ${req.user?.username}`]);
    res.sendStatus(204);
  } catch (err) {
    console.error(err); sendProblem(res, "Server error", err.message, 500);
  }
});

// generic error handler
app.use((err, req, res, next) => {
  console.error(err); sendProblem(res, "Server error", err.message, 500);
});

// start
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`API running on http://localhost:${PORT}`));
