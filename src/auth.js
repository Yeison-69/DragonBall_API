// src/auth.js
import jwt from "jsonwebtoken";
import bcrypt from "bcrypt";

// Generar tokens
export const generateAccessToken = (payload, secret, expiresIn = "15m") => {
  return jwt.sign(payload, secret, { expiresIn });
};

export const generateRefreshToken = (payload, secret, expiresIn = "7d") => {
  return jwt.sign(payload, secret, { expiresIn });
};

// Verificar tokens
export const verifyToken = (token, secret) => {
  try {
    return jwt.verify(token, secret);
  } catch (err) {
    return null;
  }
};

// Hash de contraseñas
export const hashPassword = async (plain) => {
  const salt = await bcrypt.genSalt(10);
  return bcrypt.hash(plain, salt);
};

export const comparePassword = async (plain, hash) => {
  return bcrypt.compare(plain, hash);
};

// Problema estándar JSON (reutilizable)
export const problem = (title, detail, status = 400, code = null) => {
  const body = { type: "about:blank", title, status, detail };
  if (code) body.code = code;
  return body;
};

// Middleware: requiere autenticación
export const requireAuth = (verifySecret) => (req, res, next) => {
  const auth = req.headers.authorization;
  if (!auth || !auth.startsWith("Bearer ")) {
    return res.status(401).json(problem("Unauthorized", "No token provided", 401));
  }
  const token = auth.split(" ")[1];
  const payload = verifyToken(token, verifySecret);
  if (!payload) return res.status(401).json(problem("Unauthorized", "Invalid or expired token", 401));
  req.user = payload;
  next();
};

// Middleware: control de roles
export const requireRole = (roles) => (req, res, next) => {
  if (!req.user) return res.status(401).json(problem("Unauthorized", "Missing user", 401));
  if (!roles.includes(req.user.role)) return res.status(403).json(problem("Forbidden", "No access for this role", 403));
  next();
};
