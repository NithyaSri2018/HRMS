/**
 * ─────────────────────────────────────────────────────────────────────────────
 *  HRMS LOGIN — MOCK BACKEND SERVER  (DYNAMIC AUTH VERSION)
 *  File: server.js
 * ─────────────────────────────────────────────────────────────────────────────
 *
 *  WHAT CHANGED FROM v1
 *  ---------------------
 *  • No more 2 hardcoded users. Users now live in db.json on disk —
 *    a real, growing list that persists across server restarts.
 *  • Login looks up whoever exists in db.json — mirrors the real
 *    authService.checkLoginCredentials() querying userAuthModel.
 *  • Added POST /api/admin/employee/create — lets an ADMIN create new
 *    employee logins at runtime. This is how the user list grows.
 *  • db.json schema is field-for-field identical to authModel.js
 *    (emp_id, email, password, role, refresh_token, is_logged_in,
 *     failed_attempts, lock_until) so swapping in Sequelize later
 *    is a drop-in replacement, not a rewrite.
 *
 *  HOW TO RUN
 *  ----------
 *  1.  npm install
 *  2.  node server.js
 *  Server starts at → http://localhost:3443
 *  On first run, db.json is auto-created with ONE seed admin account.
 *
 *  SEED ADMIN (only exists until you create more users)
 *  ------------------------------------------------------
 *  employeeId: ADMIN001   password: Admin@123
 *
 *  HOW THE USER LIST GROWS
 *  ------------------------
 *  1. Login as ADMIN001 / Admin@123
 *  2. Call POST /api/admin/employee/create (the UI has a form for this)
 *  3. That new employee can now log in with their own credentials
 *  4. Every login re-reads db.json — so it is genuinely dynamic
 *
 *  INTEGRATION (when real backend is ready)
 *  ----------------------------------------
 *  • Replace readDB()/writeDB() with Sequelize userAuthModel queries
 *  • Replace API_KEYS_FILE with a real apiKeyModel table
 *  • tokenService, ApiResponse, ApiError classes → copy as-is
 *  • cookieOptions.secure = true (when on HTTPS)
 * ─────────────────────────────────────────────────────────────────────────────
 */

import express      from "express";
import cors         from "cors";
import cookieParser from "cookie-parser";
import bcrypt       from "bcryptjs";
import jwt          from "jsonwebtoken";
import rateLimit    from "express-rate-limit";
import crypto       from "crypto";
import fs           from "fs";
import path         from "path";
import { fileURLToPath } from "url";

const __filename = fileURLToPath(import.meta.url);
const __dirname  = path.dirname(__filename);

const app  = express();
const PORT = 3443;

const ALLOWED_ORIGINS = [
  "http://localhost:5173",
  "http://127.0.0.1:5173",
  "http://localhost:5500",
  "http://127.0.0.1:5500",
  "http://localhost:3443",
  "http://127.0.0.1:3443",
];

// ─── CONFIG (mirrors real backend .env keys exactly) ──────────────
const JWT_SECRET         = "hrms_dev_secret_replace_in_production_2024";
const ACCESS_TOKEN_TIME  = "15m";
const REFRESH_TOKEN_TIME = "7d";

// ─── ROLES ENUM (mirrors HRMS-Backend/utils/enums.js exactly) ─────
const rolesEnum = {
  ADMIN:    "ADMIN",
  HR:       "HR",
  MANAGER:  "MANAGER",
  EMPLOYEE: "EMPLOYEE",
};

// ═════════════════════════════════════════════════════════════════
//  FILE-BACKED USER STORE  (replace with Sequelize later)
//  db.json schema mirrors models/auth/authModel.js field-for-field
// ═════════════════════════════════════════════════════════════════
const DB_FILE  = path.join(__dirname, "db.json");
const KEY_FILE = path.join(__dirname, "apikeys.json");

function readDB() {
  if (!fs.existsSync(DB_FILE)) seedDB();
  return JSON.parse(fs.readFileSync(DB_FILE, "utf-8"));
}
function writeDB(data) {
  fs.writeFileSync(DB_FILE, JSON.stringify(data, null, 2));
}
function seedDB() {
  const seedAdmin = {
    emp_id:          "ADMIN001",
    email:            "admin@teksolvent.com",
    password:         bcrypt.hashSync("Admin@123", 10),
    role:             rolesEnum.ADMIN,
    first_name:       "Admin",
    last_name:        "User",
    refresh_token:    null,
    is_logged_in:     false,
    failed_attempts:  0,
    lock_until:       null,
    created_at:       new Date().toISOString(),
  };
  writeDB({ users: [seedAdmin] });
  console.log("  → db.json created with seed admin: ADMIN001 / Admin@123");
}

function readKeys() {
  if (!fs.existsSync(KEY_FILE)) writeKeys([]);
  return JSON.parse(fs.readFileSync(KEY_FILE, "utf-8"));
}
function writeKeys(data) {
  fs.writeFileSync(KEY_FILE, JSON.stringify(data, null, 2));
}

// Dynamic lookups — every call re-reads db.json, so newly created
// employees are immediately able to log in without a server restart.
function findUserById(empId) {
  const db = readDB();
  return db.users.find(u => u.emp_id === empId) || null;
}
function findUserByEmail(email) {
  const db = readDB();
  return db.users.find(u => u.email === email) || null;
}
function updateUser(empId, patch) {
  const db = readDB();
  const idx = db.users.findIndex(u => u.emp_id === empId);
  if (idx === -1) return null;
  db.users[idx] = { ...db.users[idx], ...patch };
  writeDB(db);
  return db.users[idx];
}
function insertUser(user) {
  const db = readDB();
  db.users.push(user);
  writeDB(db);
  return user;
}

// ═════════════════════════════════════════════════════════════════
//  UTILS — mirrors real backend utils exactly
// ═════════════════════════════════════════════════════════════════
class ApiResponse {
  constructor(statusCode, data, message = "Success") {
    this.statusCode = statusCode;
    this.data       = data;
    this.message    = message;
    this.success    = statusCode < 400;
  }
}
class ApiError extends Error {
  constructor(statusCode, message = "Something went wrong", errors = []) {
    super(message);
    this.statusCode = statusCode;
    this.data       = null;
    this.message    = message;
    this.success    = false;
    this.errors     = errors;
  }
}
const asyncHandler = (fn) => (req, res, next) =>
  Promise.resolve(fn(req, res, next)).catch(next);

const tokenService = {
  getJwtAccessToken: (payload) =>
    jwt.sign(payload, JWT_SECRET, { expiresIn: ACCESS_TOKEN_TIME }),
  getJwtRefreshToken: (payload) =>
    jwt.sign(payload, JWT_SECRET, { expiresIn: REFRESH_TOKEN_TIME }),
  verifyToken: (token) => {
    try { return jwt.verify(token, JWT_SECRET); }
    catch { throw new ApiError(401, "Token Expired"); }
  },
};

const tokenAuth = (req, res, next) => {
  const token =
    req.cookies?.accessToken ||
    req.headers["authorization"]?.replace("Bearer ", "");
  if (!token) throw new ApiError(404, "Access Denied: No token provided");
  try {
    const decoded = tokenService.verifyToken(token);
    req.user = decoded;
    req.body.employeeId = decoded.eId;
    next();
  } catch {
    throw new ApiError(401, "Token has expired. Please login again.");
  }
};
const requireRole = (...roles) => (req, res, next) => {
  if (!roles.includes(req.user?.role)) {
    throw new ApiError(403, "Access denied: insufficient permissions");
  }
  next();
};

app.use(cors({
  origin: (origin, cb) => {
    if (!origin || ALLOWED_ORIGINS.includes(origin)) return cb(null, true);
    cb(new Error("CORS origin not allowed"));
  },
  credentials: true,
}));
app.use(express.json());
app.use(cookieParser());
app.use((req, res, next) => {
  res.removeHeader("X-Powered-By");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  next();
});

// Serve the front-end from the same origin so cookies are same-site during dev.
app.use(express.static(path.join(__dirname)));
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'index.html')));

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max:      10,
  message:  "Too many login attempts. Try again after 15 minutes.",
});

const cookieOpts = {
  httpOnly: true,
  secure: false,
  sameSite: "none",
  path: "/",
};

// ═════════════════════════════════════════════════════════════════
//  AUTH ROUTES — login now queries db.json dynamically
// ═════════════════════════════════════════════════════════════════

// POST /api/auth/login
app.post("/api/auth/login", loginLimiter, asyncHandler(async (req, res) => {
  const { employeeId, password } = req.body;

  if (!employeeId || !password)
    throw new ApiError(400, "Employee ID or password cannot be empty");

  // Dynamic lookup — checks the CURRENT contents of db.json,
  // so any employee created after server start can log in immediately.
  const user = findUserById(employeeId);
  if (!user)
    throw new ApiError(401, "Incorrect Employee ID or Password, please try again");

  if (user.lock_until && new Date() < new Date(user.lock_until)) {
    const mins = Math.ceil((new Date(user.lock_until) - Date.now()) / 60000);
    throw new ApiError(429, `Account locked. Try again in ${mins} minute(s).`);
  }

  const match = await bcrypt.compare(password, user.password);
  if (!match) {
    const attempts = user.failed_attempts + 1;
    if (attempts >= 5) {
      updateUser(user.emp_id, { failed_attempts: 0, lock_until: new Date(Date.now() + 15*60*1000).toISOString() });
      throw new ApiError(429, "Account locked for 15 minutes after too many failed attempts.");
    }
    updateUser(user.emp_id, { failed_attempts: attempts });
    throw new ApiError(401, "Incorrect Employee ID or Password, please try again");
  }

  const payload      = { eId: user.emp_id, role: user.role };
  const accessToken  = tokenService.getJwtAccessToken(payload);
  const refreshToken = tokenService.getJwtRefreshToken(payload);

  updateUser(user.emp_id, {
    failed_attempts: 0,
    lock_until:      null,
    refresh_token:   refreshToken,
    is_logged_in:    true,
  });

  return res
    .status(200)
    .cookie("accessToken",  accessToken,  cookieOpts)
    .cookie("refreshToken", refreshToken, cookieOpts)
    .json(new ApiResponse(200, {
      role:         user.role,
      empId:        user.emp_id,
      email:        user.email,
      first_name:   user.first_name,
      last_name:    user.last_name,
      isLoggedIn:   true,
      accessToken,
      refreshToken,
    }, "User logged in successfully"));
}));

// GET /api/auth/logout
app.get("/api/auth/logout", tokenAuth, asyncHandler(async (req, res) => {
  const user = findUserById(req.user.eId);
  if (user) updateUser(user.emp_id, { is_logged_in: false, refresh_token: null });
  return res
    .clearCookie("accessToken")
    .clearCookie("refreshToken")
    .status(200)
    .json(new ApiResponse(200, null, "User logged out successfully"));
}));

// GET /api/auth/me  — returns minimal session info and token expiry
app.get("/api/auth/me", tokenAuth, asyncHandler(async (req, res) => {
  const user = findUserById(req.user.eId);
  if (!user) throw new ApiError(404, "User not found");
  // do NOT include password or refresh_token in the response
  const payload = {
    empId: user.emp_id,
    role:  user.role,
    email: user.email,
    first_name: user.first_name,
    last_name: user.last_name,
    exp: req.user.exp,
  };
  return res.status(200).json(new ApiResponse(200, payload, "Session valid"));
}));

// POST /api/auth/resetPassword
app.post("/api/auth/resetPassword", asyncHandler(async (req, res) => {
  const { emailId } = req.body;
  const user = findUserByEmail(emailId);
  if (!user) throw new ApiError(404, "No account found with that email");
  return res.status(200).json(
    new ApiResponse(200, { email: user.email }, "Password reset link sent to your email")
  );
}));

// ═════════════════════════════════════════════════════════════════
//  ADMIN — CREATE EMPLOYEE  (this is what makes auth "dynamic")
//  Only an ADMIN can call this. Mirrors real
//  routes/admin/allEmployeeRoutes.js create-employee endpoint.
// ═════════════════════════════════════════════════════════════════
app.post(
  "/api/admin/employee/create",
  tokenAuth,
  requireRole(rolesEnum.ADMIN),
  asyncHandler(async (req, res) => {
    const { empId, email, password, role, firstName, lastName } = req.body;

    if (!empId || !email || !password || !role)
      throw new ApiError(400, "empId, email, password and role are required");

    if (!Object.values(rolesEnum).includes(role))
      throw new ApiError(400, `role must be one of: ${Object.values(rolesEnum).join(", ")}`);

    if (findUserById(empId))
      throw new ApiError(409, `Employee ID ${empId} already exists`);
    if (findUserByEmail(email))
      throw new ApiError(409, `Email ${email} is already registered`);

    const hashed = await bcrypt.hash(password, 10);
    const newUser = {
      emp_id:          empId,
      email,
      password:        hashed,
      role,
      first_name:      firstName || "",
      last_name:       lastName  || "",
      refresh_token:   null,
      is_logged_in:    false,
      failed_attempts: 0,
      lock_until:      null,
      created_at:      new Date().toISOString(),
    };
    insertUser(newUser);

    return res.status(201).json(new ApiResponse(201, {
      empId: newUser.emp_id, email: newUser.email, role: newUser.role,
    }, `Employee ${empId} created successfully — they can log in immediately`));
  })
);

// GET /api/admin/employee/list  (ADMIN only — see who can currently log in)
app.get(
  "/api/admin/employee/list",
  tokenAuth,
  requireRole(rolesEnum.ADMIN),
  asyncHandler(async (req, res) => {
    const db = readDB();
    const list = db.users.map(u => ({
      empId:      u.emp_id,
      email:      u.email,
      role:       u.role,
      firstName:  u.first_name,
      lastName:   u.last_name,
      isLoggedIn: u.is_logged_in,
      createdAt:  u.created_at,
    }));
    return res.status(200).json(new ApiResponse(200, list, "Employee list fetched"));
  })
);

// ═════════════════════════════════════════════════════════════════
//  API KEY ROUTES (file-backed, same pattern as user store)
// ═════════════════════════════════════════════════════════════════
const ROLE_SCOPES = {
  ADMIN:    ["read:all","write:all","delete:employees","read:payroll","manage:apikeys"],
  HR:       ["read:all","write:employees","read:payroll"],
  MANAGER:  ["read:team","approve:leave","read:attendance"],
  EMPLOYEE: ["read:self","apply:leave","read:payslip","read:assets"],
};

app.post("/api/apikeys/generate", tokenAuth, asyncHandler(async (req, res) => {
  const { name, scopes } = req.body;
  const { eId, role }    = req.user;

  if (!name?.trim()) throw new ApiError(400, "Key name is required");

  const allowed     = ROLE_SCOPES[role] || [];
  const validScopes = (Array.isArray(scopes) ? scopes : []).filter(s => allowed.includes(s));
  if (!validScopes.length) throw new ApiError(400, "Select at least one valid scope for your role");

  const rawKey = `hrms_${role.slice(0,3).toLowerCase()}_${crypto.randomBytes(32).toString("hex")}`;
  const keys = readKeys();
  keys.push({
    key: rawKey, emp_id: eId, role, name: name.trim(),
    scopes: validScopes, createdAt: new Date().toISOString(), revoked: false,
  });
  writeKeys(keys);

  return res.status(200).json(new ApiResponse(200, {
    apiKey: rawKey, name: name.trim(), scopes: validScopes, role,
    warning: "Copy this key now. It will NOT be shown again.",
  }, "API key generated successfully"));
}));

app.get("/api/apikeys", tokenAuth, asyncHandler(async (req, res) => {
  const keys = readKeys()
    .filter(k => k.emp_id === req.user.eId)
    .map(k => ({
      keyPreview: k.key.slice(0, 18) + "••••••••••••",
      name: k.name, scopes: k.scopes, role: k.role,
      createdAt: k.createdAt, revoked: k.revoked,
    }));
  return res.status(200).json(new ApiResponse(200, keys, "API keys fetched"));
}));

app.delete("/api/apikeys/revoke", tokenAuth, asyncHandler(async (req, res) => {
  const { keyPreview } = req.body;
  const { eId, role }  = req.user;
  const prefix = (keyPreview || "").replace(/•+$/, "");

  const keys = readKeys();
  const entry = keys.find(k => k.key.startsWith(prefix));
  if (!entry) throw new ApiError(404, "API key not found");
  if (entry.emp_id !== eId && role !== rolesEnum.ADMIN)
    throw new ApiError(403, "You can only revoke your own keys");

  entry.revoked = true;
  writeKeys(keys);
  return res.status(200).json(new ApiResponse(200, null, "API key revoked"));
}));

// ─── GLOBAL ERROR HANDLER ──────────────────────────────────────────
app.use((err, req, res, _next) => {
  const code = err.statusCode || 500;
  res.status(code).json(new ApiResponse(code, null, err.message || "Internal Server Error"));
});

// ─── START ──────────────────────────────────────────────────────────
app.listen(PORT, () => {
  if (!fs.existsSync(DB_FILE)) seedDB();
  const db = readDB();
  console.log("\n╔═══════════════════════════════════════════╗");
  console.log("║  HRMS Login — Dynamic Mock Backend        ║");
  console.log(`║  http://localhost:${PORT}                   ║`);
  console.log("╚═══════════════════════════════════════════╝");
  console.log(`\n  Users currently in db.json: ${db.users.length}`);
  db.users.forEach(u => console.log(`   • ${u.emp_id}  (${u.role})  ${u.email}`));
  console.log("\n  Seed admin (only if this is a fresh db.json):");
  console.log("  ADMIN001 / Admin@123");
  console.log("\n  New employees can be created via:");
  console.log("  POST /api/admin/employee/create   (requires ADMIN login)");
  console.log("  → They can log in immediately, no restart needed.\n");
});