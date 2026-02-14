require("dotenv").config();
const express = require("express");
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const cors = require("cors");
const crypto = require("crypto");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || "fallback_secret";

// ─── Middleware ───────────────────────────────────────────────
app.use(cors());
app.use(express.json());

// ─── Database Setup ──────────────────────────────────────────
const db = new Database(path.join(__dirname, "poster_votes.db"));
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user'
  );

  CREATE TABLE IF NOT EXISTS batches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    batch_num TEXT UNIQUE NOT NULL,
    leader_name TEXT NOT NULL,
    staff_votes INTEGER DEFAULT 0,
    student_votes INTEGER DEFAULT 0
  );

  CREATE TABLE IF NOT EXISTS student_votes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    roll_number TEXT NOT NULL,
    batch_id INTEGER NOT NULL,
    votes INTEGER NOT NULL,
    FOREIGN KEY (batch_id) REFERENCES batches(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS staff_votes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    staff_token TEXT NOT NULL,
    batch_id INTEGER NOT NULL,
    votes INTEGER NOT NULL,
    FOREIGN KEY (batch_id) REFERENCES batches(id) ON DELETE CASCADE
  );
`);

// ─── Seed Admin ──────────────────────────────────────────────
const existingAdmin = db
  .prepare("SELECT id FROM users WHERE role = 'admin' LIMIT 1")
  .get();

if (!existingAdmin) {
  const hashedPassword = bcrypt.hashSync("Kiran@20", 10);
  db.prepare(
    "INSERT INTO users (username, password, role) VALUES (?, ?, 'admin')",
  ).run("KephaKiran", hashedPassword);
  console.log("✅ Admin account seeded (KephaKiran)");
}

// ─── Auth Helpers ────────────────────────────────────────────

/** Verify JWT and attach decoded payload to req.user */
function authenticateToken(req, res, next) {
  const authHeader = req.headers["authorization"];
  const token = authHeader && authHeader.split(" ")[1]; // Bearer <token>

  if (!token) {
    return res.status(401).json({ message: "Unauthorized" });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded; // { id, username, role }
    next();
  } catch {
    return res.status(401).json({ message: "Unauthorized" });
  }
}

/** Ensure the authenticated user is an admin */
function authorizeAdmin(req, res, next) {
  if (req.user.role !== "admin") {
    return res.status(403).json({ message: "Forbidden: Admins only" });
  }
  next();
}

// ═════════════════════════════════════════════════════════════
//  ROUTES
// ═════════════════════════════════════════════════════════════

// ─── POST /admin — Admin Login ───────────────────────────────
app.post("/admin", (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res
      .status(400)
      .json({ message: "Username and password are required" });
  }

  const user = db
    .prepare("SELECT * FROM users WHERE username = ? AND role = 'admin'")
    .get(username);

  if (!user || !bcrypt.compareSync(password, user.password)) {
    return res.status(401).json({ message: "Invalid admin credentials" });
  }

  const token = jwt.sign(
    { id: user.id, username: user.username, role: user.role },
    JWT_SECRET,
    { expiresIn: "8h" },
  );

  res.json({ message: "Admin login successful", token });
});

// ─── POST /login — User Login ────────────────────────────────
app.post("/login", (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res
      .status(400)
      .json({ message: "Username and password are required" });
  }

  const user = db
    .prepare("SELECT * FROM users WHERE username = ?")
    .get(username);

  if (!user || !bcrypt.compareSync(password, user.password)) {
    return res.status(401).json({ message: "Invalid credentials" });
  }

  const token = jwt.sign(
    { id: user.id, username: user.username, role: user.role },
    JWT_SECRET,
    { expiresIn: "8h" },
  );

  res.json({ message: "Login successful", token, role: user.role });
});

// ─── POST /adduser — Admin creates a user ────────────────────
app.post("/adduser", authenticateToken, authorizeAdmin, (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res
      .status(400)
      .json({ message: "Username and password are required" });
  }

  const existing = db
    .prepare("SELECT id FROM users WHERE username = ?")
    .get(username);

  if (existing) {
    return res.status(409).json({ message: "Username already exists" });
  }

  const hashedPassword = bcrypt.hashSync(password, 10);
  const result = db
    .prepare(
      "INSERT INTO users (username, password, role) VALUES (?, ?, 'user')",
    )
    .run(username, hashedPassword);

  res.status(201).json({
    message: "User created successfully",
    user: { id: result.lastInsertRowid, username, role: "user" },
  });
});

// ─── POST /addbatch — Admin adds a batch ─────────────────────
app.post("/addbatch", authenticateToken, authorizeAdmin, (req, res) => {
  const { batch_num, leader_name } = req.body;

  if (!batch_num || !leader_name) {
    return res
      .status(400)
      .json({ message: "batch_num and leader_name are required" });
  }

  const existing = db
    .prepare("SELECT id FROM batches WHERE batch_num = ?")
    .get(batch_num);

  if (existing) {
    return res.status(409).json({ message: "Batch already exists" });
  }

  const result = db
    .prepare("INSERT INTO batches (batch_num, leader_name) VALUES (?, ?)")
    .run(batch_num, leader_name);

  res.status(201).json({
    message: "Batch created successfully",
    batch: {
      id: result.lastInsertRowid,
      batch_num,
      leader_name,
      staff_votes: 0,
      student_votes: 0,
    },
  });
});

// ─── GET /results — Admin views results ──────────────────────
app.get("/results", authenticateToken, authorizeAdmin, (req, res) => {
  const order = req.query.order;

  let orderClause;
  if (order === "staff") {
    orderClause = "ORDER BY staff_votes DESC";
  } else if (order === "total") {
    orderClause = "ORDER BY (staff_votes + student_votes) DESC";
  } else {
    // default: students
    orderClause = "ORDER BY student_votes DESC";
  }

  const results = db
    .prepare(
      `SELECT batch_num, leader_name, staff_votes, student_votes,
              (staff_votes + student_votes) AS total_votes
       FROM batches ${orderClause}`,
    )
    .all();

  res.json({ results });
});

// ─── GET /batches — Admin lists batches ──────────────────────
app.get("/batches", authenticateToken, authorizeAdmin, (req, res) => {
  const batches = db
    .prepare(
      "SELECT id, batch_num, leader_name, staff_votes, student_votes FROM batches",
    )
    .all();

  res.json({ batches });
});

// ─── DELETE /batches/:id — Admin deletes a batch ─────────────
app.delete("/batches/:id", authenticateToken, authorizeAdmin, (req, res) => {
  const { id } = req.params;

  const batch = db.prepare("SELECT id FROM batches WHERE id = ?").get(id);
  if (!batch) {
    return res.status(404).json({ message: "Batch not found" });
  }

  db.prepare("DELETE FROM batches WHERE id = ?").run(id);
  res.json({ message: "Batch deleted successfully" });
});

// ─── GET /users — Admin lists users ──────────────────────────
app.get("/users", authenticateToken, authorizeAdmin, (req, res) => {
  const users = db.prepare("SELECT id, username, role FROM users").all();

  res.json({ users });
});

// ─── DELETE /users/:id — Admin deletes a user ────────────────
app.delete("/users/:id", authenticateToken, authorizeAdmin, (req, res) => {
  const { id } = req.params;

  const user = db.prepare("SELECT id, role FROM users WHERE id = ?").get(id);
  if (!user) {
    return res.status(404).json({ message: "User not found" });
  }

  if (user.role === "admin") {
    return res.status(403).json({ message: "Cannot delete admin account" });
  }

  db.prepare("DELETE FROM users WHERE id = ?").run(id);
  res.json({ message: "User deleted successfully" });
});

// ═════════════════════════════════════════════════════════════
//  STUDENT ROUTES (requires login)
// ═════════════════════════════════════════════════════════════

// ─── GET /students/batches — Get available batches for voting
app.get("/students/batches", authenticateToken, (req, res) => {
  const batches = db
    .prepare("SELECT id, batch_num, leader_name FROM batches")
    .all();

  res.json({ batches });
});

// ─── GET /students/check/:rollNumber — Check if already voted
app.get("/students/check/:rollNumber", authenticateToken, (req, res) => {
  const rollNumber = req.params.rollNumber.trim().toUpperCase();

  const existing = db
    .prepare("SELECT id FROM student_votes WHERE roll_number = ? LIMIT 1")
    .get(rollNumber);

  res.json({ hasVoted: !!existing });
});

// ─── POST /students — Submit student votes ───────────────────
app.post("/students", authenticateToken, (req, res) => {
  const { votes } = req.body;
  const roll_number = (req.body.roll_number || "").trim().toUpperCase();
  // votes = [ { batch_id: 1, votes: 3 }, { batch_id: 2, votes: 5 }, ... ]

  if (!roll_number || !Array.isArray(votes) || votes.length === 0) {
    return res
      .status(400)
      .json({ message: "roll_number and votes array are required" });
  }

  // Check if roll number already voted
  const existing = db
    .prepare("SELECT id FROM student_votes WHERE roll_number = ? LIMIT 1")
    .get(roll_number);

  if (existing) {
    return res
      .status(409)
      .json({ message: "This roll number has already voted" });
  }

  // Validate total votes must be exactly 10
  const totalVotes = votes.reduce((sum, v) => sum + (v.votes || 0), 0);
  if (totalVotes !== 10) {
    return res.status(400).json({ message: "All 10 votes must be used" });
  }

  // Validate each vote entry
  for (const v of votes) {
    if (!v.batch_id || typeof v.votes !== "number" || v.votes < 0) {
      return res.status(400).json({
        message: "Each vote must have a valid batch_id and votes count",
      });
    }
    const batch = db
      .prepare("SELECT id FROM batches WHERE id = ?")
      .get(v.batch_id);
    if (!batch) {
      return res
        .status(404)
        .json({ message: `Batch with id ${v.batch_id} not found` });
    }
  }

  // Insert votes in a transaction
  const insertVote = db.prepare(
    "INSERT INTO student_votes (roll_number, batch_id, votes) VALUES (?, ?, ?)",
  );
  const updateBatch = db.prepare(
    "UPDATE batches SET student_votes = student_votes + ? WHERE id = ?",
  );

  const transaction = db.transaction((votesList) => {
    for (const v of votesList) {
      insertVote.run(roll_number, v.batch_id, v.votes);
      updateBatch.run(v.votes, v.batch_id);
    }
  });

  transaction(votes);

  res.status(201).json({ message: "Student votes recorded successfully" });
});

// ═════════════════════════════════════════════════════════════
//  STAFF ROUTES (no login required)
// ═════════════════════════════════════════════════════════════

// ─── GET /staff/batches — Get available batches for staff voting
app.get("/staff/batches", (req, res) => {
  const batches = db
    .prepare("SELECT id, batch_num, leader_name FROM batches")
    .all();

  res.json({ batches });
});

// ─── POST /staff — Submit staff votes ────────────────────────
app.post("/staff", (req, res) => {
  const { votes } = req.body;
  // votes = [ { batch_id: 1, votes: 10 }, { batch_id: 2, votes: 20 }, ... ]

  if (!Array.isArray(votes) || votes.length === 0) {
    return res.status(400).json({ message: "votes array is required" });
  }

  // Validate total votes ≤ 50
  const totalVotes = votes.reduce((sum, v) => sum + (v.votes || 0), 0);
  if (totalVotes > 50 || totalVotes < 1) {
    return res
      .status(400)
      .json({ message: "Total votes must be between 1 and 50" });
  }

  // Validate each vote entry
  for (const v of votes) {
    if (!v.batch_id || typeof v.votes !== "number" || v.votes < 0) {
      return res.status(400).json({
        message: "Each vote must have a valid batch_id and votes count",
      });
    }
    const batch = db
      .prepare("SELECT id FROM batches WHERE id = ?")
      .get(v.batch_id);
    if (!batch) {
      return res
        .status(404)
        .json({ message: `Batch with id ${v.batch_id} not found` });
    }
  }

  // Generate a unique token for this staff submission
  const staffToken = crypto.randomUUID();

  // Insert votes in a transaction
  const insertVote = db.prepare(
    "INSERT INTO staff_votes (staff_token, batch_id, votes) VALUES (?, ?, ?)",
  );
  const updateBatch = db.prepare(
    "UPDATE batches SET staff_votes = staff_votes + ? WHERE id = ?",
  );

  const transaction = db.transaction((votesList) => {
    for (const v of votesList) {
      insertVote.run(staffToken, v.batch_id, v.votes);
      updateBatch.run(v.votes, v.batch_id);
    }
  });

  transaction(votes);

  res.status(201).json({ message: "Staff votes recorded successfully" });
});

// ─── Start Server ────────────────────────────────────────────
app.listen(PORT, () => {
  console.log(`🚀 Poster Votes server running on http://localhost:${PORT}`);
});
