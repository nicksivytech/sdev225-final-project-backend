const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET || 'dev-secret-change-in-render-env';

const allowedOrigins = [
  'https://sarahcherese.github.io',
  'https://nicksivytech.github.io',
  'http://localhost:5173',
  'http://localhost:3000',
  'http://127.0.0.1:5173'
];

app.use(
  cors({
    origin(origin, callback) {
      if (!origin || allowedOrigins.includes(origin)) {
        return callback(null, true);
      }
      return callback(new Error('Not allowed by CORS'));
    },
    credentials: true
  })
);
app.use(express.json());

// --- Database Setup (MongoDB with safe in-memory fallback) ---
let dbConnected = false;
const MONGO_URI = process.env.MONGO_URI;

const userSchema = new mongoose.Schema({
  email: { type: String, required: true, unique: true, lowercase: true, trim: true },
  passwordHash: { type: String, required: true },
  role: { type: String, enum: ['student', 'teacher'], default: 'student' },
  name: { type: String, default: '' }
});

const courseSchema = new mongoose.Schema(
  {
    number: { type: String, required: true, trim: true },
    name: { type: String, required: true, trim: true },
    subject: { type: String, required: true, trim: true },
    credits: { type: Number, required: true, min: 1 },
    description: { type: String, required: true, trim: true }
  },
  { timestamps: true }
);

const User = mongoose.model('User', userSchema);
const Course = mongoose.model('Course', courseSchema);

// Seeded fallback store when MongoDB is not connected
const seedPasswordHash = bcrypt.hashSync('password123', 10);
let memoryUsers = [
  {
    id: 'user-teacher-1',
    email: 'teacher@example.com',
    passwordHash: seedPasswordHash,
    role: 'teacher',
    name: 'Demo Teacher'
  },
  {
    id: 'user-student-1',
    email: 'student@example.com',
    passwordHash: seedPasswordHash,
    role: 'student',
    name: 'Demo Student'
  }
];

let nextCourseId = 4;
let memoryCourses = [
  {
    id: '1',
    number: 'SDEV 255',
    name: 'Web Application Development',
    subject: 'Software Development',
    credits: 3,
    description: 'Learn to develop modern web applications.'
  },
  {
    id: '2',
    number: 'SDEV 140',
    name: 'Introduction to Software Development',
    subject: 'Software Development',
    credits: 3,
    description: 'Explore programming concepts and software development.'
  },
  {
    id: '3',
    number: 'MATH 136',
    name: 'College Algebra',
    subject: 'Mathematics',
    credits: 3,
    description: 'Study algebraic concepts and mathematical problem solving.'
  }
];

async function seedMongoUsers() {
  const defaults = [
    { email: 'teacher@example.com', role: 'teacher', name: 'Demo Teacher' },
    { email: 'student@example.com', role: 'student', name: 'Demo Student' }
  ];

  for (const item of defaults) {
    const existing = await User.findOne({ email: item.email });
    if (!existing) {
      await User.create({
        email: item.email,
        passwordHash: bcrypt.hashSync('password123', 10),
        role: item.role,
        name: item.name
      });
    }
  }
}

if (MONGO_URI) {
  mongoose
    .connect(MONGO_URI)
    .then(async () => {
      dbConnected = true;
      console.log('Connected to MongoDB');
      await seedMongoUsers();
    })
    .catch((err) => {
      console.log('MongoDB unavailable, using in-memory store:', err.message);
    });
} else {
  console.log('No MONGO_URI set; running with in-memory store and demo accounts.');
}

// --- Auth & Role Middleware ---
function authenticateToken(req, res, next) {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;

  if (!token) {
    return res.status(401).json({ error: 'Authentication token required' });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    return next();
  } catch (err) {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

function requireRole(...allowedRoles) {
  return (req, res, next) => {
    if (!req.user || !allowedRoles.includes(req.user.role)) {
      return res.status(403).json({