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
        error: `Access denied. Requires role: ${allowedRoles.join(' or ')}`
      });
    }
    return next();
  };
}

function normalizeCourseInput(body) {
  return {
    number: (body.number ?? body.courseNumber ?? '').toString().trim(),
    name: (body.name ?? body.courseName ?? '').toString().trim(),
    subject: (body.subject ?? '').toString().trim(),
    credits: Number(body.credits),
    description: (body.description ?? '').toString().trim()
  };
}

app.get('/', (req, res) => {
  res.json({ status: 'ok', message: 'CollegeConnect Auth & Courses API is running' });
});

app.post('/api/auth/register', async (req, res) => {
  try {
    const email = (req.body.email || '').toLowerCase().trim();
    const password = req.body.password || '';
    const requestedRole = req.body.role === 'teacher' ? 'teacher' : 'student';
    const name = (req.body.name || '').trim();

    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required' });
    }

    const passwordHash = await bcrypt.hash(password, 10);

    if (dbConnected) {
      const existing = await User.findOne({ email });
      if (existing) {
        return res.status(409).json({ error: 'User with this email already exists' });
      }
      const created = await User.create({ email, passwordHash, role: requestedRole, name });
      const token = jwt.sign(
        { id: created._id.toString(), email: created.email, role: created.role },
        JWT_SECRET,
        { expiresIn: '24h' }
      );
      return res.status(201).json({
        token,
        user: { id: created._id, email: created.email, role: created.role, name: created.name }
      });
    }

    if (memoryUsers.some((u) => u.email === email)) {
      return res.status(409).json({ error: 'User with this email already exists' });
    }

    const newUser = {
      id: `user-${Date.now()}`,
      email,
      passwordHash,
      role: requestedRole,
      name
    };
    memoryUsers.push(newUser);

    const token = jwt.sign(
      { id: newUser.id, email: newUser.email, role: newUser.role },
      JWT_SECRET,
      { expiresIn: '24h' }
    );

    return res.status(201).json({
      token,
      user: { id: newUser.id, email: newUser.email, role: newUser.role, name: newUser.name }
    });
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const email = (req.body.email || '').toLowerCase().trim();
    const password = req.body.password || '';

    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required' });
    }

    let userRecord = null;
    if (dbConnected) {
      const doc = await User.findOne({ email });
      if (doc) {
        userRecord = {
          id: doc._id.toString(),
          email: doc.email,
          passwordHash: doc.passwordHash,
          role: doc.role,
          name: doc.name
        };
      }
    } else {
      userRecord = memoryUsers.find((u) => u.email === email) || null;
    }

    if (!userRecord) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    const validPassword = await bcrypt.compare(password, userRecord.passwordHash);
    if (!validPassword) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    const token = jwt.sign(
      { id: userRecord.id, email: userRecord.email, role: userRecord.role },
      JWT_SECRET,
      { expiresIn: '24h' }
    );

    return res.json({
      token,
      user: {
        id: userRecord.id,
        email: userRecord.email,
        role: userRecord.role,
        name: userRecord.name
      }
    });
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
});

app.get('/api/courses', async (req, res) => {
  try {
    if (dbConnected) {
      const courses = await Course.find().sort({ createdAt: 1 });
      return res.json(courses);
    }
    return res.json(memoryCourses);
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
});

app.get('/api/courses/:id', async (req, res) => {
  try {
    if (dbConnected) {
      const course = await Course.findById(req.params.id);
      if (!course) return res.status(404).json({ error: 'Course not found' });
      return res.json(course);
    }
    const course = memoryCourses.find((c) => c.id === req.params.id);
    if (!course) return res.status(404).json({ error: 'Course not found' });
    return res.json(course);
  } catch (err) {
    return res.status(400).json({ error: 'Invalid course ID' });
  }
});

app.post('/api/courses', authenticateToken, requireRole('teacher'), async (req, res) => {
  try {
    const data = normalizeCourseInput(req.body);
    if (!data.number || !data.name || !data.subject || !data.description || Number.isNaN(data.credits) || data.credits < 1) {
      return res.status(400).json({
        error: 'number (or courseNumber), name (or courseName), subject, credits (>= 1), and description are required'
      });
    }

    if (dbConnected) {
      const created = await Course.create(data);
      return res.status(201).json(created);
    }

    const created = { id: String(nextCourseId++), ...data };
    memoryCourses.push(created);
    return res.status(201).json(created);
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
});

app.put('/api/courses/:id', authenticateToken, requireRole('teacher'), async (req, res) => {
  try {
    const data = normalizeCourseInput(req.body);
    const updates = {};
    if (data.number) updates.number = data.number;
    if (data.name) updates.name = data.name;
    if (data.subject) updates.subject = data.subject;
    if (!Number.isNaN(data.credits) && data.credits >= 1) updates.credits = data.credits;
    if (data.description) updates.description = data.description;

    if (dbConnected) {
      const updated = await Course.findByIdAndUpdate(req.params.id, updates, {
        new: true,
        runValidators: true
      });
      if (!updated) return res.status(404).json({ error: 'Course not found' });
      return res.json(updated);
    }

    const idx = memoryCourses.findIndex((c) => c.id === req.params.id);
    if (idx === -1) return res.status(404).json({ error: 'Course not found' });
    memoryCourses[idx] = { ...memoryCourses[idx], ...updates };
    return res.json(memoryCourses[idx]);
  } catch (err) {
    return res.status(400).json({ error: err.message });
  }
});

app.delete('/api/courses/:id', authenticateToken, requireRole('teacher'), async (req, res) => {
  try {
    if (dbConnected) {
      const deleted = await Course.findByIdAndDelete(req.params.id);
      if (!deleted) return res.status(404).json({ error: 'Course not found' });
      return res.json({ message: 'Course deleted', id: deleted._id });
    }

    const idx = memoryCourses.findIndex((c) => c.id === req.params.id);
    if (idx === -1) return res.status(404).json({ error: 'Course not found' });
    const [removed] = memoryCourses.splice(idx, 1);
    return res.json({ message: 'Course deleted', id: removed.id });
  } catch (err) {
    return res.status(400).json({ error: err.message });
  }
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`Server running on port ${PORT}`);
});
