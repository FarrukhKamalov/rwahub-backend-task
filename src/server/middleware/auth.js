const { verifyAccessToken } = require('../services/tokenService');
const { findUserById, toRequestUser } = require('../services/identityService');
const { sendError } = require('../utils/httpErrors');

// reads "Authorization: Bearer <token>" and returns { user }, { error } or {} (no token)
function getUserFromToken(req) {
  const authHeader = req.headers['authorization'];
  if (!authHeader) {
    return {};
  }

  const [type, token] = authHeader.split(' ');
  if (type !== 'Bearer' || !token) {
    return { error: { code: 'INVALID_TOKEN', message: 'Authorization header must be: Bearer <token>' } };
  }

  let payload;
  try {
    payload = verifyAccessToken(token);
  } catch (err) {
    if (err.name === 'TokenExpiredError') {
      return { error: { code: 'TOKEN_EXPIRED', message: 'Token expired, please sign in again' } };
    }
    return { error: { code: 'INVALID_TOKEN', message: 'Invalid token' } };
  }

  // load user from db, so roles are always up to date
  const user = findUserById(payload.sub);
  if (!user) {
    return { error: { code: 'INVALID_TOKEN', message: 'User not found' } };
  }
  return { user: toRequestUser(user) };
}

function sendUnauthorized(res, code, message) {
  res.set('WWW-Authenticate', 'Bearer');
  return sendError(res, 401, code, message);
}

const authenticateToken = (req, res, next) => {
  const { user, error } = getUserFromToken(req);
  if (error) {
    return sendUnauthorized(res, error.code, error.message);
  }
  if (!user) {
    return sendUnauthorized(res, 'AUTH_REQUIRED', 'Sign in required');
  }
  req.user = user;
  next();
};

// guest is ok, but a wrong token still gets 401
const optionalAuth = (req, res, next) => {
  const { user, error } = getUserFromToken(req);
  if (error) {
    return sendUnauthorized(res, error.code, error.message);
  }
  if (user) {
    req.user = user;
  }
  next();
};

// Role-based authorization middleware
const requireRole = (roles) => {
  return (req, res, next) => {
    if (!req.user) {
      return sendError(res, 401, 'AUTH_REQUIRED', 'Sign in required');
    }

    const userRoles = req.user.roles || ['buyer'];
    const hasRequiredRole = roles.some(role => userRoles.includes(role));

    if (!hasRequiredRole) {
      return sendError(res, 403, 'FORBIDDEN', 'Insufficient permissions');
    }

    next();
  };
};

// Rate limiting middleware for specific endpoints
const createRateLimit = (windowMs, maxRequests, message) => {
  const requests = new Map();

  return (req, res, next) => {
    const key = req.ip || req.connection.remoteAddress;
    const now = Date.now();
    const windowStart = now - windowMs;

    // Clean old entries
    for (const [ip, timestamps] of requests.entries()) {
      requests.set(ip, timestamps.filter(time => time > windowStart));
    }

    // Get or create user's request timestamps
    const userRequests = requests.get(key) || [];
    
    if (userRequests.length >= maxRequests) {
      return res.status(429).json({ 
        error: message || 'Too many requests, please try again later',
        retryAfter: Math.ceil(windowMs / 1000)
      });
    }

    // Add current request
    userRequests.push(now);
    requests.set(key, userRequests);

    next();
  };
};

// CORS middleware configuration
const corsOptions = {
  origin: (origin, callback) => {
    const allowedOrigins = [
      'http://localhost:3000',
      'http://localhost:5173',
      'http://localhost:4173',
      process.env.FRONTEND_URL
    ].filter(Boolean);

    if (!origin || allowedOrigins.includes(origin)) {
      callback(null, true);
    } else {
      callback(new Error('Not allowed by CORS'));
    }
  },
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'X-Requested-With']
};

// Error handling middleware
const errorHandler = (err, req, res, next) => {
  console.error('Error:', err);

  // Mongoose validation error
  if (err.name === 'ValidationError') {
    const errors = Object.values(err.errors).map(e => e.message);
    return res.status(400).json({ 
      error: 'Validation error', 
      details: errors 
    });
  }

  // JWT errors
  if (err.name === 'JsonWebTokenError') {
    return res.status(401).json({ error: 'Invalid token' });
  }

  if (err.name === 'TokenExpiredError') {
    return res.status(401).json({ error: 'Token expired' });
  }

  // Multer errors
  if (err.code === 'LIMIT_FILE_SIZE') {
    return res.status(400).json({ error: 'File too large' });
  }

  if (err.code === 'LIMIT_FILE_COUNT') {
    return res.status(400).json({ error: 'Too many files' });
  }

  if (err.code === 'LIMIT_UNEXPECTED_FILE') {
    return res.status(400).json({ error: 'Unexpected file field' });
  }

  // CORS error
  if (err.message === 'Not allowed by CORS') {
    return res.status(403).json({ error: 'CORS policy violation' });
  }

  // Default error
  res.status(err.status || 500).json({
    error: err.message || 'Internal server error',
    ...(process.env.NODE_ENV === 'development' && { stack: err.stack })
  });
};

// Request logging middleware
const requestLogger = (req, res, next) => {
  const start = Date.now();
  
  res.on('finish', () => {
    const duration = Date.now() - start;
    const logData = {
      method: req.method,
      url: req.url,
      status: res.statusCode,
      duration: `${duration}ms`,
      ip: req.ip || req.connection.remoteAddress,
      userAgent: req.get('User-Agent'),
      timestamp: new Date().toISOString()
    };

    console.log(`${logData.method} ${logData.url} ${logData.status} - ${logData.duration}`);
  });

  next();
};

// Security headers middleware
const securityHeaders = (req, res, next) => {
  // Prevent clickjacking
  res.setHeader('X-Frame-Options', 'DENY');
  
  // Prevent MIME type sniffing
  res.setHeader('X-Content-Type-Options', 'nosniff');
  
  // Enable XSS protection
  res.setHeader('X-XSS-Protection', '1; mode=block');
  
  // Strict Transport Security (HTTPS only)
  if (req.secure || req.headers['x-forwarded-proto'] === 'https') {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
  
  // Content Security Policy
  res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline';");
  
  next();
};

module.exports = {
  authenticateToken,
  optionalAuth,
  requireRole,
  createRateLimit,
  corsOptions,
  errorHandler,
  requestLogger,
  securityHeaders
};
