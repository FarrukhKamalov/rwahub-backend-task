const express = require('express');
const router = express.Router();
const db = require('../models/database');
const { authLimiter } = require('../middleware/rateLimiting');
const { authenticateToken } = require('../middleware/auth');
const {
  validateUserRegistration,
  validateUserLogin,
  validateWalletNonce,
  validateWalletVerify
} = require('../middleware/validation');
const identity = require('../services/identityService');
const { buildSession } = require('../services/tokenService');
const { sendError } = require('../utils/httpErrors');

// Register with email
router.post('/register', authLimiter, validateUserRegistration, async (req, res) => {
  try {
    const user = await identity.registerWithEmail(req.body);
    if (!user) {
      return sendError(res, 409, 'EMAIL_TAKEN', 'User already exists');
    }
    res.status(201).json(buildSession(user, identity.toPublicUser(user)));
  } catch (error) {
    console.error('Error registering user:', error);
    sendError(res, 500, 'INTERNAL_ERROR', 'Failed to register user');
  }
});

// Login with email
router.post('/login', authLimiter, validateUserLogin, async (req, res) => {
  try {
    const user = await identity.checkEmailLogin(req.body.email, req.body.password);
    if (!user) {
      return sendError(res, 401, 'INVALID_CREDENTIALS', 'Invalid email or password');
    }
    res.json(buildSession(user, identity.toPublicUser(user)));
  } catch (error) {
    console.error('Error logging in user:', error);
    sendError(res, 500, 'INTERNAL_ERROR', 'Failed to login user');
  }
});

// Wallet login step 1: get a message to sign
router.post('/wallet/nonce', authLimiter, validateWalletNonce, (req, res) => {
  res.json(identity.createWalletNonce(req.body.address));
});

// Wallet login step 2: send the signature, get a token
router.post('/wallet/verify', authLimiter, validateWalletVerify, (req, res) => {
  const { user, error } = identity.checkWalletSignature(req.body.address, req.body.signature);
  if (error === 'NONCE_EXPIRED') {
    return sendError(res, 401, error, 'Nonce expired or already used, request a new one');
  }
  if (error) {
    return sendError(res, 401, error, 'Signature does not match this address');
  }
  res.json(buildSession(user, identity.toPublicUser(user)));
});

// Current user (who the API thinks you are)
router.get('/me', authenticateToken, (req, res) => {
  const user = identity.findUserById(req.user.id);
  res.json({ user: identity.toPublicUser(user) });
});

// Get current user profile
router.get('/profile', authenticateToken, (req, res) => {
  const user = identity.findUserById(req.user.id);
  res.json(identity.toPublicUser(user));
});

// Update user profile
router.patch('/profile', authenticateToken, (req, res) => {
  const user = identity.findUserById(req.user.id);
  const name = typeof req.body.name === 'string' ? req.body.name.trim() : undefined;

  if (name !== undefined && (name.length < 2 || name.length > 100)) {
    return sendError(res, 400, 'VALIDATION_ERROR', 'Validation error', ['"name" must be 2-100 characters']);
  }

  const updatedUser = {
    ...user,
    ...(name !== undefined && { name }),
    updatedAt: new Date()
  };
  db.users.set(user.id, updatedUser);
  res.json(identity.toPublicUser(updatedUser));
});

// Get a new token with the current one
router.post('/refresh', authLimiter, authenticateToken, (req, res) => {
  const user = identity.findUserById(req.user.id);
  res.json(buildSession(user, identity.toPublicUser(user)));
});

// Logout (client-side token removal)
router.post('/logout', (req, res) => {
  res.json({ message: 'Logout successful' });
});

module.exports = router;
