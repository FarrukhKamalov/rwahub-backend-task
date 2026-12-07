const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const { ethers } = require('ethers');
const db = require('../models/database');

const NONCE_TTL_MS = 5 * 60 * 1000;
const DEFAULT_ROLES = ['buyer', 'seller'];

// used when email is not found, so the response time is the same
const DUMMY_HASH = bcrypt.hashSync(crypto.randomBytes(16).toString('hex'), 10);

// wallet address (lowercase) -> { nonce, message, expiresAt }
const walletNonces = new Map();

function normalizeEmail(email) {
  return String(email || '').trim().toLowerCase();
}

function findUserById(id) {
  return db.users.get(id) || null;
}

function findUserByEmail(email) {
  const value = normalizeEmail(email);
  return Array.from(db.users.values()).find(
    (user) => user.email && normalizeEmail(user.email) === value
  ) || null;
}

function findUserByWallet(address) {
  const value = address.toLowerCase();
  return Array.from(db.users.values()).find(
    (user) => user.walletAddress && user.walletAddress.toLowerCase() === value
  ) || null;
}

// user object for API responses (without password)
function toPublicUser(user) {
  const { password, ...rest } = user;
  return {
    ...rest,
    walletAddress: user.walletAddress || null,
    roles: user.roles || DEFAULT_ROLES
  };
}

// user object for req.user (userId is kept because other routes use it)
function toRequestUser(user) {
  return {
    id: user.id,
    userId: user.id,
    email: user.email || null,
    walletAddress: user.walletAddress || null,
    name: user.name || null,
    roles: user.roles || DEFAULT_ROLES
  };
}

function createUser(data) {
  const user = {
    id: `user_${crypto.randomUUID()}`,
    email: null,
    password: null,
    walletAddress: null,
    roles: DEFAULT_ROLES,
    kyc: { status: 'pending', documents: {} },
    createdAt: new Date(),
    updatedAt: new Date(),
    ...data
  };
  db.users.set(user.id, user);
  return user;
}

// email login

async function registerWithEmail({ email, password, name }) {
  if (findUserByEmail(email)) {
    return null;
  }
  return createUser({
    email: normalizeEmail(email),
    password: await bcrypt.hash(password, 12),
    name
  });
}

async function checkEmailLogin(email, password) {
  const user = findUserByEmail(email);
  const hash = user && user.password ? user.password : DUMMY_HASH;
  const isValid = await bcrypt.compare(password, hash);
  if (!user || !user.password || !isValid) {
    return null;
  }
  return user;
}

// wallet login: client signs a one-time message

function createWalletNonce(rawAddress) {
  const address = ethers.utils.getAddress(rawAddress);
  const nonce = crypto.randomBytes(16).toString('hex');
  const issuedAt = new Date().toISOString();
  const message = [
    'RWAHub wants you to sign in with your Ethereum account:',
    address,
    '',
    'Sign in to RWAHub. This request does not send a transaction or cost gas.',
    '',
    `Nonce: ${nonce}`,
    `Issued At: ${issuedAt}`
  ].join('\n');
  const expiresAt = Date.now() + NONCE_TTL_MS;

  walletNonces.set(address.toLowerCase(), { nonce, message, expiresAt });
  return { address, nonce, message, expiresAt: new Date(expiresAt).toISOString() };
}

// returns { user } or { error: 'NONCE_EXPIRED' | 'BAD_SIGNATURE' }
function checkWalletSignature(rawAddress, signature) {
  const address = ethers.utils.getAddress(rawAddress);
  const key = address.toLowerCase();
  const saved = walletNonces.get(key);

  // nonce can be used only once
  walletNonces.delete(key);

  if (!saved || saved.expiresAt < Date.now()) {
    return { error: 'NONCE_EXPIRED' };
  }

  let signer;
  try {
    signer = ethers.utils.verifyMessage(saved.message, signature);
  } catch (error) {
    return { error: 'BAD_SIGNATURE' };
  }
  if (signer.toLowerCase() !== key) {
    return { error: 'BAD_SIGNATURE' };
  }

  let user = findUserByWallet(address);
  if (!user) {
    user = createUser({
      walletAddress: address,
      name: `${address.slice(0, 6)}...${address.slice(-4)}`
    });
  }
  return { user };
}

module.exports = {
  findUserById,
  toPublicUser,
  toRequestUser,
  registerWithEmail,
  checkEmailLogin,
  createWalletNonce,
  checkWalletSignature
};
