const jwt = require('jsonwebtoken');

const ISSUER = 'rwahub-api';
const AUDIENCE = 'rwahub-web';

function getJwtSecret() {
  const secret = process.env.JWT_SECRET;
  if (!secret || secret === 'fallback-secret') {
    if (process.env.NODE_ENV === 'production') {
      throw new Error('JWT_SECRET must be configured');
    }
    return 'dev-only-insecure-secret';
  }
  return secret;
}

function getExpiresIn() {
  return process.env.JWT_EXPIRES_IN || '7d';
}

// only user id goes in "sub", roles are loaded from db on each request
function signAccessToken(user) {
  return jwt.sign(
    {
      email: user.email || undefined,
      wallet: user.walletAddress || undefined
    },
    getJwtSecret(),
    {
      subject: String(user.id),
      issuer: ISSUER,
      audience: AUDIENCE,
      algorithm: 'HS256',
      expiresIn: getExpiresIn()
    }
  );
}

function verifyAccessToken(token) {
  return jwt.verify(token, getJwtSecret(), {
    issuer: ISSUER,
    audience: AUDIENCE,
    algorithms: ['HS256']
  });
}

// response for login / register / wallet verify
function buildSession(user, publicUser) {
  return {
    token: signAccessToken(user),
    tokenType: 'Bearer',
    expiresIn: getExpiresIn(),
    user: publicUser
  };
}

module.exports = {
  signAccessToken,
  verifyAccessToken,
  buildSession
};
