// tests for login, token and POST /api/assets
const request = require('supertest');
const { ethers } = require('ethers');
const jwt = require('jsonwebtoken');
const app = require('../src/server/server');

const DEMO = { email: 'john@example.com', password: 'Password123!' };

const validAsset = {
  title: 'Test Watch',
  description: 'A watch used to test asset creation',
  category: 'watches',
  price: { amount: 1500, currency: 'USDT' },
};

async function emailSignIn() {
  const res = await request(app).post('/api/auth/login').send(DEMO).expect(200);
  return res.body;
}

describe('Sign in issues a JWT', () => {
  it('email login returns a Bearer session for the user', async () => {
    const session = await emailSignIn();
    expect(session).toMatchObject({ tokenType: 'Bearer', user: { id: 'user1', email: DEMO.email } });
    expect(session.user).not.toHaveProperty('password');
    expect(jwt.decode(session.token).sub).toBe('user1');
  });

  it('wrong password is 401 with a stable error code', async () => {
    const res = await request(app).post('/api/auth/login').send({ ...DEMO, password: 'nope' }).expect(401);
    expect(res.body).toEqual({ error: 'Invalid email or password', code: 'INVALID_CREDENTIALS' });
  });

  it('wallet sign-in: nonce -> signature -> JWT for that address', async () => {
    const wallet = ethers.Wallet.createRandom();
    const challenge = await request(app)
      .post('/api/auth/wallet/nonce')
      .send({ address: wallet.address })
      .expect(200);
    expect(challenge.body.message).toContain(challenge.body.nonce);

    const signature = await wallet.signMessage(challenge.body.message);
    const session = await request(app)
      .post('/api/auth/wallet/verify')
      .send({ address: wallet.address, signature })
      .expect(200);
    expect(session.body.user.walletAddress).toBe(wallet.address);

    // same signature can't be used twice
    const replay = await request(app)
      .post('/api/auth/wallet/verify')
      .send({ address: wallet.address, signature })
      .expect(401);
    expect(replay.body.code).toBe('NONCE_EXPIRED');
  });

  it('wallet signature from a different key is rejected', async () => {
    const victim = ethers.Wallet.createRandom();
    const attacker = ethers.Wallet.createRandom();
    const challenge = await request(app).post('/api/auth/wallet/nonce').send({ address: victim.address });
    const signature = await attacker.signMessage(challenge.body.message);
    const res = await request(app)
      .post('/api/auth/wallet/verify')
      .send({ address: victim.address, signature })
      .expect(401);
    expect(res.body.code).toBe('BAD_SIGNATURE');
  });

  it('GET /api/auth/me returns the identity behind the token', async () => {
    const { token } = await emailSignIn();
    const res = await request(app).get('/api/auth/me').set('Authorization', `Bearer ${token}`).expect(200);
    expect(res.body.user.id).toBe('user1');
  });
});

describe('POST /api/assets is protected', () => {
  it('guest gets 401 AUTH_REQUIRED', async () => {
    const res = await request(app).post('/api/assets').send(validAsset).expect(401);
    expect(res.body.code).toBe('AUTH_REQUIRED');
    expect(res.headers['www-authenticate']).toMatch(/^Bearer/);
  });

  it('guest gets 401 even with an invalid body (auth is checked before validation)', async () => {
    await request(app).post('/api/assets').send({}).expect(401);
  });

  it('tampered token gets 401 INVALID_TOKEN', async () => {
    const { token } = await emailSignIn();
    const res = await request(app)
      .post('/api/assets')
      .set('Authorization', `Bearer ${token}x`)
      .send(validAsset)
      .expect(401);
    expect(res.body.code).toBe('INVALID_TOKEN');
  });

  it('token signed with another secret gets 401', async () => {
    const forged = jwt.sign({}, 'not-the-secret', { subject: 'user1', issuer: 'rwahub-api', audience: 'rwahub-web' });
    await request(app).post('/api/assets').set('Authorization', `Bearer ${forged}`).send(validAsset).expect(401);
  });

  it('signed-in user gets 400 with details for an invalid body', async () => {
    const { token } = await emailSignIn();
    const res = await request(app)
      .post('/api/assets')
      .set('Authorization', `Bearer ${token}`)
      .send({ title: 'x' })
      .expect(400);
    expect(res.body.code).toBe('VALIDATION_ERROR');
    expect(Array.isArray(res.body.details)).toBe(true);
  });

  it('signed-in create: owner is req.user, body owner/status/isVerified are ignored', async () => {
    const { token } = await emailSignIn();
    const res = await request(app)
      .post('/api/assets')
      .set('Authorization', `Bearer ${token}`)
      .send({
        ...validAsset,
        owner: { id: 'someone-else', name: 'Mallory' },
        ownerId: 'someone-else',
        status: 'validated',
        isVerified: true,
      })
      .expect(201);

    expect(res.body.owner.id).toBe('user1');
    expect(res.body.ownerId).toBe('user1');
    expect(res.body.status).toBe('pending');
    expect(res.body.isVerified).toBe(false);
  });

  it('wallet user becomes the owner of the asset they create', async () => {
    const wallet = ethers.Wallet.createRandom();
    const { body: challenge } = await request(app).post('/api/auth/wallet/nonce').send({ address: wallet.address });
    const { body: session } = await request(app)
      .post('/api/auth/wallet/verify')
      .send({ address: wallet.address, signature: await wallet.signMessage(challenge.message) });

    const res = await request(app)
      .post('/api/assets')
      .set('Authorization', `Bearer ${session.token}`)
      .send(validAsset)
      .expect(201);
    expect(res.body.owner).toMatchObject({ id: session.user.id, walletAddress: wallet.address });
  });
});
