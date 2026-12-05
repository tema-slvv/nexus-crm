import { ValidationPipe, type INestApplication } from '@nestjs/common';
import { ConfigModule, ConfigService } from '@nestjs/config';
import { JwtService } from '@nestjs/jwt';
import { Test } from '@nestjs/testing';
import request from 'supertest';
import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import { HealthModule } from '../health/health.module.js';
import { UsersService } from '../users/users.service.js';
import { AuthModule } from './auth.module.js';
import { PasswordService } from './services/password.service.js';
import { DatabaseModule } from '../../database/database.module.js';
import { PrismaService } from '../../database/prisma.service.js';
import { createHash } from 'node:crypto';

describe('Authentication HTTP', () => {
  let app: INestApplication;
  let jwtService: JwtService;

  const secret = 'a'.repeat(64);

  const mockUser = {
    id: '550e8400-e29b-41d4-a716-446655440000',
    email: 'user@example.com',
    firstName: 'John',
    lastName: 'Doe',
    avatarUrl: null,
    emailVerifiedAt: null,
    platformRole: 'USER',
    createdAt: new Date(),
    updatedAt: new Date(),
  };

  const usersMock = {
    findById: vi.fn(),
    findCredentialsByEmail: vi.fn(),
    create: vi.fn(),
  };

  const passwordMock = {
    hash: vi.fn(),
    verifyForLogin: vi.fn(),
  };

  const prismaMock = {
    $transaction: vi.fn(),

    session: {
      create: vi.fn(),
      findFirst: vi.fn(),
      update: vi.fn(),
    },

    refreshToken: {
      findUnique: vi.fn(),
      update: vi.fn(),
      create: vi.fn(),
    },
  };

  const sessionId = '660e8400-e29b-41d4-a716-446655440000';

  beforeAll(async () => {
    const module = await Test.createTestingModule({
      imports: [
        ConfigModule.forRoot({
          isGlobal: true,
          ignoreEnvFile: true,
        }),
        DatabaseModule,
        AuthModule,
        HealthModule,
      ],
    })
      .overrideProvider(ConfigService)
      .useValue({
        getOrThrow: () => secret,
      })
      .overrideProvider(UsersService)
      .useValue(usersMock)
      .overrideProvider(PasswordService)
      .useValue(passwordMock)
      .overrideProvider(PrismaService)
      .useValue(prismaMock)
      .compile();

    app = module.createNestApplication();

    app.setGlobalPrefix('api/v1');

    app.useGlobalPipes(
      new ValidationPipe({
        whitelist: true,
        forbidNonWhitelisted: true,
        transform: true,
      }),
    );

    await app.init();

    jwtService = module.get(JwtService);
  });

  beforeEach(() => {
    vi.resetAllMocks();
    prismaMock.session.findFirst.mockResolvedValue({
      id: sessionId,
    });

    prismaMock.$transaction.mockImplementation(async (callback) =>
      callback(prismaMock),
    );

    usersMock.findById.mockResolvedValue(mockUser);
    usersMock.create.mockResolvedValue(mockUser);

    usersMock.findCredentialsByEmail.mockResolvedValue({
      id: mockUser.id,
      passwordHash: 'fake-password-hash',
    });

    passwordMock.hash.mockResolvedValue('fake-password-hash');
    passwordMock.verifyForLogin.mockResolvedValue(true);
  });

  afterAll(async () => {
    await app?.close();
  });

  it('should allow public health endpoint', async () => {
    await request(app.getHttpServer()).get('/api/v1/health').expect(200);
  });

  it('should allow public registration endpoint', async () => {
    await request(app.getHttpServer())
      .post('/api/v1/auth/register')
      .send({
        email: mockUser.email,
        firstName: mockUser.firstName,
        lastName: mockUser.lastName,
        password: 'TestPassword123456',
      })
      .expect(201);
  });

  it('should authenticate and access current user profile', async () => {
    const loginResponse = await request(app.getHttpServer())
      .post('/api/v1/auth/login')
      .send({
        email: mockUser.email,
        password: 'TestPassword123456',
      })
      .expect(200);

    expect(loginResponse.headers['cache-control']).toBe('no-store');

    expect(loginResponse.body.refreshToken).toMatch(/^[A-Za-z0-9_-]{43}$/);

    const [query] = prismaMock.session.create.mock.calls[0]!;

    expect(query.data.refreshTokens.create.tokenHash).toBe(
      createHash('sha256')
        .update(loginResponse.body.refreshToken)
        .digest('hex'),
    );

    const payload = await jwtService.verifyAsync(
      loginResponse.body.accessToken,
    );

    expect(payload.sub).toBe(mockUser.id);
    expect(payload.sid).toBe(query.data.id);

    const token = loginResponse.body.accessToken;

    const response = await request(app.getHttpServer())
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${token}`)
      .expect(200);

    expect(response.body.id).toBe(mockUser.id);
    expect(response.body.email).toBe(mockUser.email);

    expect(response.body).not.toHaveProperty('passwordHash');
    expect(response.body).not.toHaveProperty('platformRole');

    expect(usersMock.findById).toHaveBeenCalledExactlyOnceWith(mockUser.id);
  });

  it('should reject requests without a token', async () => {
    await request(app.getHttpServer()).get('/api/v1/auth/me').expect(401);

    expect(usersMock.findById).not.toHaveBeenCalled();
  });

  it('should reject malformed tokens', async () => {
    await request(app.getHttpServer())
      .get('/api/v1/auth/me')
      .set('Authorization', 'Bearer invalid-token')
      .expect(401);
  });

  it('should reject tokens with an invalid signature', async () => {
    const token = await jwtService.signAsync(
      { sub: mockUser.id, sid: sessionId },
      { secret: 'b'.repeat(64) },
    );

    await request(app.getHttpServer())
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${token}`)
      .expect(401);
  });

  it('should reject expired tokens', async () => {
    const token = await jwtService.signAsync(
      { sub: mockUser.id, sid: sessionId },
      { expiresIn: -1 },
    );

    await request(app.getHttpServer())
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${token}`)
      .expect(401);
  });

  it('should reject tokens with an invalid issuer', async () => {
    const token = await jwtService.signAsync(
      { sub: mockUser.id, sid: sessionId },
      { issuer: 'another-api' },
    );

    await request(app.getHttpServer())
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${token}`)
      .expect(401);
  });

  it('should reject tokens with an invalid audience', async () => {
    const token = await jwtService.signAsync(
      { sub: mockUser.id, sid: sessionId },
      { audience: 'another-app' },
    );

    await request(app.getHttpServer())
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${token}`)
      .expect(401);
  });

  it('should reject tokens with an invalid subject', async () => {
    const token = await jwtService.signAsync({
      sub: 'invalid-user-id',
      sid: sessionId,
    });

    await request(app.getHttpServer())
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${token}`)
      .expect(401);
  });

  it('should reject tokens without expiration', async () => {
    const signer = new JwtService({
      secret,
      signOptions: {
        algorithm: 'HS256',
        issuer: 'nexus-crm-api',
        audience: 'nexus-crm',
      },
    });

    const token = await signer.signAsync({
      sub: mockUser.id,
      sid: sessionId,
    });

    await request(app.getHttpServer())
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${token}`)
      .expect(401);
  });

  it('should reject deleted user accounts', async () => {
    usersMock.findById.mockResolvedValueOnce(null);

    const token = await jwtService.signAsync({
      sub: mockUser.id,
      sid: sessionId,
    });

    await request(app.getHttpServer())
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${token}`)
      .expect(401);
  });

  it('should reject tokens without a session id', async () => {
    const token = await jwtService.signAsync({
      sub: mockUser.id,
    });

    await request(app.getHttpServer())
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${token}`)
      .expect(401);
  });

  it('should reject access when the session is inactive', async () => {
    prismaMock.session.findFirst.mockResolvedValue(null);

    const token = await jwtService.signAsync({
      sub: mockUser.id,
      sid: sessionId,
    });

    await request(app.getHttpServer())
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${token}`)
      .expect(401);

    expect(usersMock.findById).not.toHaveBeenCalled();
  });

  it('should reject an invalid refresh token format', async () => {
    await request(app.getHttpServer())
      .post('/api/v1/auth/refresh')
      .send({
        refreshToken: 'invalid-token',
      })
      .expect(400);

    expect(prismaMock.$transaction).not.toHaveBeenCalled();
  });

  it('should reject an unknown refresh token', async () => {
    prismaMock.refreshToken.findUnique.mockResolvedValue(null);

    await request(app.getHttpServer())
      .post('/api/v1/auth/refresh')
      .send({
        refreshToken: 'a'.repeat(43),
      })
      .expect(401);
  });

  it('should refresh tokens without an access token', async () => {
    const refreshToken = 'a'.repeat(43);

    prismaMock.refreshToken.findUnique.mockResolvedValue({
      id: 'token-id',
      usedAt: null,
      session: {
        id: sessionId,
        userId: mockUser.id,
        revokedAt: null,
        expiresAt: new Date(Date.now() + 60_000),
      },
    });

    const response = await request(app.getHttpServer())
      .post('/api/v1/auth/refresh')
      .send({ refreshToken })
      .expect(200);

    expect(response.body.accessToken).toEqual(expect.any(String));

    expect(response.body.refreshToken).toMatch(/^[A-Za-z0-9_-]{43}$/);

    expect(response.body.refreshToken).not.toBe(refreshToken);

    const payload = await jwtService.verifyAsync(response.body.accessToken);

    expect(payload.sub).toBe(mockUser.id);
    expect(payload.sid).toBe(sessionId);

    expect(response.headers['cache-control']).toBe('no-store');
  });
});
