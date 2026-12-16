import { ValidationPipe, type INestApplication } from '@nestjs/common';
import { ConfigModule, ConfigService } from '@nestjs/config';
import { JwtService } from '@nestjs/jwt';
import { Test } from '@nestjs/testing';
import cookieParser from 'cookie-parser';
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
import { setupCors } from '../../config/cors.config.js';

import {
  REFRESH_COOKIE_NAME,
  CSRF_HEADER_NAME,
  CSRF_HEADER_VALUE,
} from './constants/auth.constants.js';
import { hashRefreshToken } from './utils/refresh-token.util.js';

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
      findMany: vi.fn(),
      create: vi.fn(),
      findFirst: vi.fn(),
      update: vi.fn(),
      updateMany: vi.fn(),
    },

    refreshToken: {
      findUnique: vi.fn(),
      update: vi.fn(),
      create: vi.fn(),
    },
  };

  const sessionId = '660e8400-e29b-41d4-a716-446655440000';

  function getRefreshCookie(response: request.Response): string {
    const rawCookies: unknown = response.headers['set-cookie'];
    const cookies: string[] = Array.isArray(rawCookies)
      ? rawCookies.filter((value): value is string => typeof value === 'string')
      : typeof rawCookies === 'string'
        ? [rawCookies]
        : [];

    const cookie = cookies.find((value) =>
      value.startsWith(`${REFRESH_COOKIE_NAME}=`),
    );

    if (!cookie) {
      throw new Error('Refresh cookie was not set');
    }

    return cookie;
  }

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
        validationError: { target: false, value: false },
      }),
    );

    app.use(cookieParser());

    setupCors(app, 'http://localhost:3000');

    await app.init();

    jwtService = module.get(JwtService);
  });

  describe('Session management', () => {
    const otherSessionId = '770e8400-e29b-41d4-a716-446655440000';

    let accessToken: string;

    beforeEach(async () => {
      accessToken = await jwtService.signAsync({
        sub: mockUser.id,
        sid: sessionId,
      });
    });

    it('should return the current user sessions', async () => {
      prismaMock.session.findMany.mockResolvedValue([
        {
          id: sessionId,
          userAgent: 'Chrome on macOS',
          createdAt: new Date(),
          expiresAt: new Date(Date.now() + 60_000),
        },
      ]);

      const response = await request(app.getHttpServer())
        .get('/api/v1/auth/sessions')
        .set('Authorization', `Bearer ${accessToken}`)
        .expect(200);

      expect(response.body).toHaveLength(1);

      expect(response.body[0]).toMatchObject({
        id: sessionId,
        userAgent: 'Chrome on macOS',
        isCurrent: true,
      });

      expect(response.body[0]).not.toHaveProperty('refreshTokens');

      expect(prismaMock.session.findMany).toHaveBeenCalledWith(
        expect.objectContaining({
          where: expect.objectContaining({
            userId: mockUser.id,
            revokedAt: null,
          }),
        }),
      );
    });

    it('should reject session listing without authentication', async () => {
      await request(app.getHttpServer())
        .get('/api/v1/auth/sessions')
        .expect(401);

      expect(prismaMock.session.findMany).not.toHaveBeenCalled();
    });

    it('should revoke another session without clearing the current cookie', async () => {
      const response = await request(app.getHttpServer())
        .delete(`/api/v1/auth/sessions/${otherSessionId}`)
        .set('Authorization', `Bearer ${accessToken}`)
        .set(CSRF_HEADER_NAME, CSRF_HEADER_VALUE)
        .expect(204);

      expect(prismaMock.session.updateMany).toHaveBeenCalledWith(
        expect.objectContaining({
          where: expect.objectContaining({
            id: otherSessionId,
            userId: mockUser.id,
          }),
        }),
      );

      expect(response.headers['set-cookie']).toBeUndefined();
    });

    it('should clear the cookie when revoking the current session', async () => {
      const response = await request(app.getHttpServer())
        .delete(`/api/v1/auth/sessions/${sessionId}`)
        .set('Authorization', `Bearer ${accessToken}`)
        .set(CSRF_HEADER_NAME, CSRF_HEADER_VALUE)
        .expect(204);

      expect(getRefreshCookie(response)).toMatch(/^nexus_refresh_token=;/);
    });

    it('should reject an invalid session UUID', async () => {
      await request(app.getHttpServer())
        .delete('/api/v1/auth/sessions/invalid-id')
        .set('Authorization', `Bearer ${accessToken}`)
        .set(CSRF_HEADER_NAME, CSRF_HEADER_VALUE)
        .expect(400);

      expect(prismaMock.session.updateMany).not.toHaveBeenCalled();
    });

    it('should return 404 for an inaccessible session', async () => {
      prismaMock.session.updateMany.mockResolvedValue({
        count: 0,
      });

      await request(app.getHttpServer())
        .delete(`/api/v1/auth/sessions/${otherSessionId}`)
        .set('Authorization', `Bearer ${accessToken}`)
        .set(CSRF_HEADER_NAME, CSRF_HEADER_VALUE)
        .expect(404);
    });

    it('should revoke all user sessions and clear the cookie', async () => {
      const response = await request(app.getHttpServer())
        .post('/api/v1/auth/logout-all')
        .set('Authorization', `Bearer ${accessToken}`)
        .set(CSRF_HEADER_NAME, CSRF_HEADER_VALUE)
        .expect(204);

      expect(prismaMock.session.updateMany).toHaveBeenCalledExactlyOnceWith({
        where: {
          userId: mockUser.id,
          revokedAt: null,
        },
        data: {
          revokedAt: expect.any(Date),
        },
      });

      expect(getRefreshCookie(response)).toMatch(/^nexus_refresh_token=;/);
    });

    it('should reject logout all without authentication', async () => {
      await request(app.getHttpServer())
        .post('/api/v1/auth/logout-all')
        .set(CSRF_HEADER_NAME, CSRF_HEADER_VALUE)
        .expect(401);

      expect(prismaMock.session.updateMany).not.toHaveBeenCalled();
    });

    it('should reject logout all without a CSRF header', async () => {
      await request(app.getHttpServer())
        .post('/api/v1/auth/logout-all')
        .set('Authorization', `Bearer ${accessToken}`)
        .expect(403);

      expect(prismaMock.session.updateMany).not.toHaveBeenCalled();
    });
  });

  beforeEach(() => {
    vi.resetAllMocks();
    prismaMock.session.findMany.mockResolvedValue([]);

    prismaMock.session.create.mockResolvedValue({
      id: sessionId,
    });

    prismaMock.session.findFirst.mockResolvedValue({
      id: sessionId,
    });
    prismaMock.session.updateMany.mockResolvedValue({
      count: 1,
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
      .set(CSRF_HEADER_NAME, CSRF_HEADER_VALUE)
      .send({
        email: mockUser.email,
        password: 'TestPassword123456',
      })
      .expect(200);

    expect(loginResponse.body.accessToken).toEqual(expect.any(String));

    expect(loginResponse.body).not.toHaveProperty('refreshToken');

    expect(loginResponse.headers['cache-control']).toBe('no-store');

    const cookie = getRefreshCookie(loginResponse);

    expect(cookie).toContain('HttpOnly');
    expect(cookie).toContain('SameSite=Lax');
    expect(cookie).toContain('Path=/api/v1/auth');
    expect(cookie).toContain('Expires=');

    const refreshToken = cookie.split(';')[0]!.split('=')[1]!;

    const [query] = prismaMock.session.create.mock.calls[0]!;

    expect(query.data.refreshTokens.create.tokenHash).toBe(
      hashRefreshToken(refreshToken),
    );

    const payload = await jwtService.verifyAsync(
      loginResponse.body.accessToken,
    );

    expect(payload.sub).toBe(mockUser.id);
    expect(payload.sid).toBe(query.data.id);

    const response = await request(app.getHttpServer())
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${loginResponse.body.accessToken}`)
      .expect(200);

    expect(response.body.id).toBe(mockUser.id);
    expect(response.body.email).toBe(mockUser.email);

    expect(response.body).not.toHaveProperty('passwordHash');
    expect(response.body).not.toHaveProperty('platformRole');

    expect(prismaMock.session.findFirst).toHaveBeenCalledExactlyOnceWith({
      where: {
        id: query.data.id,
        userId: mockUser.id,
        revokedAt: null,
        expiresAt: { gt: expect.any(Date) },
      },
      select: { id: true },
    });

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
      .set(CSRF_HEADER_NAME, CSRF_HEADER_VALUE)
      .set('Cookie', `${REFRESH_COOKIE_NAME}=invalid-token`)
      .expect(401);

    expect(prismaMock.$transaction).not.toHaveBeenCalled();
  });

  it('should reject an unknown refresh token', async () => {
    prismaMock.refreshToken.findUnique.mockResolvedValue(null);

    await request(app.getHttpServer())
      .post('/api/v1/auth/refresh')
      .set(CSRF_HEADER_NAME, CSRF_HEADER_VALUE)
      .set('Cookie', `${REFRESH_COOKIE_NAME}=${'a'.repeat(43)}`)
      .expect(401);

    expect(prismaMock.refreshToken.findUnique).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({
        where: { tokenHash: hashRefreshToken('a'.repeat(43)) },
      }),
    );
    expect(prismaMock.refreshToken.create).not.toHaveBeenCalled();
  });

  it('should refresh tokens using an HttpOnly cookie', async () => {
    const refreshToken = 'a'.repeat(43);
    const expiresAt = new Date(Date.now() + 60_000);

    prismaMock.refreshToken.findUnique.mockResolvedValue({
      id: 'token-id',
      usedAt: null,
      session: {
        id: sessionId,
        userId: mockUser.id,
        revokedAt: null,
        expiresAt,
      },
    });

    const response = await request(app.getHttpServer())
      .post('/api/v1/auth/refresh')
      .set(CSRF_HEADER_NAME, CSRF_HEADER_VALUE)
      .set('Cookie', `${REFRESH_COOKIE_NAME}=${refreshToken}`)
      .expect(200);

    expect(response.body.accessToken).toEqual(expect.any(String));

    expect(response.body).not.toHaveProperty('refreshToken');

    const cookie = getRefreshCookie(response);

    const newRefreshToken = cookie.split(';')[0]!.split('=')[1]!;

    expect(newRefreshToken).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(newRefreshToken).not.toBe(refreshToken);

    expect(prismaMock.refreshToken.create).toHaveBeenCalledExactlyOnceWith({
      data: {
        sessionId,
        tokenHash: hashRefreshToken(newRefreshToken),
      },
    });

    expect(cookie).toContain(`Expires=${expiresAt.toUTCString()}`);

    expect(cookie).toContain('HttpOnly');

    const payload = await jwtService.verifyAsync(response.body.accessToken);

    expect(payload.sub).toBe(mockUser.id);
    expect(payload.sid).toBe(sessionId);

    expect(response.headers['cache-control']).toBe('no-store');
  });

  it.each(['login', 'refresh', 'logout'])(
    'should reject %s without a CSRF header',
    async (endpoint) => {
      await request(app.getHttpServer())
        .post(`/api/v1/auth/${endpoint}`)
        .expect(403);

      expect(prismaMock.$transaction).not.toHaveBeenCalled();
      expect(prismaMock.session.create).not.toHaveBeenCalled();
      expect(prismaMock.session.updateMany).not.toHaveBeenCalled();
    },
  );

  it('should reject an invalid CSRF header', async () => {
    await request(app.getHttpServer())
      .post('/api/v1/auth/refresh')
      .set(CSRF_HEADER_NAME, 'invalid')
      .set('Cookie', `${REFRESH_COOKIE_NAME}=${'a'.repeat(43)}`)
      .expect(403);

    expect(prismaMock.$transaction).not.toHaveBeenCalled();
  });

  it('should reject refresh without a cookie', async () => {
    await request(app.getHttpServer())
      .post('/api/v1/auth/refresh')
      .set(CSRF_HEADER_NAME, CSRF_HEADER_VALUE)
      .expect(401);

    expect(prismaMock.$transaction).not.toHaveBeenCalled();
  });

  it('should not accept a refresh token in the request body', async () => {
    await request(app.getHttpServer())
      .post('/api/v1/auth/refresh')
      .set(CSRF_HEADER_NAME, CSRF_HEADER_VALUE)
      .send({ refreshToken: 'a'.repeat(43) })
      .expect(401);

    expect(prismaMock.$transaction).not.toHaveBeenCalled();
  });

  it.each([
    ['http://localhost:3000', true],
    ['https://untrusted.example', false],
  ] as const)('should enforce CORS policy for %s', async (origin, allowed) => {
    const response = await request(app.getHttpServer())
      .options('/api/v1/auth/refresh')
      .set('Origin', origin)
      .set('Access-Control-Request-Method', 'POST')
      .set('Access-Control-Request-Headers', CSRF_HEADER_NAME);

    if (allowed) {
      expect(response.status).toBe(204);
      expect(response.headers['access-control-allow-origin']).toBe(origin);
      expect(response.headers['access-control-allow-credentials']).toBe('true');
      expect(
        response.headers['access-control-allow-headers']?.toLowerCase(),
      ).toContain(CSRF_HEADER_NAME.toLowerCase());
    } else {
      expect(response.headers['access-control-allow-origin']).toBeUndefined();
    }
  });

  it('should revoke session and clear refresh cookie', async () => {
    const refreshToken = 'a'.repeat(43);

    const response = await request(app.getHttpServer())
      .post('/api/v1/auth/logout')
      .set(CSRF_HEADER_NAME, CSRF_HEADER_VALUE)
      .set('Cookie', `${REFRESH_COOKIE_NAME}=${refreshToken}`)
      .expect(204);

    expect(prismaMock.session.updateMany).toHaveBeenCalledExactlyOnceWith({
      where: {
        revokedAt: null,
        refreshTokens: {
          some: {
            tokenHash: hashRefreshToken(refreshToken),
          },
        },
      },
      data: {
        revokedAt: expect.any(Date),
      },
    });

    const cookie = getRefreshCookie(response);

    expect(cookie.startsWith(`${REFRESH_COOKIE_NAME}=;`)).toBe(true);
    expect(cookie).toContain('Expires=');
    expect(cookie).toContain('Path=/api/v1/auth');
    expect(cookie).toContain('HttpOnly');
    expect(cookie).toContain('SameSite=Lax');
    expect(response.headers['cache-control']).toBe('no-store');
    expect(response.text).toBe('');
  });

  it('should allow repeated logout without a cookie', async () => {
    const response = await request(app.getHttpServer())
      .post('/api/v1/auth/logout')
      .set(CSRF_HEADER_NAME, CSRF_HEADER_VALUE)
      .expect(204);

    expect(prismaMock.session.updateMany).not.toHaveBeenCalled();
    expect(
      getRefreshCookie(response).startsWith(`${REFRESH_COOKIE_NAME}=;`),
    ).toBe(true);
  });
});
