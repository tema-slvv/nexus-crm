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

  beforeAll(async () => {
    const module = await Test.createTestingModule({
      imports: [
        ConfigModule.forRoot({
          isGlobal: true,
          ignoreEnvFile: true,
        }),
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
      { sub: mockUser.id },
      { secret: 'b'.repeat(64) },
    );

    await request(app.getHttpServer())
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${token}`)
      .expect(401);
  });

  it('should reject expired tokens', async () => {
    const token = await jwtService.signAsync(
      { sub: mockUser.id },
      { expiresIn: -1 },
    );

    await request(app.getHttpServer())
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${token}`)
      .expect(401);
  });

  it('should reject tokens with an invalid issuer', async () => {
    const token = await jwtService.signAsync(
      { sub: mockUser.id },
      { issuer: 'another-api' },
    );

    await request(app.getHttpServer())
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${token}`)
      .expect(401);
  });

  it('should reject tokens with an invalid audience', async () => {
    const token = await jwtService.signAsync(
      { sub: mockUser.id },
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
    });

    await request(app.getHttpServer())
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${token}`)
      .expect(401);
  });
});
