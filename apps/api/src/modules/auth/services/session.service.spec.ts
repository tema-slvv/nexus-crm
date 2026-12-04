import { createHash } from 'node:crypto';
import { JwtService } from '@nestjs/jwt';
import { Test } from '@nestjs/testing';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import { PrismaService } from '../../../database/prisma.service.js';
import { SESSION_TTL_SECONDS } from '../constants/auth.constants.js';
import { SessionService } from './session.service.js';

describe('SessionService', () => {
  let service: SessionService;

  const userId = '550e8400-e29b-41d4-a716-446655440000';

  const prismaMock = {
    session: {
      create: vi.fn(),
    },
  };

  const jwtMock = {
    signAsync: vi.fn(),
  };

  beforeEach(async () => {
    vi.resetAllMocks();

    const module = await Test.createTestingModule({
      providers: [
        SessionService,
        {
          provide: PrismaService,
          useValue: prismaMock,
        },
        {
          provide: JwtService,
          useValue: jwtMock,
        },
      ],
    }).compile();

    service = module.get(SessionService);

    jwtMock.signAsync.mockResolvedValue('fake-access-token');

    prismaMock.session.create.mockResolvedValue({
      id: 'fake-session-id',
    });
  });

  it('should create a session and store only the refresh token hash', async () => {
    const before = Date.now();

    const result = await service.create(userId);

    const after = Date.now();

    expect(result.accessToken).toBe('fake-access-token');

    expect(result.refreshToken).toMatch(/^[A-Za-z0-9_-]{43}$/);

    expect(prismaMock.session.create).toHaveBeenCalledTimes(1);

    const [query] = prismaMock.session.create.mock.calls[0]!;

    const expectedHash = createHash('sha256')
      .update(result.refreshToken)
      .digest('hex');

    expect(query).toEqual({
      data: {
        id: expect.any(String),
        userId,
        expiresAt: expect.any(Date),
        refreshTokens: {
          create: {
            tokenHash: expectedHash,
          },
        },
      },
      select: {
        id: true,
      },
    });

    expect(query.data.expiresAt.getTime()).toBeGreaterThanOrEqual(
      before + SESSION_TTL_SECONDS * 1000,
    );

    expect(query.data.expiresAt.getTime()).toBeLessThanOrEqual(
      after + SESSION_TTL_SECONDS * 1000,
    );

    expect(jwtMock.signAsync).toHaveBeenCalledExactlyOnceWith({
      sub: userId,
      sid: query.data.id,
    });
  });

  it('should generate different refresh tokens for each session', async () => {
    const first = await service.create(userId);
    const second = await service.create(userId);

    expect(first.refreshToken).not.toBe(second.refreshToken);
  });

  it('should not create a session if JWT signing fails', async () => {
    const error = new Error('JWT signing failed');

    jwtMock.signAsync.mockRejectedValue(error);

    await expect(service.create(userId)).rejects.toBe(error);

    expect(prismaMock.session.create).not.toHaveBeenCalled();
  });

  it('should propagate database errors', async () => {
    const error = new Error('Database error');

    prismaMock.session.create.mockRejectedValue(error);

    await expect(service.create(userId)).rejects.toBe(error);
  });
});
