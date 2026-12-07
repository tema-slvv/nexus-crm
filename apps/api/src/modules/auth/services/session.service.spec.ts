import { createHash } from 'node:crypto';
import { JwtService } from '@nestjs/jwt';
import { Test } from '@nestjs/testing';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import { PrismaService } from '../../../database/prisma.service.js';
import { SESSION_TTL_SECONDS } from '../constants/auth.constants.js';
import { SessionService } from './session.service.js';
import { UnauthorizedException } from '@nestjs/common';
import { Prisma } from '../../../../generated/prisma/client.js';
import { hashRefreshToken } from '../utils/refresh-token.util.js';

describe('SessionService', () => {
  let service: SessionService;

  const userId = '550e8400-e29b-41d4-a716-446655440000';

  const prismaMock = {
    $transaction: vi.fn(),

    session: {
      create: vi.fn(),
      update: vi.fn(),
      updateMany: vi.fn(),
      findFirst: vi.fn(),
    },

    refreshToken: {
      findUnique: vi.fn(),
      update: vi.fn(),
      create: vi.fn(),
    },
  };

  const jwtMock = {
    signAsync: vi.fn(),
  };

  beforeEach(async () => {
    vi.resetAllMocks();

    prismaMock.$transaction.mockImplementation(async (callback) =>
      callback(prismaMock),
    );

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

    expect(result.expiresAt).toEqual(query.data.expiresAt);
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

  describe('refresh', () => {
    const sessionId = '660e8400-e29b-41d4-a716-446655440000';

    const tokenId = '770e8400-e29b-41d4-a716-446655440000';

    const refreshToken = 'a'.repeat(43);

    const createToken = () => ({
      id: tokenId,
      usedAt: null,
      session: {
        id: sessionId,
        userId,
        revokedAt: null,
        expiresAt: new Date(Date.now() + 60_000),
      },
    });

    beforeEach(() => {
      prismaMock.refreshToken.findUnique.mockResolvedValue(createToken());
    });

    it('should rotate a valid refresh token', async () => {
      const token = createToken();

      prismaMock.refreshToken.findUnique.mockResolvedValue(token);

      const result = await service.refresh(refreshToken);

      expect(result.accessToken).toBe('fake-access-token');
      expect(result.refreshToken).not.toBe(refreshToken);

      expect(result.expiresAt).toEqual(token.session.expiresAt);

      expect(prismaMock.refreshToken.update).toHaveBeenCalledExactlyOnceWith({
        where: { id: tokenId },
        data: {
          usedAt: expect.any(Date),
        },
      });

      expect(prismaMock.refreshToken.create).toHaveBeenCalledExactlyOnceWith({
        data: {
          sessionId,
          tokenHash: hashRefreshToken(result.refreshToken),
        },
      });

      expect(jwtMock.signAsync).toHaveBeenCalledExactlyOnceWith({
        sub: userId,
        sid: sessionId,
      });

      expect(prismaMock.$transaction).toHaveBeenCalledExactlyOnceWith(
        expect.any(Function),
        {
          isolationLevel: Prisma.TransactionIsolationLevel.Serializable,
        },
      );
    });

    it('should reject an unknown refresh token', async () => {
      prismaMock.refreshToken.findUnique.mockResolvedValue(null);

      await expect(service.refresh(refreshToken)).rejects.toBeInstanceOf(
        UnauthorizedException,
      );

      expect(prismaMock.refreshToken.create).not.toHaveBeenCalled();
    });

    it('should revoke the session when a token is reused', async () => {
      prismaMock.refreshToken.findUnique.mockResolvedValue({
        ...createToken(),
        usedAt: new Date(),
      });

      await expect(service.refresh(refreshToken)).rejects.toBeInstanceOf(
        UnauthorizedException,
      );

      expect(prismaMock.session.update).toHaveBeenCalledExactlyOnceWith({
        where: { id: sessionId },
        data: {
          revokedAt: expect.any(Date),
        },
      });

      expect(jwtMock.signAsync).not.toHaveBeenCalled();
      expect(prismaMock.refreshToken.create).not.toHaveBeenCalled();
    });

    it('should reject a revoked session', async () => {
      const token = createToken();

      prismaMock.refreshToken.findUnique.mockResolvedValue({
        ...token,
        session: {
          ...token.session,
          revokedAt: new Date(),
        },
      });

      await expect(service.refresh(refreshToken)).rejects.toBeInstanceOf(
        UnauthorizedException,
      );

      expect(prismaMock.refreshToken.create).not.toHaveBeenCalled();
    });

    it('should reject an expired session', async () => {
      const token = createToken();

      prismaMock.refreshToken.findUnique.mockResolvedValue({
        ...token,
        session: {
          ...token.session,
          expiresAt: new Date(Date.now() - 1000),
        },
      });

      await expect(service.refresh(refreshToken)).rejects.toBeInstanceOf(
        UnauthorizedException,
      );

      expect(prismaMock.refreshToken.create).not.toHaveBeenCalled();
    });

    it('should retry a transaction after a write conflict', async () => {
      const error = new Prisma.PrismaClientKnownRequestError(
        'Transaction conflict',
        {
          code: 'P2034',
          clientVersion: '7.10.1',
        },
      );

      prismaMock.$transaction.mockRejectedValueOnce(error);

      await expect(service.refresh(refreshToken)).resolves.toHaveProperty(
        'accessToken',
      );

      expect(prismaMock.$transaction).toHaveBeenCalledTimes(2);
    });

    it('should stop retrying after reaching the attempt limit', async () => {
      const error = new Prisma.PrismaClientKnownRequestError(
        'Transaction conflict',
        {
          code: 'P2034',
          clientVersion: '7.10.1',
        },
      );

      prismaMock.$transaction.mockRejectedValue(error);

      await expect(service.refresh(refreshToken)).rejects.toMatchObject({
        status: 503,
      });

      expect(prismaMock.$transaction).toHaveBeenCalledTimes(3);
    });
  });

  describe('revokeByRefreshToken', () => {
    it('should revoke the session by refresh token hash', async () => {
      const refreshToken = 'a'.repeat(43);

      prismaMock.session.updateMany.mockResolvedValue({
        count: 1,
      });

      await service.revokeByRefreshToken(refreshToken);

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
    });

    it('should succeed when no active session is found', async () => {
      prismaMock.session.updateMany.mockResolvedValue({
        count: 0,
      });

      await expect(
        service.revokeByRefreshToken('a'.repeat(43)),
      ).resolves.toBeUndefined();
    });
  });

  describe('isActive', () => {
    const sessionId = '660e8400-e29b-41d4-a716-446655440000';

    it('should return true for an active session', async () => {
      prismaMock.session.findFirst.mockResolvedValue({
        id: sessionId,
      });

      await expect(service.isActive(sessionId, userId)).resolves.toBe(true);

      expect(prismaMock.session.findFirst).toHaveBeenCalledExactlyOnceWith({
        where: {
          id: sessionId,
          userId,
          revokedAt: null,
          expiresAt: {
            gt: expect.any(Date),
          },
        },
        select: {
          id: true,
        },
      });
    });

    it('should return false when no active session is found', async () => {
      prismaMock.session.findFirst.mockResolvedValue(null);

      await expect(service.isActive(sessionId, userId)).resolves.toBe(false);
    });

    it('should propagate database errors', async () => {
      const error = new Error('Database error');

      prismaMock.session.findFirst.mockRejectedValue(error);

      await expect(service.isActive(sessionId, userId)).rejects.toBe(error);
    });
  });
});
