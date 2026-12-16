import { randomUUID } from 'node:crypto';
import {
  Injectable,
  NotFoundException,
  ServiceUnavailableException,
  UnauthorizedException,
} from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';

import { PrismaService } from '../../../database/prisma.service.js';
import {
  SESSION_TTL_SECONDS,
  TRANSACTION_MAX_ATTEMPTS,
} from '../constants/auth.constants.js';
import {
  generateRefreshToken,
  hashRefreshToken,
} from '../utils/refresh-token.util.js';
import { Prisma } from '../../../../generated/prisma/client.js';
import type { TokenPair } from '../types/token-pair.type.js';
import { SessionResponseDto } from '../dto/session-response.dto.js';

@Injectable()
export class SessionService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly jwtService: JwtService,
  ) {}

  async create(userId: string, userAgent?: string): Promise<TokenPair> {
    const sessionId = randomUUID();

    const refreshToken = generateRefreshToken();
    const tokenHash = hashRefreshToken(refreshToken);

    const expiresAt = new Date(Date.now() + SESSION_TTL_SECONDS * 1000);

    const accessToken = await this.jwtService.signAsync({
      sub: userId,
      sid: sessionId,
    });

    await this.prisma.session.create({
      data: {
        id: sessionId,
        userId,
        userAgent: userAgent?.trim().slice(0, 512) || null,
        expiresAt,
        refreshTokens: {
          create: {
            tokenHash,
          },
        },
      },
      select: {
        id: true,
      },
    });

    return {
      accessToken,
      refreshToken,
      expiresAt,
    };
  }

  async refresh(refreshToken: string): Promise<TokenPair> {
    const tokenHash = hashRefreshToken(refreshToken);

    for (let attempt = 1; ; attempt++) {
      try {
        const tokens = await this.rotate(tokenHash);

        if (!tokens) {
          throw new UnauthorizedException('Invalid or expired refresh token');
        }

        return tokens;
      } catch (error) {
        if (
          error instanceof Prisma.PrismaClientKnownRequestError &&
          error.code === 'P2034'
        ) {
          if (attempt >= TRANSACTION_MAX_ATTEMPTS) {
            throw new ServiceUnavailableException('Unable to refresh session');
          }

          continue;
        }

        throw error;
      }
    }
  }

  private async rotate(tokenHash: string) {
    return this.prisma.$transaction(
      async (tx) => {
        const token = await tx.refreshToken.findUnique({
          where: {
            tokenHash,
          },
          select: {
            id: true,
            usedAt: true,
            session: {
              select: {
                id: true,
                userId: true,
                expiresAt: true,
                revokedAt: true,
              },
            },
          },
        });

        if (!token) {
          return null;
        }

        const now = new Date();
        const session = token.session;

        if (session.revokedAt || session.expiresAt <= now) {
          return null;
        }

        // Refresh token reuse detection
        if (token.usedAt) {
          await tx.session.update({
            where: {
              id: session.id,
            },
            data: {
              revokedAt: now,
            },
          });

          return null;
        }

        const refreshToken = generateRefreshToken();

        // Invalidate the previous refresh token
        await tx.refreshToken.update({
          where: {
            id: token.id,
          },
          data: {
            usedAt: now,
          },
        });

        // Create a replacement refresh token
        await tx.refreshToken.create({
          data: {
            sessionId: session.id,
            tokenHash: hashRefreshToken(refreshToken),
          },
        });

        const accessToken = await this.jwtService.signAsync({
          sub: session.userId,
          sid: session.id,
        });

        return {
          accessToken,
          refreshToken,
          expiresAt: session.expiresAt,
        };
      },
      {
        isolationLevel: Prisma.TransactionIsolationLevel.Serializable,
      },
    );
  }

  async isActive(sessionId: string, userId: string): Promise<boolean> {
    const session = await this.prisma.session.findFirst({
      where: {
        id: sessionId,
        userId,
        revokedAt: null,
        expiresAt: {
          gt: new Date(),
        },
      },
      select: {
        id: true,
      },
    });

    return session !== null;
  }

  async revokeByRefreshToken(refreshToken: string): Promise<void> {
    const tokenHash = hashRefreshToken(refreshToken);

    await this.prisma.session.updateMany({
      where: {
        revokedAt: null,
        refreshTokens: {
          some: {
            tokenHash,
          },
        },
      },
      data: {
        revokedAt: new Date(),
      },
    });
  }

  async findActiveSessions(
    userId: string,
    currentSessionId: string,
  ): Promise<SessionResponseDto[]> {
    const sessions = await this.prisma.session.findMany({
      where: {
        userId,
        revokedAt: null,
        expiresAt: {
          gt: new Date(),
        },
      },
      select: {
        id: true,
        userAgent: true,
        createdAt: true,
        expiresAt: true,
      },
      orderBy: {
        createdAt: 'desc',
      },
    });

    return sessions.map((session) => ({
      ...session,
      isCurrent: session.id === currentSessionId,
    }));
  }

  async revokeSession(userId: string, sessionId: string): Promise<void> {
    const now = new Date();

    const result = await this.prisma.session.updateMany({
      where: {
        id: sessionId,
        userId,
        revokedAt: null,
        expiresAt: {
          gt: now,
        },
      },
      data: {
        revokedAt: now,
      },
    });

    if (result.count === 0) {
      throw new NotFoundException('Active session not found');
    }
  }

  async revokeAllSessions(userId: string): Promise<void> {
    await this.prisma.session.updateMany({
      where: {
        userId,
        revokedAt: null,
      },
      data: {
        revokedAt: new Date(),
      },
    });
  }
}
