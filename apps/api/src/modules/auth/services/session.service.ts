import { randomUUID } from 'node:crypto';
import { Injectable } from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';

import { PrismaService } from '../../../database/prisma.service.js';
import { SESSION_TTL_SECONDS } from '../constants/auth.constants.js';
import {
  generateRefreshToken,
  hashRefreshToken,
} from '../utils/refresh-token.util.js';

@Injectable()
export class SessionService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly jwtService: JwtService,
  ) {}

  async create(userId: string) {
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
    };
  }
}
