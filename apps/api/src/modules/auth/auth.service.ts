import { UsersService } from '../users/users.service.js';
import { PasswordService } from './services/password.service.js';
import type { RegisterDto } from './dto/register.dto.js';
import { Injectable, UnauthorizedException } from '@nestjs/common';
import { SessionService } from './services/session.service.js';
import type { LoginDto } from './dto/login.dto.js';
import type { TokenPair } from './types/token-pair.type.js';
import type { UserProfileDto } from './dto/user-profile.dto.js';
import type { SessionResponseDto } from './dto/session-response.dto.js';

@Injectable()
export class AuthService {
  constructor(
    private readonly usersService: UsersService,
    private readonly passwordService: PasswordService,
    private readonly sessionService: SessionService,
  ) {}

  async register(dto: RegisterDto) {
    const passwordHash = await this.passwordService.hash(dto.password);

    const user = await this.usersService.create({
      email: dto.email,
      firstName: dto.firstName,
      lastName: dto.lastName,
      passwordHash,
    });

    return this.toUserProfile(user);
  }

  async login(dto: LoginDto, userAgent?: string): Promise<TokenPair> {
    const user = await this.usersService.findCredentialsByEmail(dto.email);

    const isPasswordValid = await this.passwordService.verifyForLogin(
      dto.password,
      user?.passwordHash ?? null,
    );

    if (!user || !isPasswordValid) {
      throw new UnauthorizedException('Invalid email or password');
    }

    return this.sessionService.create(user.id, userAgent);
  }

  async getMe(userId: string): Promise<UserProfileDto> {
    const user = await this.usersService.findById(userId);

    if (!user) {
      throw new UnauthorizedException('User account no longer exists');
    }

    return this.toUserProfile(user);
  }

  async refresh(refreshToken: string): Promise<TokenPair> {
    return this.sessionService.refresh(refreshToken);
  }

  async logout(refreshToken: string): Promise<void> {
    await this.sessionService.revokeByRefreshToken(refreshToken);
  }

  private toUserProfile(user: UserProfileDto): UserProfileDto {
    return {
      id: user.id,
      email: user.email,
      firstName: user.firstName,
      lastName: user.lastName,
      avatarUrl: user.avatarUrl,
      emailVerifiedAt: user.emailVerifiedAt,
      createdAt: user.createdAt,
    };
  }

  async getSessions(
    userId: string,
    currentSessionId: string,
  ): Promise<SessionResponseDto[]> {
    return this.sessionService.findActiveSessions(userId, currentSessionId);
  }

  async revokeSession(userId: string, sessionId: string): Promise<void> {
    await this.sessionService.revokeSession(userId, sessionId);
  }

  async logoutAll(userId: string): Promise<void> {
    await this.sessionService.revokeAllSessions(userId);
  }
}
