import { ConflictException } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { UsersService } from '../users/users.service.js';
import { AuthService } from './auth.service.js';
import { PasswordService } from './services/password.service.js';
import { UnauthorizedException } from '@nestjs/common';
import { SessionService } from './services/session.service.js';

describe('AuthService', () => {
  let service: AuthService;

  const usersMock = {
    create: vi.fn(),
    findCredentialsByEmail: vi.fn(),
  };

  const passwordMock = {
    hash: vi.fn(),
    verifyForLogin: vi.fn(),
  };

  const sessionMock = {
    create: vi.fn(),
  };

  const registerDto = {
    email: 'user@example.com',
    firstName: 'John',
    lastName: 'Doe',
    password: 'TestPassword123456',
  };

  const mockUser = {
    id: '550e8400-e29b-41d4-a716-446655440000',
    email: registerDto.email,
    firstName: registerDto.firstName,
    lastName: registerDto.lastName,
    avatarUrl: null,
    emailVerifiedAt: null,
    platformRole: 'USER',
    createdAt: new Date(),
    updatedAt: new Date(),
  };

  beforeEach(async () => {
    vi.resetAllMocks();

    const module = await Test.createTestingModule({
      providers: [
        AuthService,
        {
          provide: UsersService,
          useValue: usersMock,
        },
        {
          provide: PasswordService,
          useValue: passwordMock,
        },
        {
          provide: SessionService,
          useValue: sessionMock,
        },
      ],
    }).compile();

    service = module.get(AuthService);
  });

  it('should hash password and create a user', async () => {
    passwordMock.hash.mockResolvedValue('hashed-password');
    usersMock.create.mockResolvedValue(mockUser);

    const result = await service.register(registerDto);

    expect(passwordMock.hash).toHaveBeenCalledExactlyOnceWith(
      registerDto.password,
    );

    expect(usersMock.create).toHaveBeenCalledExactlyOnceWith({
      email: registerDto.email,
      firstName: registerDto.firstName,
      lastName: registerDto.lastName,
      passwordHash: 'hashed-password',
    });

    expect(result).toEqual({
      id: mockUser.id,
      email: mockUser.email,
      firstName: mockUser.firstName,
      lastName: mockUser.lastName,
      avatarUrl: null,
      emailVerifiedAt: null,
      createdAt: mockUser.createdAt,
    });
  });

  it('should not create a user if password hashing fails', async () => {
    const error = new Error('Hashing failed');

    passwordMock.hash.mockRejectedValue(error);

    await expect(service.register(registerDto)).rejects.toBe(error);

    expect(usersMock.create).not.toHaveBeenCalled();
  });

  it('should propagate duplicate email errors', async () => {
    passwordMock.hash.mockResolvedValue('hashed-password');

    usersMock.create.mockRejectedValue(
      new ConflictException('User with this email already exists'),
    );

    await expect(service.register(registerDto)).rejects.toBeInstanceOf(
      ConflictException,
    );
  });

  describe('login', () => {
    const loginDto = {
      email: 'user@example.com',
      password: 'TestPassword123456',
    };

    it('should authenticate a user and create a session', async () => {
      usersMock.findCredentialsByEmail.mockResolvedValue({
        id: mockUser.id,
        passwordHash: 'fake-password-hash',
      });

      passwordMock.verifyForLogin.mockResolvedValue(true);

      sessionMock.create.mockResolvedValue({
        accessToken: 'fake-access-token',
        refreshToken: 'fake-refresh-token',
      });

      const result = await service.login(loginDto);

      expect(usersMock.findCredentialsByEmail).toHaveBeenCalledExactlyOnceWith(
        loginDto.email,
      );

      expect(passwordMock.verifyForLogin).toHaveBeenCalledExactlyOnceWith(
        loginDto.password,
        'fake-password-hash',
      );

      expect(sessionMock.create).toHaveBeenCalledExactlyOnceWith(
        mockUser.id,
        undefined,
      );

      expect(result).toEqual({
        accessToken: 'fake-access-token',
        refreshToken: 'fake-refresh-token',
      });
    });

    it('should reject an incorrect password', async () => {
      usersMock.findCredentialsByEmail.mockResolvedValue({
        id: mockUser.id,
        passwordHash: 'fake-password-hash',
      });

      passwordMock.verifyForLogin.mockResolvedValue(false);

      await expect(service.login(loginDto)).rejects.toBeInstanceOf(
        UnauthorizedException,
      );

      expect(sessionMock.create).not.toHaveBeenCalled();
    });

    it('should reject a nonexistent user', async () => {
      usersMock.findCredentialsByEmail.mockResolvedValue(null);
      passwordMock.verifyForLogin.mockResolvedValue(false);

      await expect(service.login(loginDto)).rejects.toBeInstanceOf(
        UnauthorizedException,
      );

      expect(passwordMock.verifyForLogin).toHaveBeenCalledExactlyOnceWith(
        loginDto.password,
        null,
      );

      expect(sessionMock.create).not.toHaveBeenCalled();
    });

    it('should reject password login for an OAuth-only user', async () => {
      usersMock.findCredentialsByEmail.mockResolvedValue({
        id: mockUser.id,
        passwordHash: null,
      });

      passwordMock.verifyForLogin.mockResolvedValue(false);

      await expect(service.login(loginDto)).rejects.toBeInstanceOf(
        UnauthorizedException,
      );

      expect(passwordMock.verifyForLogin).toHaveBeenCalledExactlyOnceWith(
        loginDto.password,
        null,
      );

      expect(sessionMock.create).not.toHaveBeenCalled();
    });
  });
});
