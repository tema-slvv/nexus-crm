import { ConflictException } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { UsersService } from '../users/users.service.js';
import { AuthService } from './auth.service.js';
import { PasswordService } from './services/password.service.js';

describe('AuthService', () => {
  let service: AuthService;

  const usersMock = {
    create: vi.fn(),
  };

  const passwordMock = {
    hash: vi.fn(),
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
});
