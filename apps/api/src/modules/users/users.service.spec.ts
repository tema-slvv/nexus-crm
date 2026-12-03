import { Test, type TestingModule } from '@nestjs/testing';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { PrismaService } from '../../database/prisma.service.js';
import { UsersService } from './users.service.js';
import { ConflictException } from '@nestjs/common';
import { Prisma } from '../../../generated/prisma/client.js';

describe('UsersService', () => {
  let service: UsersService;

  const prismaMock = {
    user: {
      findUnique: vi.fn(),
      create: vi.fn(),
    },
  };

  const mockUser = {
    id: '550e8400-e29b-41d4-a716-446655440000',
    email: 'user@example.com',
    firstName: 'John',
    lastName: 'Doe',
    avatarUrl: null,
    platformRole: 'USER',
    emailVerifiedAt: null,
    createdAt: new Date(),
    updatedAt: new Date(),
  };

  beforeEach(async () => {
    vi.resetAllMocks();

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        UsersService,
        {
          provide: PrismaService,
          useValue: prismaMock,
        },
      ],
    }).compile();

    service = module.get<UsersService>(UsersService);
  });

  describe('findById', () => {
    it('should return a user by id', async () => {
      prismaMock.user.findUnique.mockResolvedValue(mockUser);

      const result = await service.findById(mockUser.id);

      expect(result).toEqual(mockUser);

      expect(prismaMock.user.findUnique).toHaveBeenCalledExactlyOnceWith({
        where: {
          id: mockUser.id,
        },
        omit: {
          passwordHash: true,
        },
      });
    });

    it('should return null if user does not exist', async () => {
      prismaMock.user.findUnique.mockResolvedValue(null);

      const result = await service.findById(mockUser.id);

      expect(result).toBeNull();
    });
  });

  describe('findByEmail', () => {
    it('should find a user using normalized email', async () => {
      prismaMock.user.findUnique.mockResolvedValue(mockUser);

      const result = await service.findByEmail('  USER@EXAMPLE.COM  ');

      expect(result).toEqual(mockUser);

      expect(prismaMock.user.findUnique).toHaveBeenCalledExactlyOnceWith({
        where: {
          email: 'user@example.com',
        },
        omit: {
          passwordHash: true,
        },
      });
    });

    it('should return null if user does not exist', async () => {
      prismaMock.user.findUnique.mockResolvedValue(null);

      const result = await service.findByEmail('unknown@example.com');

      expect(result).toBeNull();
    });
  });

  describe('create', () => {
    it('should create a user with normalized email', async () => {
      prismaMock.user.create.mockResolvedValue(mockUser);

      const result = await service.create({
        email: '  USER@EXAMPLE.COM  ',
        firstName: 'John',
        lastName: 'Doe',
        passwordHash: 'fake-password-hash',
      });

      expect(result).toEqual(mockUser);

      expect(prismaMock.user.create).toHaveBeenCalledExactlyOnceWith({
        data: {
          email: 'user@example.com',
          firstName: 'John',
          lastName: 'Doe',
          passwordHash: 'fake-password-hash',
        },
        omit: {
          passwordHash: true,
        },
      });
    });

    it('should ignore unexpected input fields', async () => {
      prismaMock.user.create.mockResolvedValue(mockUser);

      const input = {
        email: 'user@example.com',
        firstName: 'John',
        lastName: 'Doe',
        passwordHash: 'fake-password-hash',
        platformRole: 'SUPER_ADMIN',
      };

      await service.create(input);

      expect(prismaMock.user.create).toHaveBeenCalledExactlyOnceWith({
        data: {
          email: 'user@example.com',
          firstName: 'John',
          lastName: 'Doe',
          passwordHash: 'fake-password-hash',
        },
        omit: {
          passwordHash: true,
        },
      });
    });

    it('should throw ConflictException when email already exists', async () => {
      const error = new Prisma.PrismaClientKnownRequestError(
        'Unique constraint failed',
        {
          code: 'P2002',
          clientVersion: '7.10.1',
        },
      );

      prismaMock.user.create.mockRejectedValue(error);

      await expect(
        service.create({
          email: 'user@example.com',
          firstName: 'John',
          lastName: 'Doe',
          passwordHash: 'fake-password-hash',
        }),
      ).rejects.toBeInstanceOf(ConflictException);
    });

    it('should propagate unexpected database errors', async () => {
      const error = new Error('Database connection failed');

      prismaMock.user.create.mockRejectedValue(error);

      await expect(
        service.create({
          email: 'user@example.com',
          firstName: 'John',
          lastName: 'Doe',
          passwordHash: 'fake-password-hash',
        }),
      ).rejects.toBe(error);
    });
  });

  describe('findCredentialsByEmail', () => {
    it('should return credentials using normalized email', async () => {
      const credentials = {
        id: mockUser.id,
        passwordHash: 'fake-password-hash',
      };

      prismaMock.user.findUnique.mockResolvedValue(credentials);

      const result = await service.findCredentialsByEmail(' USER@EXAMPLE.COM ');

      expect(result).toEqual(credentials);

      expect(prismaMock.user.findUnique).toHaveBeenCalledExactlyOnceWith({
        where: {
          email: 'user@example.com',
        },
        select: {
          id: true,
          passwordHash: true,
        },
      });
    });

    it('should return null if user does not exist', async () => {
      prismaMock.user.findUnique.mockResolvedValue(null);

      await expect(
        service.findCredentialsByEmail('unknown@example.com'),
      ).resolves.toBeNull();
    });
  });
});
