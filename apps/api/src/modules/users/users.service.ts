import { ConflictException, Injectable } from '@nestjs/common';
import { PrismaService } from '../../database/prisma.service.js';
import type { CreateUserInput } from './types/create-user.type.js';
import { Prisma } from '../../../generated/prisma/client.js';

@Injectable()
export class UsersService {
  constructor(private readonly prisma: PrismaService) {}

  async findById(id: string) {
    return this.prisma.user.findUnique({
      where: { id },
      omit: {
        passwordHash: true,
      },
    });
  }

  async findByEmail(email: string) {
    return this.prisma.user.findUnique({
      where: {
        email: email.trim().toLowerCase(),
      },
      omit: {
        passwordHash: true,
      },
    });
  }

  async findCredentialsByEmail(email: string) {
    return this.prisma.user.findUnique({
      where: {
        email: email.trim().toLowerCase(),
      },
      select: {
        id: true,
        passwordHash: true,
      },
    });
  }

  async create(input: CreateUserInput) {
    try {
      return await this.prisma.user.create({
        data: {
          email: input.email.trim().toLowerCase(),
          firstName: input.firstName,
          lastName: input.lastName,
          passwordHash: input.passwordHash,
        },
        omit: {
          passwordHash: true,
        },
      });
    } catch (error) {
      if (
        error instanceof Prisma.PrismaClientKnownRequestError &&
        error.code === 'P2002'
      ) {
        throw new ConflictException('User with this email already exists');
      }

      throw error;
    }
  }
}
