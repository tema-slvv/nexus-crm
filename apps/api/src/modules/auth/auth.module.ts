import { Module } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { JwtModule, type JwtModuleOptions } from '@nestjs/jwt';
import { UsersModule } from '../users/users.module.js';
import { AuthController } from './auth.controller.js';
import { AuthService } from './auth.service.js';
import { PasswordService } from './services/password.service.js';
import { APP_GUARD } from '@nestjs/core';
import { JwtAuthGuard } from './guards/jwt-auth.guard.js';
import { ACCESS_TOKEN_TTL_SECONDS } from './constants/auth.constants.js';
import { SessionService } from './services/session.service.js';
import { CsrfGuard } from './guards/csrf.guard.js';

@Module({
  imports: [
    UsersModule,

    JwtModule.registerAsync({
      inject: [ConfigService],

      useFactory: (configService: ConfigService): JwtModuleOptions => {
        const secret = configService.getOrThrow<string>('JWT_ACCESS_SECRET');

        if (!/^[a-f0-9]{64}$/i.test(secret)) {
          throw new Error('Invalid JWT_ACCESS_SECRET');
        }

        return {
          secret,

          signOptions: {
            algorithm: 'HS256',
            expiresIn: ACCESS_TOKEN_TTL_SECONDS,
            issuer: 'nexus-crm-api',
            audience: 'nexus-crm',
          },

          verifyOptions: {
            algorithms: ['HS256'],
            issuer: 'nexus-crm-api',
            audience: 'nexus-crm',
          },
        };
      },
    }),
  ],
  controllers: [AuthController],
  providers: [
    AuthService,
    PasswordService,
    SessionService,
    CsrfGuard,
    {
      provide: APP_GUARD,
      useClass: JwtAuthGuard,
    },
  ],
})
export class AuthModule {}
