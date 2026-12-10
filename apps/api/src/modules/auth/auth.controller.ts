import { Body, Controller, Get, Header, Post } from '@nestjs/common';
import {
  ApiTags,
  ApiOperation,
  ApiCreatedResponse,
  ApiBadRequestResponse,
  ApiConflictResponse,
  ApiBearerAuth,
} from '@nestjs/swagger';
import { AuthService } from './auth.service.js';
import { RegisterDto } from './dto/register.dto.js';
import { UserProfileDto } from './dto/user-profile.dto.js';
import { HttpCode, HttpStatus } from '@nestjs/common';
import { ApiOkResponse, ApiUnauthorizedResponse } from '@nestjs/swagger';
import { LoginDto } from './dto/login.dto.js';
import { LoginResponseDto } from './dto/login-response.dto.js';
import { Public } from './decorators/public.decorator.js';
import { CurrentUser } from './decorators/current-user.decorator.js';
import type { AuthenticatedUser } from './types/authenticated-request.type.js';
import { ApiServiceUnavailableResponse } from '@nestjs/swagger';
import { Req, Res, UseGuards, UnauthorizedException } from '@nestjs/common';

import {
  ApiHeader,
  ApiForbiddenResponse,
  ApiCookieAuth,
  ApiNoContentResponse,
} from '@nestjs/swagger';

import type { Request, Response } from 'express';

import { CsrfGuard } from './guards/csrf.guard.js';

import {
  CSRF_HEADER_NAME,
  CSRF_HEADER_VALUE,
} from './constants/auth.constants.js';

import {
  setRefreshCookie,
  clearRefreshCookie,
  readRefreshCookie,
} from './utils/refresh-cookie.util.js';

@ApiTags('Auth')
@Controller('auth')
export class AuthController {
  constructor(private readonly authService: AuthService) {}

  @Public()
  @Post('register')
  @ApiOperation({
    summary: 'Register a new user',
    description: 'Creates a new user account using email and password.',
  })
  @ApiCreatedResponse({
    description: 'User successfully registered',
    type: UserProfileDto,
  })
  @ApiBadRequestResponse({
    description: 'Invalid registration data',
  })
  @ApiConflictResponse({
    description: 'User with this email already exists',
  })
  async register(@Body() dto: RegisterDto): Promise<UserProfileDto> {
    return this.authService.register(dto);
  }

  @Public()
  @Post('login')
  @UseGuards(CsrfGuard)
  @HttpCode(HttpStatus.OK)
  @Header('Cache-Control', 'no-store')
  @ApiHeader({
    name: CSRF_HEADER_NAME,
    required: true,
    schema: {
      type: 'string',
      example: CSRF_HEADER_VALUE,
    },
  })
  @ApiOperation({
    summary: 'Authenticate user',
  })
  @ApiOkResponse({
    description: 'User successfully authenticated',
    type: LoginResponseDto,
  })
  @ApiBadRequestResponse({
    description: 'Invalid login data',
  })
  @ApiUnauthorizedResponse({
    description: 'Invalid email or password',
  })
  @ApiForbiddenResponse({
    description: 'CSRF protection failed',
  })
  async login(
    @Body() dto: LoginDto,
    @Res({ passthrough: true }) response: Response,
  ): Promise<LoginResponseDto> {
    const tokens = await this.authService.login(dto);

    setRefreshCookie(response, tokens.refreshToken, tokens.expiresAt);

    return {
      accessToken: tokens.accessToken,
    };
  }

  @Get('me')
  @ApiBearerAuth()
  @ApiOperation({
    summary: 'Get current user profile',
  })
  @ApiOkResponse({
    description: 'Current user profile',
    type: UserProfileDto,
  })
  @ApiUnauthorizedResponse({
    description: 'Missing, invalid or expired access token',
  })
  async getMe(@CurrentUser() user: AuthenticatedUser): Promise<UserProfileDto> {
    return this.authService.getMe(user.userId);
  }

  @Public()
  @Post('refresh')
  @UseGuards(CsrfGuard)
  @HttpCode(HttpStatus.OK)
  @Header('Cache-Control', 'no-store')
  @ApiCookieAuth()
  @ApiHeader({
    name: CSRF_HEADER_NAME,
    required: true,
    schema: {
      type: 'string',
      example: CSRF_HEADER_VALUE,
    },
  })
  @ApiOperation({
    summary: 'Refresh authentication tokens',
  })
  @ApiOkResponse({
    description: 'Tokens successfully refreshed',
    type: LoginResponseDto,
  })
  @ApiUnauthorizedResponse({
    description: 'Invalid, expired or reused refresh token',
  })
  @ApiForbiddenResponse({
    description: 'CSRF protection failed',
  })
  @ApiServiceUnavailableResponse({
    description: 'Unable to refresh session',
  })
  async refresh(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
  ): Promise<LoginResponseDto> {
    const refreshToken = readRefreshCookie(request);

    if (!refreshToken) {
      throw new UnauthorizedException('Invalid or missing refresh token');
    }

    const tokens = await this.authService.refresh(refreshToken);

    setRefreshCookie(response, tokens.refreshToken, tokens.expiresAt);

    return {
      accessToken: tokens.accessToken,
    };
  }

  @Public()
  @Post('logout')
  @UseGuards(CsrfGuard)
  @HttpCode(HttpStatus.NO_CONTENT)
  @Header('Cache-Control', 'no-store')
  @ApiHeader({
    name: CSRF_HEADER_NAME,
    required: true,
    schema: {
      type: 'string',
      example: CSRF_HEADER_VALUE,
    },
  })
  @ApiOperation({
    summary: 'Logout from current session',
    description: 'Revokes the session identified by the refresh cookie.',
  })
  @ApiNoContentResponse({
    description: 'Session successfully terminated',
  })
  @ApiForbiddenResponse({
    description: 'CSRF protection failed',
  })
  async logout(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
  ): Promise<void> {
    const refreshToken = readRefreshCookie(request);

    if (refreshToken) {
      await this.authService.logout(refreshToken);
    }

    clearRefreshCookie(response);
  }
}
