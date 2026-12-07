import {
  Injectable,
  ForbiddenException,
  type CanActivate,
  type ExecutionContext,
} from '@nestjs/common';

import type { Request } from 'express';

import {
  CSRF_HEADER_NAME,
  CSRF_HEADER_VALUE,
} from '../constants/auth.constants.js';

@Injectable()
export class CsrfGuard implements CanActivate {
  canActivate(context: ExecutionContext): boolean {
    const request = context.switchToHttp().getRequest<Request>();

    const header = request.get(CSRF_HEADER_NAME);

    if (header !== CSRF_HEADER_VALUE) {
      throw new ForbiddenException(
        'CSRF protection header is missing or invalid',
      );
    }

    return true;
  }
}
