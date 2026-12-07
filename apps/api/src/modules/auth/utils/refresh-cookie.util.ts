import type { CookieOptions, Request, Response } from 'express';

import {
  REFRESH_COOKIE_NAME,
  REFRESH_COOKIE_PATH,
} from '../constants/auth.constants.js';

function getCookieOptions(): CookieOptions {
  return {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'lax',
    path: REFRESH_COOKIE_PATH,
  };
}

export function setRefreshCookie(
  response: Response,
  refreshToken: string,
  expiresAt: Date,
): void {
  response.cookie(REFRESH_COOKIE_NAME, refreshToken, {
    ...getCookieOptions(),
    expires: expiresAt,
  });
}

export function clearRefreshCookie(response: Response): void {
  response.clearCookie(REFRESH_COOKIE_NAME, getCookieOptions());
}

export function readRefreshCookie(request: Request): string | undefined {
  const token: unknown = request.cookies?.[REFRESH_COOKIE_NAME];

  if (typeof token !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(token)) {
    return undefined;
  }

  return token;
}
