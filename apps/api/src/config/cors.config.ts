import type { INestApplication } from '@nestjs/common';

export function setupCors(app: INestApplication, frontendOrigin: string): void {
  app.enableCors({
    origin: [frontendOrigin],
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'X-CSRF-Protection'],
  });
}
