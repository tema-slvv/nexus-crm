import { NestFactory } from '@nestjs/core';
import { AppModule } from './app.module.js';
import { ValidationPipe } from '@nestjs/common';
import { setupSwagger } from './config/swagger.config.js';
import cookieParser from 'cookie-parser';
import { ConfigService } from '@nestjs/config';
import { setupCors } from './config/cors.config.js';

async function bootstrap() {
  const app = await NestFactory.create(AppModule);

  app.use(cookieParser());

  app.enableShutdownHooks();

  const configService = app.get(ConfigService);

  setupCors(app, configService.getOrThrow<string>('FRONTEND_ORIGIN'));

  app.setGlobalPrefix('api/v1');

  app.useGlobalPipes(
    new ValidationPipe({
      whitelist: true,
      forbidNonWhitelisted: true,
      transform: true,
      validationError: {
        target: false,
        value: false,
      },
    }),
  );

  if (process.env.NODE_ENV !== 'production') {
    setupSwagger(app);
  }

  await app.listen(process.env.PORT ?? 3001);
}

await bootstrap();
