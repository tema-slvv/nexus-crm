import { Controller, Get } from '@nestjs/common';
import { HealthService } from './health.service.js';
import { ApiTags, ApiOperation, ApiOkResponse } from '@nestjs/swagger';

@ApiTags('Health')
@Controller('health')
export class HealthController {
  constructor(private readonly healthService: HealthService) {}

  @ApiOkResponse({
    description: 'API is running',
    schema: {
      type: 'object',
      required: ['status', 'service', 'timestamp'],
      properties: {
        status: {
          type: 'string',
          example: 'ok',
        },
        service: {
          type: 'string',
          example: 'nexus-crm-api',
        },
        timestamp: {
          type: 'string',
          format: 'date-time',
        },
      },
    },
  })
  @Get()
  getHealth() {
    return this.healthService.getHealth();
  }
}
