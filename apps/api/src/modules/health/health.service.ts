import { Injectable } from '@nestjs/common';

@Injectable()
export class HealthService {
  getHealth() {
    return {
      status: 'ok',
      service: 'nexus-crm-api',
      timestamp: new Date().toISOString(),
    };
  }
}
