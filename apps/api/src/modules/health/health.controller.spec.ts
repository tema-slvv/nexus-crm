import { Test, TestingModule } from '@nestjs/testing';
import { HealthController } from './health.controller.js';
import { HealthService } from './health.service.js';

describe('HealthController', () => {
  let healthController: HealthController;

  const mockHealthService = {
    getHealth: vi.fn().mockReturnValue({
      status: 'ok',
      service: 'nexus-crm-api',
      timestamp: '2026-11-30T12:00:00.000Z',
    }),
  };

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      controllers: [HealthController],
      providers: [
        {
          provide: HealthService,
          useValue: mockHealthService,
        },
      ],
    }).compile();

    healthController = module.get<HealthController>(HealthController);
  });

  it('should return health status from HealthService', () => {
    const result = healthController.getHealth();

    expect(result.status).toBe('ok');
    expect(result.service).toBe('nexus-crm-api');
    expect(mockHealthService.getHealth).toHaveBeenCalled();
  });
});
