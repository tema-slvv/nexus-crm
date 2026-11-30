import { HealthService } from './health.service.js';

describe('HealthService', () => {
  let healthService: HealthService;

  beforeEach(() => {
    healthService = new HealthService();
  });

  describe('getHealth', () => {
    it('should return health status', () => {
      const result = healthService.getHealth();

      expect(result.status).toBe('ok');
      expect(result.service).toBe('nexus-crm-api');
      expect(result.timestamp).toBeDefined();
    });

    it('should return a valid ISO timestamp', () => {
      const result = healthService.getHealth();

      expect(Number.isNaN(Date.parse(result.timestamp))).toBe(false);
    });
  });
});
