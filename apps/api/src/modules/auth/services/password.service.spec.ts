import { describe, expect, it } from 'vitest';
import { PasswordService } from './password.service.js';

const service = new PasswordService();
const password = 'TestPassword123456';

describe('PasswordService', () => {
  it('should hash a password using Argon2id', async () => {
    const hash = await service.hash(password);

    expect(hash).not.toBe(password);
    expect(hash).toMatch(/^\$argon2id\$/);
  });

  it('should verify a correct password', async () => {
    const hash = await service.hash(password);

    const result = await service.verify(password, hash);

    expect(result).toBe(true);
  });

  it('should reject an incorrect password', async () => {
    const hash = await service.hash(password);

    const result = await service.verify('wrong-password', hash);

    expect(result).toBe(false);
  });

  it('should generate different hashes for the same password', async () => {
    const firstHash = await service.hash(password);
    const secondHash = await service.hash(password);

    expect(firstHash).not.toBe(secondHash);
  });
});

describe('verifyForLogin', () => {
  it('should verify an existing password hash', async () => {
    const hash = await service.hash(password);

    await expect(service.verifyForLogin(password, hash)).resolves.toBe(true);
  });

  it('should reject login when password hash is missing', async () => {
    await service.onModuleInit();

    await expect(service.verifyForLogin(password, null)).resolves.toBe(false);
  });
});
