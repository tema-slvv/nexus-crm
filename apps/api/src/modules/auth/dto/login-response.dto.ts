import { ApiProperty } from '@nestjs/swagger';

export class LoginResponseDto {
  @ApiProperty({
    description: 'JWT access token',
    example: 'eyJhbGciOiJIUzI1NiJ9...',
  })
  accessToken!: string;

  @ApiProperty({
    description: 'Opaque refresh token',
    example: 'generated-opaque-refresh-token',
  })
  refreshToken!: string;
}
