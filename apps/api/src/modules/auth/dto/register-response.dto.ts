import { ApiProperty } from '@nestjs/swagger';

export class RegisterResponseDto {
  @ApiProperty({
    example: '550e8400-e29b-41d4-a716-446655440000',
    format: 'uuid',
  })
  id!: string;

  @ApiProperty({
    example: 'john@example.com',
    format: 'email',
  })
  email!: string;

  @ApiProperty({ example: 'John' })
  firstName!: string;

  @ApiProperty({ example: 'Doe' })
  lastName!: string;

  @ApiProperty({
    type: String,
    format: 'uri',
    nullable: true,
    example: null,
  })
  avatarUrl!: string | null;

  @ApiProperty({
    type: String,
    format: 'date-time',
    nullable: true,
    example: null,
  })
  emailVerifiedAt!: Date | null;

  @ApiProperty({
    type: String,
    format: 'date-time',
    example: '2026-12-03T10:00:00.000Z',
  })
  createdAt!: Date;
}
