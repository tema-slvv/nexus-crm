export type AuthenticatedUser = {
  userId: string;
  sessionId: string;
};

export type AuthenticatedRequest = {
  headers: {
    authorization?: string;
  };
  user?: AuthenticatedUser;
};
