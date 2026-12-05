/**
 * Pair of short-lived access token and single-use rotating refresh token.
 */
export interface TokenPair {
  accessToken: string;
  refreshToken: string;
}

/**
 * Current in-memory authentication session state.
 */
export interface AuthSessionState {
  isAuthenticated: boolean;
  signOutReason?: string;
}
