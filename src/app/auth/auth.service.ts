import { HttpClient } from '@angular/common/http';
import { Injectable } from '@angular/core';
import { BehaviorSubject, Observable, catchError, retry, tap, throwError } from 'rxjs';
import { AuthSessionState, TokenPair } from './auth.models';

/**
 * Manages OAuth/OIDC tokens strictly in memory.
 */
@Injectable({ providedIn: 'root' })
export class AuthService {
  private accessToken: string | null = null;
  private refreshTokenValue: string | null = null;
  private sessionVersion = 0;

  private readonly sessionStateSubject = new BehaviorSubject<AuthSessionState>({
    isAuthenticated: false,
  });

  readonly sessionState$: Observable<AuthSessionState> = this.sessionStateSubject.asObservable();

  constructor(private readonly http: HttpClient) {}

  getAccessToken(): string | null {
    return this.accessToken;
  }

  getRefreshToken(): string | null {
    return this.refreshTokenValue;
  }

  getSessionState(): AuthSessionState {
    return this.sessionStateSubject.value;
  }

  getSessionVersion(): number {
    return this.sessionVersion;
  }

  setTokens(tokens: TokenPair): void {
    this.sessionVersion += 1;
    this.updateTokens(tokens);
  }

  signOut(reason = 'manual_sign_out'): void {
    this.sessionVersion += 1;
    this.accessToken = null;
    this.refreshTokenValue = null;
    this.sessionStateSubject.next({
      isAuthenticated: false,
      signOutReason: reason,
    });
  }

  /**
   * Exchanges the current refresh token for a new token pair.
   */
  refreshToken(): Observable<TokenPair> {
    const requestSessionVersion = this.sessionVersion;
    const currentRefreshToken = this.getRefreshToken();
    if (!currentRefreshToken) {
      this.signOut('missing_refresh_token');
      return throwError(() => new Error('No refresh token available in memory.'));
    }

    return this.postRefreshGrant(currentRefreshToken).pipe(
      retry(1),
      tap((tokens) => {
        if (this.sessionVersion === requestSessionVersion) {
          this.updateTokens(tokens);
        }
      }),
      catchError((error: unknown) => {
        if (this.sessionVersion === requestSessionVersion) {
          this.signOut('refresh_failed');
        }
        return throwError(() => error);
      })
    );
  }

  private updateTokens(tokens: TokenPair): void {
    this.accessToken = tokens.accessToken;
    this.refreshTokenValue = tokens.refreshToken;
    this.sessionStateSubject.next({ isAuthenticated: true });
  }

  private postRefreshGrant(refreshToken: string): Observable<TokenPair> {
    return this.http.post<TokenPair>('/oauth/token', {
      grant_type: 'refresh_token',
      refresh_token: refreshToken,
    });
  }
}
