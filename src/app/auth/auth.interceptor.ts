import {
  HttpErrorResponse,
  HttpEvent,
  HttpHandler,
  HttpInterceptor,
  HttpRequest,
} from '@angular/common/http';
import { Injectable } from '@angular/core';
import {
  Observable,
  ReplaySubject,
  catchError,
  defer,
  finalize,
  share,
  switchMap,
  throwError,
} from 'rxjs';
import { TokenPair } from './auth.models';
import { AuthService } from './auth.service';

/**
 * Attaches the in-memory Bearer token to outgoing requests and refreshes on 401.
 */
@Injectable()
export class AuthInterceptor implements HttpInterceptor {
  private refreshInFlight: { sessionVersion: number; result$: Observable<TokenPair> } | null = null;

  constructor(private readonly authService: AuthService) {}

  intercept(req: HttpRequest<unknown>, next: HttpHandler): Observable<HttpEvent<unknown>> {
    const sentToken = this.authService.getAccessToken();
    const sessionVersion = this.authService.getSessionVersion();
    const outgoingReq = sentToken ? this.withBearerToken(req, sentToken) : req;

    return next.handle(outgoingReq).pipe(
      catchError((error: unknown) => {
        if (
          this.isUnauthorized(error, req) &&
          this.authService.getSessionVersion() === sessionVersion
        ) {
          return this.handleUnauthorized(req, next, sentToken, sessionVersion);
        }

        return throwError(() => error);
      })
    );
  }

  private handleUnauthorized(
    req: HttpRequest<unknown>,
    next: HttpHandler,
    _failedToken: string | null,
    _sessionVersion: number
  ): Observable<HttpEvent<unknown>> {
    return this.authService.refreshToken().pipe(
      switchMap((tokens) => this.retryWithToken(req, next, tokens.accessToken))
    );
  }

  private startRefresh(sessionVersion: number): Observable<TokenPair> {
    const result$ = defer(() => this.authService.refreshToken()).pipe(
      finalize(() => {
        if (this.refreshInFlight?.result$ === result$) this.refreshInFlight = null;
      }),
      share({
        connector: () => new ReplaySubject<TokenPair>(1),
        resetOnError: false,
        resetOnComplete: false,
        resetOnRefCountZero: false,
      })
    );
    this.refreshInFlight = { sessionVersion, result$ };
    return result$;
  }

  private isUnauthorized(error: unknown, req: HttpRequest<unknown>): boolean {
    return (
      error instanceof HttpErrorResponse &&
      error.status === 401 &&
      !req.url.includes('/oauth/token')
    );
  }

  private retryWithToken(
    req: HttpRequest<unknown>,
    next: HttpHandler,
    accessToken: string
  ): Observable<HttpEvent<unknown>> {
    return next.handle(this.withBearerToken(req, accessToken));
  }

  private withBearerToken(req: HttpRequest<unknown>, token: string): HttpRequest<unknown> {
    return req.clone({
      setHeaders: {
        Authorization: `Bearer ${token}`,
      },
    });
  }
}
