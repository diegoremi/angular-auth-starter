import {
  HttpErrorResponse,
  HttpEvent,
  HttpHandler,
  HttpInterceptor,
  HttpRequest,
} from '@angular/common/http';
import { Injectable } from '@angular/core';
import { Observable, catchError, switchMap, throwError } from 'rxjs';
import { AuthService } from './auth.service';

/**
 * Attaches the in-memory Bearer token to outgoing requests and refreshes on 401.
 */
@Injectable()
export class AuthInterceptor implements HttpInterceptor {
  constructor(private readonly authService: AuthService) {}

  intercept(req: HttpRequest<unknown>, next: HttpHandler): Observable<HttpEvent<unknown>> {
    const sentToken = this.authService.getAccessToken();
    const outgoingReq = sentToken ? this.withBearerToken(req, sentToken) : req;

    return next.handle(outgoingReq).pipe(
      catchError((error: unknown) => {
        if (this.isUnauthorized(error, req)) {
          return this.handleUnauthorized(req, next, sentToken);
        }

        return throwError(() => error);
      })
    );
  }

  /**
   * BUG: Every 401 independently calls `refreshToken()` without single-flight
   * coordination or checking whether `failedToken` was already replaced.
   */
  private handleUnauthorized(
    req: HttpRequest<unknown>,
    next: HttpHandler,
    _failedToken: string | null
  ): Observable<HttpEvent<unknown>> {
    return this.authService.refreshToken().pipe(
      switchMap((tokens) => this.retryWithToken(req, next, tokens.accessToken))
    );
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
