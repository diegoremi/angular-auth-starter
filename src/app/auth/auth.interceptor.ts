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
 *
 * BUG: Every 401 response independently invokes `authService.refreshToken()` without
 * coordinating concurrent in-flight refreshes or checking whether a late 401 used an
 * already-replaced access token.
 */
@Injectable()
export class AuthInterceptor implements HttpInterceptor {
  constructor(private readonly authService: AuthService) {}

  intercept(req: HttpRequest<unknown>, next: HttpHandler): Observable<HttpEvent<unknown>> {
    const accessToken = this.authService.getAccessToken();
    const outgoingReq = accessToken ? this.withBearerToken(req, accessToken) : req;

    return next.handle(outgoingReq).pipe(
      catchError((error: unknown) => {
        if (
          error instanceof HttpErrorResponse &&
          error.status === 401 &&
          !req.url.includes('/oauth/token')
        ) {
          return this.authService.refreshToken().pipe(
            switchMap((tokens) => next.handle(this.withBearerToken(req, tokens.accessToken)))
          );
        }

        return throwError(() => error);
      })
    );
  }

  private withBearerToken(req: HttpRequest<unknown>, token: string): HttpRequest<unknown> {
    return req.clone({
      setHeaders: {
        Authorization: `Bearer ${token}`,
      },
    });
  }
}
