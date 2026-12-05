import {
  HttpClient,
  HttpErrorResponse,
  HttpEvent,
  HttpHandler,
  HttpRequest,
  HttpResponse,
} from '@angular/common/http';
import { defer, firstValueFrom, of, switchMap, throwError, timer } from 'rxjs';
import { TokenPair } from './auth.models';
import { AuthInterceptor } from './auth.interceptor';
import { AuthService } from './auth.service';

interface RefreshRequestBody {
  grant_type: string;
  refresh_token: string;
}

describe('AuthInterceptor', () => {
  it('attaches the in-memory Bearer token to outgoing requests', async () => {
    const mockHttp = {
      post: jest.fn(),
    } as unknown as HttpClient;

    const authService = new AuthService(mockHttp);
    authService.setTokens({
      accessToken: 'tok_gen_01',
      refreshToken: 'rt_gen_01',
    });

    const interceptor = new AuthInterceptor(authService);
    const capturedRequests: HttpRequest<unknown>[] = [];

    const nextHandler: HttpHandler = {
      handle: (req: HttpRequest<unknown>) => {
        capturedRequests.push(req);
        return of(new HttpResponse({ status: 200, body: { ok: true } }));
      },
    };

    const request = new HttpRequest('GET', '/api/v1/profile');
    const event = await firstValueFrom(interceptor.intercept(request, nextHandler));

    expect(event).toBeInstanceOf(HttpResponse);
    expect(capturedRequests).toHaveLength(1);
    expect(capturedRequests[0].headers.get('Authorization')).toBe('Bearer tok_gen_01');
  });

  it('reproduces concurrent 401 refresh race causing token family revocation and unexpected sign-out', async () => {
    let validRefreshToken: string | null = 'rt_gen_01';
    let currentServerAccessToken = 'tok_gen_01';
    let familyRevoked = false;
    const refreshCalls: string[] = [];

    const mockHttp = {
      post: jest.fn((_url: string, body: RefreshRequestBody) =>
        defer(() => {
          refreshCalls.push(body.refresh_token);

          if (familyRevoked || body.refresh_token !== validRefreshToken) {
            familyRevoked = true;
            validRefreshToken = null;
            return timer(15).pipe(
              switchMap(() =>
                throwError(
                  () =>
                    new HttpErrorResponse({
                      status: 400,
                      statusText: 'Bad Request',
                      error: {
                        error: 'invalid_grant',
                        error_description: 'token_family_revoked',
                      },
                    })
                )
              )
            );
          }

          // Strict single-use rotation: consume rt_gen_01 and rotate immediately
          validRefreshToken = 'rt_gen_02';
          currentServerAccessToken = 'tok_gen_02';
          const rotatedPair: TokenPair = {
            accessToken: 'tok_gen_02',
            refreshToken: 'rt_gen_02',
          };

          return timer(15).pipe(switchMap(() => of(rotatedPair)));
        })
      ),
    } as unknown as HttpClient;

    const authService = new AuthService(mockHttp);
    authService.setTokens({
      accessToken: 'tok_gen_01',
      refreshToken: 'rt_gen_01',
    });

    const interceptor = new AuthInterceptor(authService);

    // Simulate 5 concurrent GET requests (req_101..req_105) where req_104's 401 arrives late
    const endpoints = [
      { path: '/api/v1/profile', delayMs: 5 },
      { path: '/api/v1/workspace/settings', delayMs: 6 },
      { path: '/api/v1/notifications', delayMs: 7 },
      { path: '/api/v1/analytics/overview', delayMs: 45 }, // late 401 (req_104)
      { path: '/api/v1/projects/recent', delayMs: 8 },
    ];

    const apiHandler: HttpHandler = {
      handle: (req: HttpRequest<unknown>) => {
        const endpoint = endpoints.find((item) => item.path === req.url);
        const delayMs = endpoint ? endpoint.delayMs : 5;
        const authHeader = req.headers.get('Authorization');

        return timer(delayMs).pipe(
          switchMap((): ReturnType<HttpHandler['handle']> => {
            if (familyRevoked || authHeader !== `Bearer ${currentServerAccessToken}`) {
              return throwError(
                () =>
                  new HttpErrorResponse({
                    status: 401,
                    statusText: 'Unauthorized',
                  })
              );
            }

            return of(new HttpResponse({ status: 200, body: { path: req.url } }));
          })
        );
      },
    };

    // Advance server access token to simulate tok_gen_01 having just expired
    currentServerAccessToken = 'tok_gen_02';

    const requests: Promise<HttpEvent<unknown>>[] = endpoints.map(({ path }) =>
      firstValueFrom(interceptor.intercept(new HttpRequest('GET', path), apiHandler))
    );

    const results = await Promise.allSettled(requests);

    // Baseline reproduction assertions:
    // Fails today because every 401 independently triggers refreshToken() and retry(1),
    // replaying rt_gen_01, revoking the token family, and unexpectedly signing out the user.
    expect(refreshCalls.length).toBe(1);
    expect(familyRevoked).toBe(false);
    expect(authService.getSessionState().isAuthenticated).toBe(true);
    expect(results.every((result) => result.status === 'fulfilled')).toBe(true);
  });
});
