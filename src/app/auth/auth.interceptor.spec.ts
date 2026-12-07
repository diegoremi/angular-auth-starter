import {
  HttpClient,
  HttpErrorResponse,
  HttpEvent,
  HttpHandler,
  HttpRequest,
  HttpResponse,
} from '@angular/common/http';
import { Subject, defer, firstValueFrom, of, switchMap, throwError, timer } from 'rxjs';
import { AuthInterceptor } from './auth.interceptor';
import { TokenPair } from './auth.models';
import { AuthService } from './auth.service';

interface RefreshRequestBody {
  grant_type: string;
  refresh_token: string;
}

type RefreshMode =
  | { kind: 'success'; delayMs?: number }
  | { kind: 'reject'; status?: number; error?: unknown; delayMs?: number }
  | { kind: 'late'; delayMs: number; rotatedOnServer?: boolean };

interface ControlledRequest {
  promise: Promise<HttpEvent<unknown>>;
  respond200: (body?: unknown) => void;
  respond401: () => void;
  authHeader: () => string | null;
}

function createAuthFixture(
  initialTokens: TokenPair = { accessToken: 'tok_gen_01', refreshToken: 'rt_gen_01' }
) {
  let generation = 1;
  let serverAccessToken = initialTokens.accessToken;
  let serverRefreshToken: string | null = initialTokens.refreshToken;
  let familyRevoked = false;
  let refreshMode: RefreshMode = { kind: 'success', delayMs: 10 };
  const refreshCalls: string[] = [];

  const rotateServerTokens = (): TokenPair => {
    generation += 1;
    const suffix = String(generation).padStart(2, '0');
    serverAccessToken = `tok_gen_${suffix}`;
    serverRefreshToken = `rt_gen_${suffix}`;
    return {
      accessToken: serverAccessToken,
      refreshToken: serverRefreshToken,
    };
  };

  const formatRevokedError = () =>
    new HttpErrorResponse({
      status: 400,
      statusText: 'Bad Request',
      error: { error: 'invalid_grant', error_description: 'token_family_revoked' },
    });

  const mockHttp = {
    post: jest.fn((_url: string, body: RefreshRequestBody) =>
      defer(() => {
        refreshCalls.push(body.refresh_token);

        if (refreshMode.kind === 'reject') {
          const delayMs = refreshMode.delayMs ?? 0;
          const error = new HttpErrorResponse({
            status: refreshMode.status ?? 400,
            statusText: 'Bad Request',
            error: refreshMode.error ?? { error: 'invalid_grant' },
          });
          return timer(delayMs).pipe(switchMap(() => throwError(() => error)));
        }

        if (familyRevoked || body.refresh_token !== serverRefreshToken) {
          familyRevoked = true;
          serverRefreshToken = null;
          const delayMs = refreshMode.delayMs ?? 10;
          return timer(delayMs).pipe(switchMap(() => throwError(() => formatRevokedError())));
        }

        if (refreshMode.kind === 'late') {
          const rotated =
            refreshMode.rotatedOnServer !== false ? rotateServerTokens() : null;
          return timer(refreshMode.delayMs).pipe(
            switchMap(() => of(rotated ?? rotateServerTokens()))
          );
        }

        const rotatedPair = rotateServerTokens();
        const delayMs = refreshMode.delayMs ?? 10;
        return timer(delayMs).pipe(switchMap(() => of(rotatedPair)));
      })
    ),
  } as unknown as HttpClient;

  const authService = new AuthService(mockHttp);
  authService.setTokens(initialTokens);
  const interceptor = new AuthInterceptor(authService);

  const startRequest = (path: string): ControlledRequest => {
    const subject = new Subject<HttpEvent<unknown>>();
    let attempts = 0;
    let lastRequest: HttpRequest<unknown> | null = null;

    const handler: HttpHandler = {
      handle: (req: HttpRequest<unknown>) => {
        attempts += 1;
        lastRequest = req;

        if (attempts === 1) {
          return subject.asObservable();
        }

        if (familyRevoked || req.headers.get('Authorization') !== `Bearer ${serverAccessToken}`) {
          return throwError(
            () => new HttpErrorResponse({ status: 401, statusText: 'Unauthorized' })
          );
        }

        return of(new HttpResponse({ status: 200, body: { path: req.url } }));
      },
    };

    const promise = firstValueFrom(interceptor.intercept(new HttpRequest('GET', path), handler));
    // Prevent Node/Jest unhandledRejection warnings when 401s reject before Promise.allSettled.
    promise.catch(() => undefined);

    return {
      promise,
      respond200: (body: unknown = { path }) => {
        subject.next(new HttpResponse({ status: 200, body }));
        subject.complete();
      },
      respond401: () => {
        subject.error(new HttpErrorResponse({ status: 401, statusText: 'Unauthorized' }));
      },
      authHeader: () => lastRequest?.headers.get('Authorization') ?? null,
    };
  };

  return {
    authService,
    interceptor,
    refreshCalls,
    get familyRevoked(): boolean {
      return familyRevoked;
    },
    setRefreshMode: (mode: RefreshMode): void => {
      refreshMode = mode;
    },
    startRequest,
  };
}

async function settleBurst(
  fixture: ReturnType<typeof createAuthFixture>,
  count: number,
  advanceMs: number
) {
  jest.useFakeTimers();
  try {
    const requests = Array.from(
      { length: count },
      (_, i) => fixture.startRequest(`/api/v1/item-${i}`)
    );
    requests.forEach((request) => request.respond401());
    const results = Promise.allSettled(requests.map((request) => request.promise));
    await jest.advanceTimersByTimeAsync(advanceMs);
    return await results;
  } finally {
    jest.useRealTimers();
  }
}

describe('AuthInterceptor', () => {
  it('attaches the in-memory Bearer token to outgoing requests', async () => {
    const fixture = createAuthFixture();

    const req = fixture.startRequest('/api/v1/profile');
    req.respond200({ ok: true });

    const event = await req.promise;
    expect(event).toBeInstanceOf(HttpResponse);
    expect(req.authHeader()).toBe('Bearer tok_gen_01');
  });

  it('reproduces concurrent 401 refresh race causing token family revocation and unexpected sign-out', async () => {
    const fixture = createAuthFixture();

    const r1 = fixture.startRequest('/api/v1/profile');
    const r2 = fixture.startRequest('/api/v1/workspace/settings');
    const r3 = fixture.startRequest('/api/v1/notifications');
    const r4 = fixture.startRequest('/api/v1/analytics/overview');

    // Overlapping 401s while the first refresh is still in flight
    r1.respond401();
    r2.respond401();
    r3.respond401();

    // Late 401 arriving after the first request finishes
    await Promise.allSettled([r1.promise]);
    r4.respond401();

    const results = await Promise.allSettled([r1.promise, r2.promise, r3.promise, r4.promise]);

    // Baseline reproduction: fails today because multiple HTTP refresh calls are sent
    expect(fixture.refreshCalls).toHaveLength(1);
    expect(fixture.familyRevoked).toBe(false);
    expect(fixture.authService.getSessionState().isAuthenticated).toBe(true);
    expect(results.every((result) => result.status === 'fulfilled')).toBe(true);
  });
});
