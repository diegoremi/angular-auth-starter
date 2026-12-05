# Angular Auth Starter

Minimal Angular 18 + RxJS 7 + TypeScript + Jest starter project reproducing an OAuth/OIDC token refresh race condition under strict single-use refresh token rotation.

## Project Structure

```text
angular-auth-starter/
├── jest.config.js
├── package.json
├── refresh-race-incidents.log
├── tsconfig.json
└── src/
    └── app/
        └── auth/
            ├── auth.models.ts            # TokenPair and AuthSessionState interfaces
            ├── auth.service.ts           # In-memory token store & refreshToken() with unsafe retry(1)
            ├── auth.interceptor.ts       # HttpInterceptor missing single-flight refresh & stale-token checks
            └── auth.interceptor.spec.ts  # Baseline Jest suite (1 passing, 1 failing reproduction)
```

## Running Tests

Install dependencies and run the Jest test suite:

```bash
npm install
npm test
```

### Expected Baseline Output

- **Passing**: attaches the in-memory Bearer token to outgoing requests.
- **Failing (reproduction)**: simulates five concurrent `401 Unauthorized` responses (including a late `401`) against a mock OAuth server enforcing strict single-use refresh token rotation, failing `expect(refreshCalls.length).toBe(1)`.
