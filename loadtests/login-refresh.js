// Sign-in load: every iteration logs in (PBKDF2, 210,000 iterations, on purpose expensive), reads the profile and
// rotates the refresh token. Constant arrival rate, so the result shows how many logins per second the instance
// sustains and the latency at that rate. Raise RATE until p95 or errors break the thresholds.
//   k6 run -e AUTH_PASSWORD=... -e RATE=20 loadtests/login-refresh.js
import { login, me, refresh } from './lib/common.js';

const RATE = Number(__ENV.RATE || 20);

export const options = {
  scenarios: {
    sign_in: {
      executor: 'constant-arrival-rate',
      rate: RATE,
      timeUnit: '1s',
      duration: '45s',
      preAllocatedVUs: 20,
      maxVUs: 200,
    },
  },
  thresholds: {
    http_req_failed: ['rate<0.01'],
    'http_req_duration{name:POST /auth/login}': ['p(95)<500'],
    'http_req_duration{name:POST /auth/refresh}': ['p(95)<200'],
    dropped_iterations: ['count<10'],
  },
};

export default function () {
  const tokens = login();
  if (!tokens) {
    return;
  }

  me(tokens.access_token);
  refresh(tokens.refresh_token);
}
