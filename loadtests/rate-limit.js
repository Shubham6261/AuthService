// Rate-limit check (not a throughput test): one email, wrong password, 15 attempts as fast as possible. With the
// default Login rule (10 per email per minute) the first 10 get 401 and the rest 429 with Retry-After. Run it against
// two instances behind a load balancer with RateLimiting:Store=Redis to see the limit shared.
//   k6 run loadtests/rate-limit.js
import http from 'k6/http';
import { check } from 'k6';
import { BASE_URL } from './lib/common.js';

export const options = { vus: 1, iterations: 1 };

export default function () {
  const email = `rl-${Date.now()}@example.com`;
  const statuses = [];
  for (let i = 0; i < 15; i++) {
    const res = http.post(`${BASE_URL}/api/v1/auth/login`, JSON.stringify({ email, password: 'Wrong-Password-1' }), {
      headers: { 'Content-Type': 'application/json' },
      tags: { name: 'POST /auth/login (wrong password)' },
      responseCallback: http.expectedStatuses(401, 429),
    });
    statuses.push(res.status);
    if (res.status === 429) {
      check(res, { 'Retry-After present': (r) => !!r.headers['Retry-After'] });
    }
  }

  console.log(`statuses: ${statuses.join(',')}`);
  check(statuses, {
    'first 10 are 401': (s) => s.slice(0, 10).every((x) => x === 401),
    'then 429': (s) => s.slice(10).every((x) => x === 429),
  });
}
