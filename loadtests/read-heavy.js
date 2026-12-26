// Read-heavy load: what downstream services and signed-in clients do most. One login in setup(), then every virtual
// user calls GET /users/me with the Bearer token (signature check + Redis revocation lookups + one SQL read) and the
// JWKS document (cached bytes). Ramps to 50 virtual users with no think time.
//   k6 run -e AUTH_PASSWORD=... loadtests/read-heavy.js
import { getJson, login, me } from './lib/common.js';

export const options = {
  scenarios: {
    read_heavy: {
      executor: 'ramping-vus',
      stages: [
        { duration: '10s', target: 50 },
        { duration: '40s', target: 50 },
        { duration: '5s', target: 0 },
      ],
    },
  },
  thresholds: {
    http_req_failed: ['rate<0.01'],
    'http_req_duration{name:GET /users/me}': ['p(95)<200'],
    'http_req_duration{name:GET /.well-known/jwks.json}': ['p(95)<100'],
  },
};

export function setup() {
  const tokens = login({ phase: 'setup' });
  return { accessToken: tokens.access_token };
}

export default function (data) {
  me(data.accessToken);
  getJson('/.well-known/jwks.json', 'GET /.well-known/jwks.json');
}
