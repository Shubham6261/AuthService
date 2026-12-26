// Smoke test: 1 virtual user, every main endpoint once per iteration, for 15 s. Fails on any error.
//   k6 run -e AUTH_PASSWORD=... loadtests/smoke.js
import { sleep } from 'k6';
import { getJson, login, me, refresh } from './lib/common.js';

export const options = {
  vus: 1,
  duration: '15s',
  thresholds: {
    checks: ['rate==1.0'],
    http_req_failed: ['rate==0'],
  },
};

export default function () {
  getJson('/health/live', 'GET /health/live');
  getJson('/health/ready', 'GET /health/ready');
  getJson('/.well-known/openid-configuration', 'GET /.well-known/openid-configuration');
  getJson('/.well-known/jwks.json', 'GET /.well-known/jwks.json');

  const tokens = login();
  if (tokens) {
    me(tokens.access_token);
    refresh(tokens.refresh_token);
  }

  sleep(1);
}
