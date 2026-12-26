// Shared settings and helpers for the k6 scripts.
import http from 'k6/http';
import { check, fail } from 'k6';

export const BASE_URL = __ENV.BASE_URL || 'http://localhost:5090';
export const EMAIL = __ENV.AUTH_EMAIL || 'loadtest-admin@example.com';
export const PASSWORD = __ENV.AUTH_PASSWORD;

const JSON_HEADERS = { 'Content-Type': 'application/json' };

export function login(tags = {}) {
  if (!PASSWORD) {
    fail('Set AUTH_PASSWORD (the seeded load-test admin password).');
  }

  const res = http.post(`${BASE_URL}/api/v1/auth/login`, JSON.stringify({ email: EMAIL, password: PASSWORD }), {
    headers: JSON_HEADERS,
    tags: { name: 'POST /auth/login', ...tags },
  });
  check(res, { 'login 200': (r) => r.status === 200 });
  return res.status === 200 ? res.json() : null;
}

export function refresh(refreshToken) {
  const res = http.post(`${BASE_URL}/api/v1/auth/refresh`, JSON.stringify({ refreshToken }), {
    headers: JSON_HEADERS,
    tags: { name: 'POST /auth/refresh' },
  });
  check(res, { 'refresh 200': (r) => r.status === 200 });
  return res.status === 200 ? res.json() : null;
}

export function me(accessToken) {
  const res = http.get(`${BASE_URL}/api/v1/users/me`, {
    headers: { Authorization: `Bearer ${accessToken}` },
    tags: { name: 'GET /users/me' },
  });
  check(res, { 'me 200': (r) => r.status === 200 });
  return res;
}

export function getJson(path, name, expected = 200) {
  const res = http.get(`${BASE_URL}${path}`, { tags: { name } });
  check(res, { [`${name} ${expected}`]: (r) => r.status === expected });
  return res;
}
