/** Session token storage for dashboard authentication. */

const TOKEN_KEY = 'hg_token';
const USER_KEY = 'hg_user';
const ROLE_KEY = 'hg_role';
const EXPIRY_KEY = 'hg_expiry';

export const session = {
  save(token: string, username: string, role: string, expiresAt: string): void {
    localStorage.setItem(TOKEN_KEY, token);
    localStorage.setItem(USER_KEY, username);
    localStorage.setItem(ROLE_KEY, role);
    localStorage.setItem(EXPIRY_KEY, expiresAt);
  },
  token(): string {
    return localStorage.getItem(TOKEN_KEY) ?? '';
  },
  username(): string {
    return localStorage.getItem(USER_KEY) ?? '';
  },
  role(): string {
    return localStorage.getItem(ROLE_KEY) ?? '';
  },
  isExpired(): boolean {
    const exp = localStorage.getItem(EXPIRY_KEY);
    if (!exp) return true;
    return new Date(exp).getTime() <= Date.now();
  },
  valid(): boolean {
    return Boolean(session.token()) && !session.isExpired();
  },
  clear(): void {
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(USER_KEY);
    localStorage.removeItem(ROLE_KEY);
    localStorage.removeItem(EXPIRY_KEY);
  },
};
