import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Loader2, ShieldAlert } from 'lucide-react';
import { apiPost } from '@/lib/api';
import { session } from '@/lib/session';

interface LoginResponse {
  token: string;
  expiresAt: string;
  user: { username: string; role: string };
}

export default function LoginPage() {
  const navigate = useNavigate();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true);
    setError(null);
    try {
      const res = await apiPost<LoginResponse>('/api/auth/login', { username, password });
      session.save(res.token, res.user.username, res.user.role, res.expiresAt);
      navigate('/', { replace: true });
    } catch (err) {
      const msg = err instanceof Error ? err.message : '';
      if (msg.startsWith('401')) setError('Invalid username or password.');
      else if (msg.startsWith('429')) setError('Too many attempts — wait a minute, then try again.');
      else if (msg.startsWith('40') || msg.startsWith('50')) setError(`Sign-in failed (${msg.slice(0, 3)}) — check the manager is running.`);
      else setError('Cannot reach the API — confirm this tab is on http://localhost:5173 and the manager is running (npm run dev:go).');
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-page p-4">
      <div className="w-full max-w-[400px]">
        {/* Brand */}
        <div className="mb-6 flex items-center justify-center gap-2.5">
          <span className="flex h-10 w-10 items-center justify-center rounded-xl bg-accent-600">
            <svg viewBox="0 0 24 24" className="h-5 w-5" fill="none" stroke="white" strokeWidth="2">
              <path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z" />
              <circle cx="12" cy="12" r="2.5" fill="white" stroke="none" />
            </svg>
          </span>
          <span>
            <span className="block text-[17px] font-semibold leading-5 text-ink">HoneyGrid</span>
            <span className="block text-xs text-ink-muted">Honeypot Network &amp; Threat Intelligence</span>
          </span>
        </div>

        <form
          onSubmit={submit}
          className="rounded-2xl border border-line bg-white p-6 shadow-frame"
        >
          <h1 className="text-[18px] font-semibold text-ink">Sign in</h1>
          <p className="mt-1 text-[13px] leading-5 text-ink-muted">
            Authorized analysts only. All sign-ins are recorded in the audit log.
          </p>

          {error && (
            <div className="mt-4 flex items-start gap-2 rounded-lg bg-danger-soft px-3 py-2.5 text-[13px] text-danger">
              <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              {error}
            </div>
          )}

          <label className="mt-5 block">
            <span className="mb-1.5 block text-[13px] font-medium text-ink">Username</span>
            <input
              autoFocus
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              className="h-10 w-full rounded-lg border border-line bg-white px-3 text-sm text-ink focus:outline-none focus-visible:border-accent focus-visible:ring-2 focus-visible:ring-accent/25"
              placeholder="admin"
            />
          </label>
          <label className="mt-4 block">
            <span className="mb-1.5 block text-[13px] font-medium text-ink">Password</span>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="h-10 w-full rounded-lg border border-line bg-white px-3 text-sm text-ink focus:outline-none focus-visible:border-accent focus-visible:ring-2 focus-visible:ring-accent/25"
              placeholder="••••••••"
            />
          </label>

          <button
            type="submit"
            disabled={loading || !username || !password}
            className="mt-5 inline-flex h-10 w-full items-center justify-center gap-2 rounded-lg bg-accent-600 text-sm font-medium text-white transition-colors hover:bg-accent-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {loading && <Loader2 className="h-4 w-4 animate-spin" />}
            Sign in
          </button>

          <p className="mt-4 rounded-lg bg-neutral-soft px-3 py-2.5 text-[12px] leading-4 text-ink-muted">
            Prototype credentials: <span className="mono font-medium text-ink">admin</span> /{' '}
            <span className="mono font-medium text-ink">honeypot-dev</span> (configurable via
            AUTH_USER / AUTH_PASSWORD).
          </p>
        </form>
      </div>
    </div>
  );
}
