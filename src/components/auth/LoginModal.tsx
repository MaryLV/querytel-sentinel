import { AlertCircle, Lock, ShieldCheck, X } from 'lucide-react';
import { useEffect, useState, type FormEvent } from 'react';
import { useAuth } from '../../context/AuthContext';
import { ApiClientError } from '../../services/apiClient';

export function LoginModal() {
  const { loginModalOpen, closeLoginModal, login, authNotice } = useAuth();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!loginModalOpen) {
      setPassword('');
      setError(null);
      return;
    }
    const handleEscape = (event: KeyboardEvent) => {
      if (event.key === 'Escape' && !submitting) {
        closeLoginModal();
      }
    };
    document.addEventListener('keydown', handleEscape);
    return () => document.removeEventListener('keydown', handleEscape);
  }, [loginModalOpen, submitting, closeLoginModal]);

  if (!loginModalOpen) {
    return null;
  }

  const handleSubmit = async (event: FormEvent) => {
    event.preventDefault();
    const trimmedEmail = email.trim();
    if (!trimmedEmail || !password) {
      setError('Enter both your analyst email address and password.');
      return;
    }

    setSubmitting(true);
    setError(null);
    try {
      await login(trimmedEmail, password);
      setEmail('');
      setPassword('');
    } catch (err) {
      setPassword('');
      if (err instanceof ApiClientError) {
        if (err.status === 429 && err.retryAfterSeconds !== undefined) {
          setError(`Too many sign-in attempts. Please wait ${err.retryAfterSeconds}s and try again.`);
        } else {
          setError(err.message);
        }
      } else {
        setError('Unable to complete sign in. Please try again.');
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70 backdrop-blur-[2px]"
      role="dialog"
      aria-modal="true"
      aria-labelledby="sentinel-login-title"
      onClick={(event) => {
        if (event.target === event.currentTarget && !submitting) {
          closeLoginModal();
        }
      }}
    >
      <div className="w-full max-w-md bg-[#111C2E] border border-[#263449] rounded-xl shadow-2xl overflow-hidden">
        <div className="px-6 py-4 border-b border-[#263449] flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <div className="w-9 h-9 rounded-lg bg-[#38BDF8]/15 border border-[#38BDF8]/30 flex items-center justify-center text-[#38BDF8]">
              <ShieldCheck className="w-4 h-4" />
            </div>
            <div>
              <h2
                id="sentinel-login-title"
                className="font-display text-sm font-semibold text-[#E6EDF7]"
              >
                Analyst Sign In
              </h2>
              <p className="text-[11px] text-[#94A3B8]">
                Querytel Sentinel SOC Console
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={closeLoginModal}
            disabled={submitting}
            aria-label="Close sign in dialog"
            className="p-1.5 rounded-md text-[#94A3B8] hover:text-[#E6EDF7] hover:bg-[#19263D] transition-colors cursor-pointer disabled:opacity-50"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-6 space-y-4">
          {authNotice && !error && (
            <div className="px-3 py-2.5 rounded-md bg-[#0B1220] border border-[#38BDF8]/30 text-xs text-[#94A3B8] leading-relaxed">
              {authNotice}
            </div>
          )}

          {error && (
            <div
              role="alert"
              className="px-3 py-2.5 rounded-md bg-[#EF4444]/10 border border-[#EF4444]/35 text-xs text-[#FCA5A5] flex items-start gap-2"
            >
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5 text-[#EF4444]" />
              <span>{error}</span>
            </div>
          )}

          <div>
            <label
              htmlFor="sentinel-login-email"
              className="block text-xs font-medium text-[#E6EDF7] mb-1.5"
            >
              Analyst Email
            </label>
            <input
              id="sentinel-login-email"
              type="email"
              name="email"
              autoComplete="username"
              required
              autoFocus
              value={email}
              onChange={(event) => setEmail(event.target.value)}
              disabled={submitting}
              placeholder="analyst@example.com"
              className="w-full px-3 py-2 rounded-md bg-[#0B1220] border border-[#263449] text-sm text-[#E6EDF7] placeholder-[#64748B] focus:outline-none focus:border-[#38BDF8] focus:ring-1 focus:ring-[#38BDF8]"
            />
          </div>

          <div>
            <label
              htmlFor="sentinel-login-password"
              className="block text-xs font-medium text-[#E6EDF7] mb-1.5"
            >
              Password
            </label>
            <input
              id="sentinel-login-password"
              type="password"
              name="password"
              autoComplete="current-password"
              required
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              disabled={submitting}
              placeholder="Enter password"
              className="w-full px-3 py-2 rounded-md bg-[#0B1220] border border-[#263449] text-sm text-[#E6EDF7] placeholder-[#64748B] focus:outline-none focus:border-[#38BDF8] focus:ring-1 focus:ring-[#38BDF8]"
            />
          </div>

          <button
            type="submit"
            disabled={submitting}
            className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-md bg-[#38BDF8] hover:bg-[#0EA5E9] text-[#0B1220] text-sm font-semibold transition-colors cursor-pointer disabled:opacity-60 disabled:cursor-not-allowed"
          >
            <Lock className="w-4 h-4" />
            <span>{submitting ? 'Signing in...' : 'Sign In'}</span>
          </button>

          <p className="text-[11px] text-[#94A3B8] leading-relaxed text-center">
            Public visitor browsing remains available read-only without signing in. Analyst accounts
            are provisioned offline by an administrator.
          </p>
        </form>
      </div>
    </div>
  );
}
