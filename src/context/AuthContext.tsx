import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import {
  ApiClientError,
  registerUnauthorizedHandler,
  sentinelApi,
} from '../services/apiClient';
import {
  hasAuthPermission,
  type AuthPermission,
} from '../shared/types/auth';
import type { Analyst } from '../shared/types/security';

export type AuthStatus = 'loading' | 'authenticated' | 'visitor';

export interface AuthContextValue {
  status: AuthStatus;
  authenticated: boolean;
  analyst: Analyst | null;
  permissions: AuthPermission[];
  expiresAt: string | null;
  loginModalOpen: boolean;
  authNotice: string | null;
  hasPermission: (permission: AuthPermission) => boolean;
  openLoginModal: (notice?: string) => void;
  closeLoginModal: () => void;
  clearAuthNotice: () => void;
  refreshSession: () => Promise<void>;
  login: (email: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  handleAuthError: (err: unknown, fallbackMessage?: string) => string;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<AuthStatus>('loading');
  const [analyst, setAnalyst] = useState<Analyst | null>(null);
  const [permissions, setPermissions] = useState<AuthPermission[]>([]);
  const [expiresAt, setExpiresAt] = useState<string | null>(null);
  const [loginModalOpen, setLoginModalOpen] = useState(false);
  const [authNotice, setAuthNotice] = useState<string | null>(null);
  const statusRef = useRef<AuthStatus>('loading');

  useEffect(() => {
    statusRef.current = status;
  }, [status]);

  const applyVisitorState = useCallback((notice?: string) => {
    setStatus('visitor');
    setAnalyst(null);
    setPermissions([]);
    setExpiresAt(null);
    if (notice) {
      setAuthNotice(notice);
    }
  }, []);

  const refreshSession = useCallback(async () => {
    try {
      const response = await sentinelApi.getAuthSession();
      if (response.data.authenticated && response.data.analyst) {
        setStatus('authenticated');
        setAnalyst(response.data.analyst);
        setPermissions(response.data.permissions ?? []);
        setExpiresAt(response.data.expiresAt ?? null);
      } else {
        applyVisitorState();
      }
    } catch {
      applyVisitorState();
    }
  }, [applyVisitorState]);

  useEffect(() => {
    const controller = new AbortController();
    sentinelApi
      .getAuthSession(controller.signal)
      .then((response) => {
        if (controller.signal.aborted) return;
        if (response.data.authenticated && response.data.analyst) {
          setStatus('authenticated');
          setAnalyst(response.data.analyst);
          setPermissions(response.data.permissions ?? []);
          setExpiresAt(response.data.expiresAt ?? null);
        } else {
          setStatus('visitor');
          setAnalyst(null);
          setPermissions([]);
          setExpiresAt(null);
        }
      })
      .catch(() => {
        if (!controller.signal.aborted) {
          setStatus('visitor');
          setAnalyst(null);
          setPermissions([]);
          setExpiresAt(null);
        }
      });

    return () => controller.abort();
  }, []);

  useEffect(() => {
    registerUnauthorizedHandler((err) => {
      if (statusRef.current === 'authenticated') {
        applyVisitorState('Your session has expired or is no longer valid. Please sign in again.');
        setLoginModalOpen(true);
      } else {
        setAuthNotice(err.message || 'Sign in is required to perform this action.');
      }
    });
    return () => registerUnauthorizedHandler(null);
  }, [applyVisitorState]);

  const openLoginModal = useCallback((notice?: string) => {
    if (notice) {
      setAuthNotice(notice);
    }
    setLoginModalOpen(true);
  }, []);

  const closeLoginModal = useCallback(() => {
    setLoginModalOpen(false);
  }, []);

  const clearAuthNotice = useCallback(() => {
    setAuthNotice(null);
  }, []);

  const login = useCallback(async (email: string, password: string) => {
    const response = await sentinelApi.login(email, password);
    setStatus('authenticated');
    setAnalyst(response.data.analyst);
    setPermissions(response.data.permissions ?? []);
    setExpiresAt(response.data.expiresAt);
    setAuthNotice(null);
    setLoginModalOpen(false);
  }, []);

  const logout = useCallback(async () => {
    try {
      await sentinelApi.logout();
    } finally {
      applyVisitorState('Signed out. You are now viewing Querytel Sentinel in read-only visitor mode.');
    }
  }, [applyVisitorState]);

  const hasPermission = useCallback(
    (permission: AuthPermission) =>
      hasAuthPermission(status === 'authenticated', permissions, permission),
    [status, permissions],
  );

  const handleAuthError = useCallback(
    (err: unknown, fallbackMessage = 'The requested action could not be completed.'): string => {
      if (err instanceof ApiClientError) {
        if (err.status === 401) {
          const message =
            statusRef.current === 'authenticated'
              ? 'Your session has expired. Please sign in again.'
              : 'Sign in is required to perform this action.';
          applyVisitorState(message);
          setLoginModalOpen(true);
          return message;
        }
        if (err.status === 403) {
          const message = err.message || 'You do not have permission to perform this action.';
          setAuthNotice(message);
          return message;
        }
        return err.message;
      }
      return err instanceof Error ? err.message : fallbackMessage;
    },
    [applyVisitorState],
  );

  const value = useMemo<AuthContextValue>(
    () => ({
      status,
      authenticated: status === 'authenticated',
      analyst,
      permissions,
      expiresAt,
      loginModalOpen,
      authNotice,
      hasPermission,
      openLoginModal,
      closeLoginModal,
      clearAuthNotice,
      refreshSession,
      login,
      logout,
      handleAuthError,
    }),
    [
      status,
      analyst,
      permissions,
      expiresAt,
      loginModalOpen,
      authNotice,
      hasPermission,
      openLoginModal,
      closeLoginModal,
      clearAuthNotice,
      refreshSession,
      login,
      logout,
      handleAuthError,
    ],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside an AuthProvider.');
  }
  return ctx;
}
