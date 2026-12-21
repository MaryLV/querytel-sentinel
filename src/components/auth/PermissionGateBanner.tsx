import { Lock, LogIn, ShieldAlert } from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import type { AuthPermission } from '../../shared/types/auth';

interface PermissionGateBannerProps {
  permission: AuthPermission;
  title?: string;
  description: string;
  compact?: boolean;
}

export function PermissionGateBanner({
  permission,
  title,
  description,
  compact = false,
}: PermissionGateBannerProps) {
  const { authenticated, openLoginModal } = useAuth();

  if (compact) {
    return (
      <div className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 rounded-md border border-[#263449] bg-[#0B1220] text-xs text-[#94A3B8]">
        <div className="flex items-center gap-2 min-w-0">
          {authenticated ? (
            <ShieldAlert className="w-3.5 h-3.5 text-[#F59E0B] shrink-0" />
          ) : (
            <Lock className="w-3.5 h-3.5 text-[#38BDF8] shrink-0" />
          )}
          <span>{description}</span>
        </div>
        {!authenticated && (
          <button
            type="button"
            onClick={() => openLoginModal(`Sign in to access actions requiring ${permission}.`)}
            className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border border-[#38BDF8]/40 bg-[#38BDF8]/10 text-[#38BDF8] hover:bg-[#38BDF8]/20 text-[11px] font-medium transition-colors cursor-pointer shrink-0"
          >
            <LogIn className="w-3 h-3" />
            <span>Sign In</span>
          </button>
        )}
      </div>
    );
  }

  return (
    <div className="rounded-lg border border-[#263449] bg-[#111C2E] p-6 text-center space-y-3">
      <div className="w-10 h-10 mx-auto rounded-lg bg-[#0B1220] border border-[#263449] flex items-center justify-center">
        {authenticated ? (
          <ShieldAlert className="w-5 h-5 text-[#F59E0B]" />
        ) : (
          <Lock className="w-5 h-5 text-[#38BDF8]" />
        )}
      </div>
      <div className="space-y-1 max-w-md mx-auto">
        <h3 className="font-display text-sm font-semibold text-[#E6EDF7]">
          {title ?? (authenticated ? 'Restricted by Role' : 'Analyst Sign-In Required')}
        </h3>
        <p className="text-xs text-[#94A3B8] leading-relaxed">{description}</p>
        {authenticated && (
          <p className="font-mono text-[11px] text-[#64748B]">
            Required permission: {permission}
          </p>
        )}
      </div>
      {!authenticated && (
        <button
          type="button"
          onClick={() => openLoginModal()}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-[#38BDF8] hover:bg-[#0EA5E9] text-[#0B1220] text-xs font-semibold transition-colors cursor-pointer"
        >
          <LogIn className="w-3.5 h-3.5" />
          <span>Sign In</span>
        </button>
      )}
    </div>
  );
}
