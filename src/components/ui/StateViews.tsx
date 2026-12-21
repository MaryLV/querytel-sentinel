import { AlertCircle, Inbox, RefreshCw } from 'lucide-react';
import type { ReactNode } from 'react';

export function LoadingState({
  rows = 5,
  label = 'Loading simulated dataset...',
}: {
  rows?: number;
  label?: string;
}) {
  return (
    <div className="py-6 px-5 space-y-3" role="status" aria-live="polite">
      <p className="text-xs text-[#94A3B8] font-medium">{label}</p>
      <div className="space-y-2.5">
        {Array.from({ length: rows }).map((_, index) => (
          <div
            key={index}
            className="h-9 rounded bg-[#0B1220]/80 border border-[#263449] animate-pulse"
          />
        ))}
      </div>
    </div>
  );
}

interface EmptyStateProps {
  title: string;
  description: string;
  action?: ReactNode;
}

export function EmptyState({ title, description, action }: EmptyStateProps) {
  return (
    <div className="py-12 px-6 text-center flex flex-col items-center justify-center">
      <div className="w-10 h-10 rounded-lg bg-[#0B1220] border border-[#263449] flex items-center justify-center text-[#94A3B8] mb-3">
        <Inbox className="w-5 h-5" aria-hidden="true" />
      </div>
      <h3 className="font-display text-sm font-semibold text-[#E6EDF7]">{title}</h3>
      <p className="text-xs text-[#94A3B8] mt-1 max-w-md leading-relaxed">{description}</p>
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

interface ErrorStateProps {
  title?: string;
  message: string;
  onRetry?: () => void;
}

export function ErrorState({
  title = 'Unable to load module records',
  message,
  onRetry,
}: ErrorStateProps) {
  return (
    <div
      className="py-10 px-6 text-center flex flex-col items-center justify-center"
      role="alert"
    >
      <div className="w-10 h-10 rounded-lg bg-[#EF4444]/10 border border-[#EF4444]/35 flex items-center justify-center text-[#EF4444] mb-3">
        <AlertCircle className="w-5 h-5" aria-hidden="true" />
      </div>
      <h3 className="font-display text-sm font-semibold text-[#E6EDF7]">{title}</h3>
      <p className="text-xs text-[#94A3B8] mt-1 max-w-md leading-relaxed">{message}</p>
      {onRetry && (
        <button
          type="button"
          onClick={onRetry}
          className="mt-4 inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-[#E6EDF7] bg-[#0B1220] hover:bg-[#19263D] border border-[#263449] rounded-md transition-colors cursor-pointer whitespace-nowrap"
        >
          <RefreshCw className="w-3.5 h-3.5 text-[#38BDF8]" aria-hidden="true" />
          <span>Retry Request</span>
        </button>
      )}
    </div>
  );
}
