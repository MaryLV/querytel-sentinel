import type { ReactNode } from 'react';

interface ContentPanelProps {
  title?: string;
  description?: string;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
  noPadding?: boolean;
}

export function ContentPanel({
  title,
  description,
  actions,
  children,
  className = '',
  noPadding = false,
}: ContentPanelProps) {
  return (
    <section
      className={`bg-[#111C2E] border border-[#263449] rounded-lg overflow-hidden ${className}`}
    >
      {(title || description || actions) && (
        <header className="px-5 py-4 border-b border-[#263449] flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <div className="min-w-0">
            {title && (
              <h2 className="font-display text-sm font-semibold text-[#E6EDF7] tracking-tight">
                {title}
              </h2>
            )}
            {description && (
              <p className="text-xs text-[#94A3B8] mt-0.5 leading-relaxed">{description}</p>
            )}
          </div>
          {actions && <div className="flex items-center gap-2 shrink-0">{actions}</div>}
        </header>
      )}
      <div className={noPadding ? '' : 'p-5'}>{children}</div>
    </section>
  );
}
