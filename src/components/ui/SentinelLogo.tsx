interface SentinelLogoProps {
  compact?: boolean;
}

export function SentinelLogo({ compact = false }: SentinelLogoProps) {
  return (
    <div className="flex items-center gap-3 min-w-0">
      <div
        className="w-8 h-8 rounded-md bg-[#0B1220] border border-[#263449] flex items-center justify-center shrink-0"
        aria-hidden="true"
      >
        <svg
          width="18"
          height="18"
          viewBox="0 0 24 24"
          fill="none"
          xmlns="http://www.w3.org/2000/svg"
        >
          <path
            d="M12 2.5L4.5 5.8V11.6C4.5 16.35 7.7 20.68 12 21.9C16.3 20.68 19.5 16.35 19.5 11.6V5.8L12 2.5Z"
            stroke="#06B6D4"
            strokeWidth="1.75"
            strokeLinejoin="round"
          />
          <circle cx="12" cy="11.5" r="2.75" stroke="#38BDF8" strokeWidth="1.5" />
          <path
            d="M12 6.5V8.75M12 14.25V16.5M7 11.5H9.25M14.75 11.5H17"
            stroke="#A78BFA"
            strokeWidth="1.4"
            strokeLinecap="round"
          />
        </svg>
      </div>
      {!compact && (
        <div className="min-w-0 leading-tight">
          <span className="block font-display text-sm font-semibold tracking-tight text-[#E6EDF7] whitespace-nowrap truncate">
            Querytel Sentinel
          </span>
          <span className="block text-[11px] text-[#94A3B8] whitespace-nowrap truncate">
            SOC &amp; Threat Intelligence
          </span>
        </div>
      )}
    </div>
  );
}
