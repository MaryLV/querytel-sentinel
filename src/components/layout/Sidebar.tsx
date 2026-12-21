import { ChevronLeft, ChevronRight, X } from 'lucide-react';
import { SENTINEL_MODULES, type NavigationModule } from '../../config/navigation';
import type { ModuleId } from '../../shared/types/security';
import { SentinelLogo } from '../ui/SentinelLogo';

interface SidebarProps {
  activeModule: ModuleId;
  onSelectModule: (id: ModuleId) => void;
  collapsed: boolean;
  onToggleCollapse: () => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

const SECTION_TITLES: Record<NavigationModule['section'], string> = {
  operations: 'Core Operations',
  intelligence: 'Intelligence & Sandbox',
  governance: 'Governance',
};

const SECTION_ORDER: NavigationModule['section'][] = [
  'operations',
  'intelligence',
  'governance',
];

export function Sidebar({
  activeModule,
  onSelectModule,
  collapsed,
  onToggleCollapse,
  mobileOpen,
  onCloseMobile,
}: SidebarProps) {
  const handleNavigate = (id: ModuleId) => {
    onSelectModule(id);
    onCloseMobile();
  };

  const renderNavContent = (isCompact: boolean) => (
    <div className="flex flex-col h-full bg-[#111C2E] border-r border-[#263449] select-none">
      {/* Brand header */}
      <div
        className={`h-16 px-4 flex items-center border-b border-[#263449] ${
          isCompact ? 'justify-center' : 'justify-between'
        }`}
      >
        <a
          href="#dashboard"
          onClick={(event) => {
            event.preventDefault();
            handleNavigate('dashboard');
          }}
          className="focus:outline-none focus-visible:ring-2 focus-visible:ring-[#38BDF8] rounded-md"
          title="Querytel Sentinel"
        >
          <SentinelLogo compact={isCompact} />
        </a>
        {mobileOpen && (
          <button
            type="button"
            onClick={onCloseMobile}
            className="lg:hidden p-1.5 rounded-md text-[#94A3B8] hover:text-[#E6EDF7] hover:bg-[#19263D] transition-colors cursor-pointer"
            aria-label="Close navigation menu"
          >
            <X className="w-4 h-4" />
          </button>
        )}
      </div>

      {/* Navigation modules */}
      <nav
        aria-label="Primary SOC Modules"
        className="flex-1 overflow-y-auto py-4 px-3 space-y-5"
      >
        {SECTION_ORDER.map((sectionKey) => {
          const items = SENTINEL_MODULES.filter((item) => item.section === sectionKey);
          return (
            <div key={sectionKey}>
              {!isCompact && (
                <div className="px-2.5 mb-2 text-[11px] font-medium text-[#94A3B8] tracking-wide">
                  {SECTION_TITLES[sectionKey]}
                </div>
              )}
              <ul className="space-y-1">
                {items.map((item) => {
                  const Icon = item.icon;
                  const isActive = activeModule === item.id;
                  return (
                    <li key={item.id}>
                      <a
                        href={item.path}
                        onClick={(event) => {
                          event.preventDefault();
                          handleNavigate(item.id);
                        }}
                        aria-current={isActive ? 'page' : undefined}
                        title={isCompact ? item.label : undefined}
                        className={`group flex items-center gap-3 px-2.5 py-2.5 rounded-md text-sm font-medium transition-colors duration-150 focus:outline-none focus-visible:ring-2 focus-visible:ring-[#38BDF8] ${
                          isCompact ? 'justify-center' : ''
                        } ${
                          isActive
                            ? 'bg-[#38BDF8]/12 text-[#38BDF8] border border-[#38BDF8]/30'
                            : 'text-[#E6EDF7]/85 hover:text-[#E6EDF7] hover:bg-[#19263D] border border-transparent'
                        }`}
                      >
                        <Icon
                          className={`w-4 h-4 shrink-0 ${
                            isActive
                              ? 'text-[#38BDF8]'
                              : 'text-[#94A3B8] group-hover:text-[#E6EDF7]'
                          }`}
                          aria-hidden="true"
                        />
                        {!isCompact && (
                          <span className="truncate whitespace-nowrap">{item.shortLabel}</span>
                        )}
                      </a>
                    </li>
                  );
                })}
              </ul>
            </div>
          );
        })}
      </nav>

      {/* Sidebar footer: dataset provenance note & collapse toggle */}
      <div className="p-3 border-t border-[#263449] space-y-2">
        {!isCompact && (
          <div className="px-2.5 py-2 rounded-md bg-[#0B1220] border border-[#263449]">
            <p className="font-mono text-[11px] font-medium text-[#06B6D4]">SIMULATED DATA MODE</p>
            <p className="text-[11px] text-[#94A3B8] mt-0.5 leading-snug">
              Not connected to live infrastructure. Mutations require analyst sign-in.
            </p>
          </div>
        )}
        <button
          type="button"
          onClick={onToggleCollapse}
          className={`hidden lg:flex w-full items-center gap-2 px-2.5 py-2 rounded-md text-xs font-medium text-[#94A3B8] hover:text-[#E6EDF7] hover:bg-[#19263D] transition-colors cursor-pointer ${
            isCompact ? 'justify-center' : 'justify-between'
          }`}
          aria-label={isCompact ? 'Expand sidebar' : 'Collapse sidebar'}
        >
          {!isCompact && <span className="whitespace-nowrap">Collapse Sidebar</span>}
          {isCompact ? (
            <ChevronRight className="w-4 h-4 shrink-0" />
          ) : (
            <ChevronLeft className="w-4 h-4 shrink-0" />
          )}
        </button>
      </div>
    </div>
  );

  return (
    <>
      {/* Desktop persistent sidebar */}
      <aside
        className={`hidden lg:block shrink-0 transition-[width] duration-200 ease-out ${
          collapsed ? 'w-[72px]' : 'w-[264px]'
        }`}
      >
        <div className="sticky top-0 h-screen">{renderNavContent(collapsed)}</div>
      </aside>

      {/* Tablet / Mobile slide-over drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-black/65 backdrop-blur-[1px]"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <aside className="relative z-10 w-[272px] max-w-[85vw] h-full shadow-2xl">
            {renderNavContent(false)}
          </aside>
        </div>
      )}
    </>
  );
}
