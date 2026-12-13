import { memo, useState, useSyncExternalStore } from 'react';
import { Activity, FolderLock, Shield, ShieldCheck } from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import { getRiskPermissions, getVaultPermissions } from '../../config/permissions';
import { getRiskBandMeta } from '../../config/rules';
import { getRiskSnapshot, subscribeRisk } from '../../utils/riskStore';

/**
 * Animated Interactive Triangle Security Hub
 * - Placed on the right side of ProfileHero (identically shared across USER, ADMIN, Main & Sub accounts)
 * - Vertices:
 *     TOP          -> FILE VAULT (/auth/dashboard/vault)
 *     BOTTOM-LEFT  -> ABAC POLICY ENGINE (/auth/dashboard/abac)
 *     BOTTOM-RIGHT -> RISK ANALYSIS ENGINE (/auth/dashboard/risk)
 * - GPU-only transforms/opacity + SVG beam animation; zero extra backdrop-filter layers
 */
const VaultNavStack = memo(function VaultNavStack({ profile }) {
  const navigate = useNavigate();
  const vaultPerms = getVaultPermissions(profile);
  const riskPerms = getRiskPermissions(profile);
  const risk = useSyncExternalStore(subscribeRisk, getRiskSnapshot, getRiskSnapshot);
  const [hoveredVertex, setHoveredVertex] = useState(null);

  if (
    !vaultPerms.canAccessVault &&
    !vaultPerms.canAccessAbacEngine &&
    !riskPerms.canAccessRiskDashboard
  ) {
    return null;
  }

  const bandMeta = getRiskBandMeta(risk.scoreInt);
  const topActive = hoveredVertex === 'vault';
  const leftActive = hoveredVertex === 'abac';
  const rightActive = hoveredVertex === 'risk';

  return (
    <nav
      aria-label="Security Modules Triangle Hub"
      className="relative mx-auto w-full max-w-[390px] rounded-2xl border border-[#B9A7E8]/22 bg-[#120C22]/65 p-3.5 sm:p-4"
    >
      {/* Subtle heading row */}
      <div className="mb-2 flex items-center justify-between px-1 text-[10px] font-semibold tracking-[0.14em] text-[#B9A7E8]/85 uppercase">
        <span>Security Triangle Hub</span>
        <span className="text-[#DCD3FA]/70">Click Node to Open</span>
      </div>

      {/* Triangle Coordinate Stage */}
      <div className="relative flex min-h-[228px] flex-col items-center justify-between gap-4 py-1 sm:min-h-[240px]">
        {/* Background Animated SVG Triangular Lattice + Flowing Energy Beam */}
        <svg
          viewBox="0 0 360 220"
          preserveAspectRatio="none"
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 h-full w-full"
        >
          <defs>
            <linearGradient id="mfbasHubBeamGrad" x1="0%" y1="0%" x2="100%" y2="100%">
              <stop offset="0%" stopColor="#F5F3FA" stopOpacity="0.9" />
              <stop offset="50%" stopColor="#B9A7E8" stopOpacity="0.85" />
              <stop offset="100%" stopColor="#6B4FBB" stopOpacity="0.65" />
            </linearGradient>
          </defs>

          {/* Base Triangle Glass Perimeter */}
          <polygon
            points="180,38 78,176 282,176"
            fill="rgba(42, 27, 78, 0.22)"
            stroke="rgba(185, 167, 232, 0.28)"
            strokeWidth="1.5"
            strokeLinejoin="round"
          />

          {/* Animated Travelling Beam */}
          <polygon
            points="180,38 78,176 282,176"
            fill="none"
            stroke="url(#mfbasHubBeamGrad)"
            strokeWidth="2.2"
            strokeLinejoin="round"
            className="mfbas-tri-beam"
          />

          {/* Inner Radial Spokes from Centroid (180, 128) to each vertex */}
          <line
            x1="180"
            y1="128"
            x2="180"
            y2="38"
            stroke={topActive ? '#F5F3FA' : 'rgba(185, 167, 232, 0.34)'}
            strokeWidth={topActive ? '2.2' : '1.25'}
            strokeDasharray="4 4"
            className="transition-all duration-200"
          />
          <line
            x1="180"
            y1="128"
            x2="78"
            y2="176"
            stroke={leftActive ? '#F5F3FA' : 'rgba(185, 167, 232, 0.34)'}
            strokeWidth={leftActive ? '2.2' : '1.25'}
            strokeDasharray="4 4"
            className="transition-all duration-200"
          />
          <line
            x1="180"
            y1="128"
            x2="282"
            y2="176"
            stroke={rightActive ? bandMeta.bar : 'rgba(185, 167, 232, 0.34)'}
            strokeWidth={rightActive ? '2.2' : '1.25'}
            strokeDasharray="4 4"
            className="transition-all duration-200"
          />

          {/* Interactive Edge Highlights when a vertex is hovered/focused */}
          <line
            x1="180"
            y1="38"
            x2="78"
            y2="176"
            stroke="#DCD3FA"
            strokeWidth="2"
            style={{ opacity: topActive || leftActive ? 0.72 : 0 }}
            className="transition-opacity duration-200"
          />
          <line
            x1="180"
            y1="38"
            x2="282"
            y2="176"
            stroke="#DCD3FA"
            strokeWidth="2"
            style={{ opacity: topActive || rightActive ? 0.72 : 0 }}
            className="transition-opacity duration-200"
          />
          <line
            x1="78"
            y1="176"
            x2="282"
            y2="176"
            stroke="#DCD3FA"
            strokeWidth="2"
            style={{ opacity: leftActive || rightActive ? 0.72 : 0 }}
            className="transition-opacity duration-200"
          />
        </svg>

        {/* Center Rotating Orbital Core */}
        <div
          aria-hidden="true"
          className="pointer-events-none absolute top-[57%] left-1/2 -translate-x-1/2 -translate-y-1/2"
        >
          <div className="mfbas-tri-core-spin flex h-12 w-12 items-center justify-center rounded-full border border-[#B9A7E8]/35 bg-[#1B1233]/85 shadow-[0_0_20px_rgba(107,79,187,0.35)]">
            <Shield className="h-4 w-4 text-[#DCD3FA]" />
          </div>
        </div>

        {/* TOP VERTEX: FILE VAULT */}
        <div className="relative z-10 flex w-full justify-center">
          <button
            type="button"
            data-cursor="Click"
            onClick={() => navigate('/auth/dashboard/vault')}
            onMouseEnter={() => setHoveredVertex('vault')}
            onMouseLeave={() => setHoveredVertex(null)}
            onFocus={() => setHoveredVertex('vault')}
            onBlur={() => setHoveredVertex(null)}
            style={{ animationDelay: '0s' }}
            className="mfbas-tri-float mfbas-tri-node glass-tile group flex min-h-[54px] w-[184px] items-center gap-2.5 rounded-2xl border border-[#B9A7E8]/40 bg-gradient-to-br from-[#6B4FBB]/35 to-[#1D1338]/92 px-3 py-2 text-left shadow-[0_8px_20px_rgba(7,5,13,0.45)] hover:border-[#F5F3FA]/65"
          >
            <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-xl border border-[#B9A7E8]/40 bg-[#2A1B4E]/90 text-[#DCD3FA] transition-transform duration-200 group-hover:scale-105">
              <FolderLock className="h-4 w-4" aria-hidden="true" />
            </span>
            <div className="min-w-0">
              <div className="truncate font-heading text-[11px] font-bold tracking-[0.12em] text-[#F5F3FA] uppercase">
                FILE VAULT
              </div>
              <p className="truncate text-[10px] text-[#DCD3FA]/75">Private Storage</p>
            </div>
          </button>
        </div>

        {/* BOTTOM VERTICES ROW: LEFT (ABAC POLICY ENGINE) & RIGHT (RISK ANALYSIS ENGINE) */}
        <div className="relative z-10 grid w-full grid-cols-2 items-end gap-2.5 sm:gap-3">
          {/* BOTTOM-LEFT VERTEX: ABAC POLICY ENGINE */}
          <button
            type="button"
            data-cursor="Click"
            onClick={() => navigate('/auth/dashboard/abac')}
            onMouseEnter={() => setHoveredVertex('abac')}
            onMouseLeave={() => setHoveredVertex(null)}
            onFocus={() => setHoveredVertex('abac')}
            onBlur={() => setHoveredVertex(null)}
            style={{ animationDelay: '1.4s' }}
            className="mfbas-tri-float mfbas-tri-node glass-tile group flex min-h-[58px] w-full items-center gap-2 rounded-2xl border border-[#B9A7E8]/38 bg-gradient-to-br from-[#2A1B4E]/88 to-[#130D24]/94 px-2.5 py-2 text-left shadow-[0_8px_20px_rgba(7,5,13,0.45)] hover:border-[#F5F3FA]/65 sm:px-3"
          >
            <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-xl border border-[#B9A7E8]/40 bg-[#6B4FBB]/40 text-[#F5F3FA] transition-transform duration-200 group-hover:scale-105">
              <ShieldCheck className="h-4 w-4" aria-hidden="true" />
            </span>
            <div className="min-w-0">
              <div className="truncate font-heading text-[10px] font-bold tracking-[0.1em] text-[#F5F3FA] uppercase sm:text-[11px]">
                ABAC POLICY
              </div>
              <p className="truncate text-[10px] text-[#B9A7E8]/80">6-Policy Gate</p>
            </div>
          </button>

          {/* BOTTOM-RIGHT VERTEX: RISK ANALYSIS ENGINE */}
          <button
            type="button"
            data-cursor="Click"
            onClick={() => navigate('/auth/dashboard/risk')}
            onMouseEnter={() => setHoveredVertex('risk')}
            onMouseLeave={() => setHoveredVertex(null)}
            onFocus={() => setHoveredVertex('risk')}
            onBlur={() => setHoveredVertex(null)}
            style={{ animationDelay: '2.8s' }}
            className={`mfbas-tri-float mfbas-tri-node glass-tile group flex min-h-[58px] w-full items-center gap-2 rounded-2xl border bg-gradient-to-br from-[#2A1B4E]/85 to-[#120B22]/94 px-2.5 py-2 text-left shadow-[0_8px_20px_rgba(7,5,13,0.45)] hover:border-[#F5F3FA]/65 sm:px-3 ${bandMeta.border}`}
          >
            <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-xl border border-[#B9A7E8]/40 bg-[#2A1B4E]/90 text-[#DCD3FA] transition-transform duration-200 group-hover:scale-105">
              <Activity className="h-4 w-4" aria-hidden="true" />
            </span>
            <div className="min-w-0">
              <div className="truncate font-heading text-[10px] font-bold tracking-[0.1em] text-[#F5F3FA] uppercase sm:text-[11px]">
                RISK ENGINE
              </div>
              <p className={`truncate text-[10px] font-semibold ${bandMeta.text}`}>
                {risk.initialized ? `${risk.scoreInt}/100 · ${bandMeta.label}` : '3D & Ledger'}
              </p>
            </div>
          </button>
        </div>
      </div>
    </nav>
  );
});

export default VaultNavStack;
