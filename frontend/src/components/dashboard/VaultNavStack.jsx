import { ArrowRight, FolderLock, ShieldCheck } from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import { getVaultPermissions } from '../../config/permissions';

/**
 * Vertically Stacked Profile-Area Navigation Entries
 * - Mounted identically in BOTH USER and ADMIN Dashboards via ProfileHero
 * - Opens lazy-loaded full-width views (/auth/dashboard/vault & /auth/dashboard/abac)
 */
export default function VaultNavStack({ profile }) {
  const navigate = useNavigate();
  const perms = getVaultPermissions(profile);

  if (!perms.canAccessVault && !perms.canAccessAbacEngine) return null;

  return (
    <div
      aria-label="Security Modules"
      className="mt-4 flex flex-col gap-2.5 border-t border-[#F5F3FA]/10 pt-4"
    >
      <button
        type="button"
        onClick={() => navigate('/auth/dashboard/vault')}
        className="glass-tile mfbas-hover-lift flex min-h-[48px] w-full items-center justify-between gap-3 rounded-xl border border-[#B9A7E8]/28 bg-[#6B4FBB]/14 px-4 py-2.5 text-left transition-colors hover:border-[#B9A7E8]/55 hover:bg-[#6B4FBB]/24"
      >
        <div className="flex min-w-0 items-center gap-3">
          <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-[#B9A7E8]/35 bg-[#2A1B4E]/80 text-[#B9A7E8]">
            <FolderLock className="h-4 w-4" aria-hidden="true" />
          </span>
          <div className="min-w-0">
            <div className="font-heading text-xs font-semibold tracking-[0.14em] text-[#F5F3FA] uppercase">
              FILE VAULT
            </div>
            <p className="truncate text-[11px] text-[#F5F3FA]/65">
              Encrypted private storage &middot; safe preview, 60s signed download
            </p>
          </div>
        </div>
        <ArrowRight className="h-4 w-4 shrink-0 text-[#B9A7E8]" aria-hidden="true" />
      </button>

      <button
        type="button"
        onClick={() => navigate('/auth/dashboard/abac')}
        className="glass-tile mfbas-hover-lift flex min-h-[48px] w-full items-center justify-between gap-3 rounded-xl border border-[#B9A7E8]/28 bg-[#2A1B4E]/55 px-4 py-2.5 text-left transition-colors hover:border-[#B9A7E8]/55 hover:bg-[#2A1B4E]/80"
      >
        <div className="flex min-w-0 items-center gap-3">
          <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-[#B9A7E8]/35 bg-[#6B4FBB]/35 text-[#F5F3FA]">
            <ShieldCheck className="h-4 w-4" aria-hidden="true" />
          </span>
          <div className="min-w-0">
            <div className="font-heading text-xs font-semibold tracking-[0.14em] text-[#F5F3FA] uppercase">
              ABAC POLICY ENGINE
            </div>
            <p className="truncate text-[11px] text-[#F5F3FA]/65">
              6-policy staging inspection, ClamAV malware scan &amp; live risk gate
            </p>
          </div>
        </div>
        <ArrowRight className="h-4 w-4 shrink-0 text-[#B9A7E8]" aria-hidden="true" />
      </button>
    </div>
  );
}
