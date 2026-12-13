import { memo } from 'react';
import { ShieldAlert, Trash2 } from 'lucide-react';
import { SUB_ACCOUNT_CASCADE_ON_MAIN_DELETE } from '../../config/rules';

/**
 * Row 7: Full-Width Calm Danger Zone (No glow, extra top separation + hairline divider, muted rose frame)
 */
const DangerZone = memo(function DangerZone({ isSubAccount = false, onOpenDelete }) {
  return (
    <div data-dash-section className="mt-4 border-t border-white/10 pt-6">
      <section aria-labelledby="danger-zone-title" className="mfbas-danger-zone p-5 sm:p-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="max-w-2xl space-y-1">
            <h2
              id="danger-zone-title"
              className="flex items-center gap-2 font-heading text-lg font-bold text-[#F5F3FA]"
            >
              <ShieldAlert className="h-5 w-5 text-[#E8B8C8]" aria-hidden="true" />
              <span>Danger Zone</span>
            </h2>
            <p className="text-sm leading-relaxed text-[#E8B8C8]/85">
              {isSubAccount
                ? 'Permanently deletes this sub account, profile updates, uploaded photo, switch history, and Supabase Auth user.'
                : `Permanently deletes your keystroke template, backup recovery email, audit logs, password resets, profile,${
                    SUB_ACCOUNT_CASCADE_ON_MAIN_DELETE ? ' linked sub accounts,' : ''
                  } and Supabase Auth user.`}
            </p>
          </div>

          <button
            type="button"
            data-cursor="Click"
            onClick={onOpenDelete}
            className="glass-pill inline-flex min-h-[44px] items-center gap-2 border-[#C4738E]/55 bg-[#4A2034]/70 px-5 py-2.5 text-xs font-bold tracking-wider text-[#F5F3FA] uppercase hover:border-[#E8B8C8]/75"
          >
            <Trash2 className="h-4 w-4 text-[#E8B8C8]" aria-hidden="true" />
            <span>DELETE ACCOUNT</span>
          </button>
        </div>
      </section>
    </div>
  );
});

export default DangerZone;
