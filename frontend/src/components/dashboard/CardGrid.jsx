import { memo } from 'react';
import { RotateCcw } from 'lucide-react';
import { ENROLL_SAMPLES } from '../../config/rules';
import KeystrokePhraseBox from '../KeystrokePhraseBox';
import AccountsCard from '../accounts/AccountsCard';

/**
 * Row 5: Equal-Height 2-Column Action Grid
 * - Left: Shared ACCOUNTS panel (main accounts only; slot meter + buttons)
 * - Right: Reset / Add Keystroke Analysis card (desktop/laptop 3-round re-enrollment)
 */
const CardGrid = memo(function CardGrid({
  profile,
  accountsSummary,
  isSubAccount = false,
  isOtpOnlyAccount = false,
  supportsKeystroke = true,
  showResetBox = false,
  onToggleResetBox,
  onDesktopNotice,
  resetPassword,
  onResetPasswordChange,
  resetSamples = [],
  resetRound = 1,
  isFinalResetRound = true,
  resetPhraseReady = false,
  resetSubmitting = false,
  resetKeystroke,
  onResetKeystrokeSubmit,
}) {
  return (
    <section
      data-dash-section
      className={`grid grid-cols-1 items-stretch gap-4 md:gap-6 ${
        isSubAccount ? '' : 'lg:grid-cols-2'
      }`}
    >
      {/* Left: ACCOUNTS Card (Main accounts only; gap collapses cleanly if absent) */}
      {!isSubAccount && (
        <div className="h-full">
          <AccountsCard profile={profile} initialSummary={accountsSummary} fillHeight />
        </div>
      )}

      {/* Right: Reset Keystroke Analysis */}
      <article className="glass-tile mfbas-hover-lift flex h-full flex-col justify-between gap-4 rounded-[20px] p-5 sm:p-6">
        <div className="space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="font-heading text-lg font-bold text-[#F5F3FA]">
              {isOtpOnlyAccount ? 'Add Keystroke Profile' : 'Reset Keystroke Analysis'}
            </h2>
            <span className="glass-pill px-2.5 py-0.5 text-[11px] font-medium text-[#B9A7E8]">
              {supportsKeystroke ? '3-Round Enrollment' : 'Desktop & Laptop Only'}
            </span>
          </div>

          <p className="text-sm leading-relaxed text-[#E5DFF5]/80">
            {isOtpOnlyAccount
              ? 'Enroll 3 typing rounds on a desktop or laptop to unlock Keystroke Analysis and lock your 5-WPM band.'
              : 'Your enrolled speed and band stay locked after login. Re-enroll 3 fresh rounds after password confirmation to recompute your band.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
          <button
            type="button"
            data-cursor="Click"
            disabled={!supportsKeystroke}
            onClick={() => {
              if (!supportsKeystroke) {
                onDesktopNotice?.();
                return;
              }
              onToggleResetBox?.();
            }}
            className="glass-pill inline-flex min-h-[44px] items-center gap-2 border-[#B9A7E8]/50 bg-[#6B4FBB]/45 px-5 py-2.5 text-xs font-bold tracking-wider text-[#F5F3FA] uppercase hover:bg-[#6B4FBB]/65 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <RotateCcw className="h-4 w-4 text-[#DCD3FA]" aria-hidden="true" />
            <span>
              {showResetBox
                ? 'Cancel'
                : isOtpOnlyAccount
                  ? 'ADD KEYSTROKE PROFILE'
                  : 'RESET KEYSTROKE ANALYSIS'}
            </span>
          </button>

          {!supportsKeystroke && (
            <span className="text-xs text-[#B9A7E8]/80">Available on desktop and laptop</span>
          )}
        </div>

        {supportsKeystroke && showResetBox && (
          <form
            onSubmit={onResetKeystrokeSubmit}
            className="mt-2 space-y-4 border-t border-white/10 pt-4"
          >
            <div>
              <label
                htmlFor="reset-ks-password"
                className="mb-1.5 block text-xs font-medium text-[#B9A7E8]"
              >
                Confirm Current Password
              </label>
              <input
                id="reset-ks-password"
                type="password"
                required
                value={resetPassword}
                onChange={(e) => onResetPasswordChange(e.target.value)}
                placeholder="Enter current password"
                className="min-h-[44px] w-full max-w-sm rounded-xl border border-white/15 bg-[#07050D]/70 px-3.5 py-2.5 text-sm text-[#F5F3FA] focus:border-[#B9A7E8]/60 focus:outline-none"
              />
            </div>

            {ENROLL_SAMPLES > 1 && (
              <div className="flex flex-wrap items-center gap-2 text-xs">
                {Array.from({ length: ENROLL_SAMPLES }, (_, idx) => {
                  const done = idx < resetSamples.length;
                  return (
                    <span
                      key={idx}
                      className={`glass-pill inline-flex items-center gap-1 px-2.5 py-0.5 text-[11px] font-semibold ${
                        done
                          ? 'border-[#B9A7E8]/60 bg-[#6B4FBB]/45 text-[#F5F3FA]'
                          : 'text-[#B9A7E8]/65'
                      }`}
                    >
                      {done
                        ? `Round ${idx + 1} (${resetSamples[idx].wpm} WPM)`
                        : `Round ${idx + 1}`}
                    </span>
                  );
                })}
              </div>
            )}

            <KeystrokePhraseBox
              idPrefix="dashboard-reset"
              title="Complete 3 rounds to recompute your enrolled WPM and band:"
              roundLabel={ENROLL_SAMPLES > 1 ? `Round ${resetRound} of ${ENROLL_SAMPLES}` : ''}
              showEstimate={ENROLL_SAMPLES > 1}
              keystroke={resetKeystroke}
              disabled={resetSubmitting}
            />

            <button
              type="submit"
              disabled={!resetPhraseReady || resetSubmitting}
              className="glass-pill min-h-[44px] border-[#B9A7E8]/50 bg-[#6B4FBB]/55 px-6 py-2.5 font-heading text-xs font-semibold tracking-wider text-[#F5F3FA] uppercase disabled:opacity-45"
            >
              {resetSubmitting
                ? 'Updating Template...'
                : isFinalResetRound
                  ? 'Confirm & Recompute Band'
                  : `Capture Round ${resetRound} of ${ENROLL_SAMPLES}`}
            </button>
          </form>
        )}
      </article>
    </section>
  );
});

export default CardGrid;
