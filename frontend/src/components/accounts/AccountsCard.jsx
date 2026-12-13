import { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link2, Lock, UserPlus, Users } from 'lucide-react';
import GlassCard from '../GlassCard';
import { getSubAccountPermissions } from '../../config/permissions';
import { useAuth } from '../../context/AuthContext';
import { useToast } from '../../context/ToastContext';
import { accountsApi } from '../../services/accountsApi';

const AddAccountPanel = lazy(() => import('./AddAccountPanel'));
const SubAccountsWindow = lazy(() => import('./SubAccountsWindow'));

/**
 * Shared Dashboard ACCOUNTS Card
 * - Mounted once identically in BOTH USER and ADMIN Dashboards via getSubAccountPermissions
 * - Main accounts see "+ ADD ACCOUNT" + "SHOW ALL SUB ACCOUNTS" and live slot meter ("X of 2 used")
 * - Sub accounts see "Linked to <main username>" without nested Add controls
 * - Uses optimistic UI updates with automatic rollback on errors and lazy-loaded drawers/modals
 */
export default function AccountsCard({ profile, initialSummary = null, fillHeight = false }) {
  const { setUser } = useAuth();
  const { showToast } = useToast();
  const perms = useMemo(() => getSubAccountPermissions(profile), [profile]);
  const profileParentUsername = profile?.parentUsername ?? null;
  const mountedRef = useRef(true);
  const [switchingId, setSwitchingId] = useState(null);

  const [summary, setSummary] = useState(() => ({
    accountType: initialSummary?.accountType || perms.accountType,
    parentUsername: initialSummary?.parentUsername || profile?.parentUsername || null,
    maxSubAccounts: initialSummary?.maxSubAccounts || perms.maxSubAccounts,
    slotsUsed: initialSummary?.slotsUsed || 0,
    slotsLabel: initialSummary?.slotsLabel || `0 of ${perms.maxSubAccounts} used`,
    items: initialSummary?.items || [],
  }));
  const [loadingList, setLoadingList] = useState(false);
  const [listLoadedOnce, setListLoadedOnce] = useState(false);
  const [addOpen, setAddOpen] = useState(false);
  const [windowOpen, setWindowOpen] = useState(false);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  // Sync slot metadata returned cleanly from /api/dashboard/summary
  useEffect(() => {
    if (!initialSummary) return;
    Promise.resolve().then(() => {
      if (!mountedRef.current) return;
      setSummary((prev) => ({
        ...prev,
        accountType: initialSummary.accountType || prev.accountType,
        parentUsername: initialSummary.parentUsername ?? prev.parentUsername,
        maxSubAccounts: initialSummary.maxSubAccounts || prev.maxSubAccounts,
        slotsUsed:
          typeof initialSummary.slotsUsed === 'number' ? initialSummary.slotsUsed : prev.slotsUsed,
        slotsLabel: initialSummary.slotsLabel ?? prev.slotsLabel,
      }));
    });
  }, [initialSummary]);

  const fetchSubAccounts = useCallback(async () => {
    setLoadingList(true);
    try {
      const res = await accountsApi.listSubAccounts();
      if (!mountedRef.current) return res;
      setSummary({
        accountType: res.accountType || perms.accountType,
        parentUsername: res.parentUsername ?? profileParentUsername,
        maxSubAccounts: res.maxSubAccounts || perms.maxSubAccounts,
        slotsUsed: res.slotsUsed || 0,
        slotsLabel: res.slotsLabel || `${res.slotsUsed || 0} of ${perms.maxSubAccounts} used`,
        items: Array.isArray(res.items) ? res.items : [],
      });
      setListLoadedOnce(true);
      return res;
    } catch (err) {
      showToast(err.message || 'Could not load linked sub accounts.', 'error');
      return null;
    } finally {
      if (mountedRef.current) setLoadingList(false);
    }
  }, [perms.accountType, perms.maxSubAccounts, profileParentUsername, showToast]);

  const handleOpenWindow = () => {
    setWindowOpen(true);
    if (!listLoadedOnce) {
      void fetchSubAccounts();
    }
  };

  const handleCreateSubAccount = async (payload) => {
    const tempId = `temp-${Date.now()}`;
    const optimisticItem = {
      id: tempId,
      username: payload.username,
      displayName: payload.display_name || '',
      role: payload.role,
      createdAt: new Date().toISOString(),
      lastLoginAt: null,
      status: 'Keystroke not set',
      enrollmentStatus: 'otp_only',
      hasAvatar: false,
      avatarUrl: null,
      _optimistic: true,
    };
    const prevSnapshot = summary;

    // Optimistic update (<100ms instant UI response)
    setSummary((curr) => {
      const nextCount = Math.min(curr.maxSubAccounts, curr.slotsUsed + 1);
      return {
        ...curr,
        slotsUsed: nextCount,
        slotsLabel: `${nextCount} of ${curr.maxSubAccounts} used`,
        items: [...curr.items, optimisticItem],
      };
    });

    try {
      const res = await accountsApi.createSubAccount(payload);
      if (mountedRef.current) {
        setSummary((curr) => ({
          ...curr,
          slotsUsed: res.slotsUsed ?? curr.slotsUsed,
          maxSubAccounts: res.maxSubAccounts ?? curr.maxSubAccounts,
          slotsLabel: res.slotsLabel ?? curr.slotsLabel,
          items: [
            ...curr.items.filter((it) => it.id !== tempId),
            res.account || optimisticItem,
          ],
        }));
        setListLoadedOnce(true);
        showToast(res.message || `Sub account ${payload.username} created.`, 'success');
      }
      return res;
    } catch (err) {
      // Exact rollback on validation, limit, or network error
      if (mountedRef.current) {
        setSummary(prevSnapshot);
        showToast(err.message || 'Could not create sub account.', 'error');
      }
      throw err;
    }
  };

  const handleLoginSubAccount = async (account, slotNumber) => {
    if (switchingId || !account?.id) return;
    setSwitchingId(account.id);
    try {
      const res = await accountsApi.switchSubAccount(account.id);
      if (mountedRef.current) {
        setWindowOpen(false);
      }
      if (res?.user) {
        setUser(res.user);
      }
      showToast(
        res?.message || `Entered Sub Account ${slotNumber} (@${account.username}).`,
        'success'
      );
    } catch (err) {
      showToast(err?.message || 'Unable to log into sub account.', 'error');
    } finally {
      if (mountedRef.current) {
        setSwitchingId(null);
      }
    }
  };

  const handleRemoveSubAccount = async (account, credentials) => {
    const prevSnapshot = summary;
    setSummary((curr) => {
      const nextItems = curr.items.filter((it) => it.id !== account.id);
      const nextCount = Math.max(0, curr.slotsUsed - 1);
      return {
        ...curr,
        slotsUsed: nextCount,
        slotsLabel: `${nextCount} of ${curr.maxSubAccounts} used`,
        items: nextItems,
      };
    });

    try {
      const res = await accountsApi.deleteSubAccount(account.id, credentials);
      if (mountedRef.current) {
        setSummary((curr) => ({
          ...curr,
          slotsUsed: res.slotsUsed ?? curr.slotsUsed,
          slotsLabel: res.slotsLabel ?? curr.slotsLabel,
        }));
        showToast(res.message || `Sub account ${account.username} removed.`, 'success');
      }
      return res;
    } catch (err) {
      if (mountedRef.current) {
        setSummary(prevSnapshot);
        showToast(err.message || 'Could not remove sub account.', 'error');
      }
      throw err;
    }
  };

  const isMain = (summary.accountType || perms.accountType) !== 'sub';
  const slotsUsed = summary.slotsUsed || 0;
  const maxSlots = summary.maxSubAccounts || perms.maxSubAccounts;
  const atLimit = slotsUsed >= maxSlots;
  const fillRatio = maxSlots > 0 ? Math.min(1, slotsUsed / maxSlots) : 0;
  const parentName = summary.parentUsername || profile?.parentUsername || 'Main Account';

  return (
    <>
      <GlassCard
        variant="tile"
        hoverScale={1.015}
        maxTilt={3}
        className={`${fillHeight ? 'flex h-full flex-col justify-between rounded-[20px]' : ''} mfbas-hover-lift p-5 sm:p-6`}
      >
        <div
          className={`flex flex-col gap-4 ${
            fillHeight ? 'h-full justify-between' : 'md:flex-row md:items-center md:justify-between'
          }`}
        >
          <div className="space-y-2.5">
            <div className="flex flex-wrap items-center gap-2">
              <span className="glass-pill inline-flex items-center gap-1.5 px-3 py-1 text-[11px] font-semibold tracking-[0.12em] text-[#B9A7E8] uppercase">
                <Users className="h-3.5 w-3.5" aria-hidden="true" />
                <span>ACCOUNTS</span>
              </span>

              {isMain ? (
                <span className="glass-pill inline-flex items-center gap-2 px-3 py-0.5 text-[11px] font-semibold text-[#DCD3FA]">
                  <span className="inline-flex items-center gap-1" aria-hidden="true">
                    {[0, 1].map((idx) => (
                      <span
                        key={idx}
                        className={`h-2 w-2 rounded-full transition-opacity ${
                          idx < slotsUsed ? 'bg-[#B9A7E8]' : 'bg-white/20'
                        }`}
                      />
                    ))}
                  </span>
                  <span>
                    {slotsUsed} of {maxSlots} used
                  </span>
                </span>
              ) : (
                <span className="glass-pill inline-flex items-center gap-1.5 px-3 py-0.5 text-[11px] font-semibold text-[#DCD3FA]">
                  <Link2 className="h-3.5 w-3.5 text-[#B9A7E8]" aria-hidden="true" />
                  <span>Linked to {parentName}</span>
                </span>
              )}
            </div>

            {isMain ? (
              <>
                <p className="text-sm leading-relaxed text-[#E5DFF5]/80">
                  Create up to {maxSlots} sub accounts with your exact {perms.role} role and sign into them directly or via OTP ZEN.
                </p>
                {/* GPU-only scaleX slot progress bar */}
                <div className="h-1.5 w-full max-w-xs overflow-hidden rounded-full bg-white/10">
                  <div
                    className="h-full origin-left rounded-full transition-transform duration-300 ease-out"
                    style={{
                      backgroundColor: atLimit ? '#D58BA8' : '#B9A7E8',
                      transform: `scaleX(${fillRatio})`,
                    }}
                  />
                </div>
              </>
            ) : (
              <p className="text-sm leading-relaxed text-[#E5DFF5]/80">
                This sub account belongs to <strong>{parentName}</strong>.
              </p>
            )}
          </div>

          {isMain && perms.canAddSubAccount && (
            <div className="flex flex-col gap-2.5 sm:flex-row sm:items-center">
              <div className="flex flex-col gap-1">
                <button
                  type="button"
                  data-cursor="Click"
                  disabled={atLimit}
                  onClick={() => setAddOpen(true)}
                  className="glass-pill inline-flex min-h-[44px] w-full items-center justify-center gap-2 border-[#B9A7E8]/55 bg-[#6B4FBB]/55 px-4 py-2.5 text-xs font-bold tracking-wider text-[#F5F3FA] uppercase transition-transform hover:scale-[1.02] disabled:cursor-not-allowed disabled:opacity-45 sm:w-auto"
                >
                  {atLimit ? (
                    <Lock className="h-3.5 w-3.5 text-[#D58BA8]" aria-hidden="true" />
                  ) : (
                    <UserPlus className="h-4 w-4 text-[#F5F3FA]" aria-hidden="true" />
                  )}
                  <span>+ ADD ACCOUNT</span>
                </button>
                {atLimit && (
                  <span className="text-center text-[11px] font-medium text-[#E8B8C8]">
                    Limit reached ({slotsUsed} of {maxSlots})
                  </span>
                )}
              </div>

              <button
                type="button"
                data-cursor="Click"
                onClick={handleOpenWindow}
                className="glass-pill inline-flex min-h-[44px] w-full items-center justify-center gap-2 px-4 py-2.5 text-xs font-semibold tracking-wider text-[#F5F3FA] uppercase hover:border-[#B9A7E8]/55 sm:w-auto"
              >
                <Users className="h-4 w-4 text-[#B9A7E8]" aria-hidden="true" />
                <span>SHOW ALL SUB ACCOUNTS</span>
                <span className="rounded-full bg-[#6B4FBB]/65 px-2 py-0.5 text-[10px] font-bold">
                  {slotsUsed}
                </span>
              </button>
            </div>
          )}
        </div>
      </GlassCard>

      {addOpen && isMain && perms.canAddSubAccount && (
        <Suspense fallback={null}>
          <AddAccountPanel
            permissions={perms}
            onSubmitCreate={handleCreateSubAccount}
            onClose={() => setAddOpen(false)}
          />
        </Suspense>
      )}

      {windowOpen && isMain && (
        <Suspense fallback={null}>
          <SubAccountsWindow
            items={summary.items}
            loading={loadingList}
            slotsLabel={summary.slotsLabel}
            canAdd={!atLimit && perms.canAddSubAccount}
            canRemove={perms.canRemoveSubAccount}
            switchingId={switchingId}
            onOpenAdd={() => setAddOpen(true)}
            onLoginSubAccount={handleLoginSubAccount}
            onConfirmRemove={handleRemoveSubAccount}
            onClose={() => setWindowOpen(false)}
          />
        </Suspense>
      )}
    </>
  );
}
