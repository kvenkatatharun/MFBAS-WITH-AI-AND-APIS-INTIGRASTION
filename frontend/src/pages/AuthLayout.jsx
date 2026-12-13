import { Suspense, lazy, useCallback, useState } from 'react';
import { Link, NavLink, useLocation, useNavigate } from 'react-router-dom';
import { ArrowLeft, LayoutDashboard, Lock, LogIn, Shield, UserPlus } from 'lucide-react';
import AuthTransition from '../components/AuthTransition';
import { WebGLFallbackBackground } from '../components/CanvasErrorBoundary';
import DeviceNotice from '../components/DeviceNotice';
import RiskStatusBlock from '../components/RiskStatusBlock';
import UserAvatar from '../components/UserAvatar'; // Sidebar avatar badge (email-free UI)
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import useIsMobile from '../hooks/useIsMobile';
import useMouse from '../hooks/useMouse';

const AuthScene3D = lazy(() => import('../components/AuthScene3D'));

/**
 * Auth Area Layout (/auth/*)
 * - Desktop: Left Glass Sidebar (Register, Login, Dashboard)
 * - Mobile: Bottom Glass Tab Bar
 * - Calm single-canvas 3D scene behind all auth panels
 */
export default function AuthLayout() {
  const { isAuthenticated, user, avatarUrl } = useAuth(); // Cached signed avatar URL for sidebar badge
  const { showToast } = useToast();
  const navigate = useNavigate();
  const location = useLocation();
  const { isTouch, prefersReducedMotion } = useIsMobile();
  const mouseRef = useMouse({ disabled: isTouch || prefersReducedMotion });
  const [sceneDrift, setSceneDrift] = useState(0);
  // Unmount R3F Canvas on /auth/dashboard and give Dashboard the centered top-bar shell cleanly
  const isDashboardRoute = location.pathname.includes('/dashboard');
  const showAuthCanvas = !isDashboardRoute;

  const activeNavIndex = location.pathname.includes('/dashboard')
    ? 2
    : location.pathname.includes('/login') || location.pathname.includes('/forgot-password')
      ? 1
      : 0;

  const handleRouteTransition = useCallback(() => {
    setSceneDrift((n) => n + 1);
  }, []);

  const handleDashboardClick = (event) => {
    if (!isAuthenticated) {
      event.preventDefault();
      showToast('Login and pass MFBAS verification to unlock', 'info');
      return;
    }
    navigate('/auth/dashboard');
  };

  const navLinkClass = ({ isActive }) =>
    `group relative z-10 flex h-11 items-center gap-2.5 rounded-xl px-3.5 text-xs font-semibold tracking-wide transition-colors sm:text-sm ${
      isActive ? 'text-[#F5F3FA]' : 'text-[#B9A7E8]/80 hover:text-[#F5F3FA]'
    }`;

  return (
    <div className="relative min-h-screen bg-[#07050D] text-[#F5F3FA]">
      {showAuthCanvas ? (
        <Suspense fallback={<WebGLFallbackBackground />}>
          <AuthScene3D mouseRef={mouseRef} transitionImpulse={sceneDrift} />
        </Suspense>
      ) : (
        <WebGLFallbackBackground />
      )}

      <div
        className={`relative z-10 mx-auto flex min-h-screen flex-col gap-6 px-3 pt-4 pb-24 sm:px-6 ${
          isDashboardRoute
            ? 'max-w-[1240px] md:py-4'
            : 'max-w-[1240px] md:flex-row md:items-start md:py-10'
        }`}
      >
        {/* Desktop Left Glass Sidebar (Register & Login views only; Dashboard uses TopBar + DashboardShell) */}
        {!isDashboardRoute && (
          <aside
            aria-label="Authentication navigation"
            className="glass glass-strong hidden w-64 shrink-0 flex-col justify-between p-5 md:sticky md:top-10 md:flex"
          >
          <div>
            <Link
              to="/"
              data-cursor="Click"
              className="mb-6 inline-flex items-center gap-2 text-xs font-medium text-[#B9A7E8] hover:text-[#F5F3FA]"
            >
              <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Back to MFBAS</span>
            </Link>

            <div className="mb-6 flex items-center gap-2.5">
              <span className="glass-pill flex h-9 w-9 items-center justify-center rounded-full">
                <Shield className="h-4 w-4 text-[#B9A7E8]" aria-hidden="true" />
              </span>
              <div>
                <div className="font-heading text-sm font-bold tracking-[0.14em] text-[#F5F3FA]">
                  MFBAS AUTH
                </div>
                <div className="text-[11px] text-[#B9A7E8]/75">
                  Biometric + API Security
                </div>
              </div>
            </div>

            <nav className="relative flex flex-col gap-2">
              {/* Sliding glass active highlight pill (pure GPU translate3d) */}
              <div
                aria-hidden="true"
                className="pointer-events-none absolute top-0 right-0 left-0 h-11 rounded-xl border border-[#B9A7E8]/55 bg-gradient-to-br from-[#6B4FBB]/45 to-[#2A1B4E]/75 shadow-[0_6px_18px_rgba(107,79,187,0.28)] transition-transform duration-300 ease-[cubic-bezier(0.16,1,0.3,1)]"
                style={{
                  transform: `translate3d(0, ${activeNavIndex * 52}px, 0)`,
                }}
              />

              <NavLink to="/auth/register" data-cursor="Click" className={navLinkClass}>
                <UserPlus
                  className="h-4 w-4 transition-transform duration-150 group-hover:-translate-y-0.5"
                  aria-hidden="true"
                />
                <span>Register</span>
              </NavLink>

              <NavLink to="/auth/login" data-cursor="Click" className={navLinkClass}>
                <LogIn
                  className="h-4 w-4 transition-transform duration-150 group-hover:-translate-y-0.5"
                  aria-hidden="true"
                />
                <span>Login</span>
              </NavLink>

              <NavLink
                to="/auth/dashboard"
                data-cursor="Click"
                onClick={handleDashboardClick}
                className={navLinkClass}
              >
                {isAuthenticated ? (
                  <LayoutDashboard
                    className="h-4 w-4 transition-transform duration-150 group-hover:-translate-y-0.5"
                    aria-hidden="true"
                  />
                ) : (
                  <Lock
                    className="h-4 w-4 text-[#C4738E] transition-transform duration-150 group-hover:-translate-y-0.5"
                    aria-hidden="true"
                  />
                )}
                <span>Dashboard</span>
                {!isAuthenticated && (
                  <span className="ml-auto text-[10px] tracking-wider text-[#B9A7E8]/60 uppercase">
                    Locked
                  </span>
                )}
              </NavLink>
            </nav>
          </div>

          <div className="mt-8 border-t border-white/10 pt-4 text-[11px] text-[#B9A7E8]/75">
            {isAuthenticated ? (
              <div className="flex items-center gap-2.5">
                <UserAvatar src={avatarUrl} username={user?.username} size="sm" />
                <div className="min-w-0">
                  <div className="truncate">
                    Signed in as{' '}
                    <strong className="text-[#F5F3FA]">
                      {user?.displayName || user?.username}
                    </strong>
                  </div>
                  {user?.displayName && (
                    <div className="truncate text-[10px] text-[#B9A7E8]/75">@{user.username}</div>
                  )}
                </div>
              </div>
            ) : (
              <span>Session locked until Keystroke or OTP ZEN passes.</span>
            )}
          </div>

          <RiskStatusBlock variant="sidebar" isAuthenticated={isAuthenticated} />
          <DeviceNotice variant="sidebar" />
        </aside>
        )}

        {/* Mobile Top Back Link (Register/Login only; Dashboard uses its compact sticky TopBar) */}
        {!isDashboardRoute && (
          <div className="flex items-center justify-between md:hidden">
            <Link
              to="/"
              className="glass-pill inline-flex items-center gap-2 px-3.5 py-1.5 text-xs font-medium text-[#F5F3FA]"
            >
              <ArrowLeft className="h-3.5 w-3.5 text-[#B9A7E8]" aria-hidden="true" />
              <span>MFBAS Home</span>
            </Link>
            <span className="font-heading text-xs font-bold tracking-[0.16em] text-[#B9A7E8]">
              MFBAS AUTH
            </span>
          </div>
        )}

        {/* Active Auth Page Outlet (direction-aware 3D slide & crossfade) */}
        <main className="perspective-stage flex-1">
          <DeviceNotice variant="floating" />
          <AuthTransition onRouteTransition={handleRouteTransition} />
        </main>
      </div>

      {/* Mobile Bottom Glass Tab Bar with Sliding Highlight Pill */}
      <nav
        aria-label="Mobile auth tabs"
        className="glass glass-strong fixed inset-x-3 bottom-3 z-40 rounded-2xl p-2 md:hidden"
      >
        <RiskStatusBlock variant="mobile" isAuthenticated={isAuthenticated} />
        <div className="relative grid grid-cols-3 items-center">
          <div
            aria-hidden="true"
            className="pointer-events-none absolute top-0 bottom-0 left-0 w-1/3 rounded-xl border border-[#B9A7E8]/45 bg-[#6B4FBB]/45 transition-transform duration-300 ease-[cubic-bezier(0.16,1,0.3,1)]"
            style={{
              transform: `translate3d(${activeNavIndex * 100}%, 0, 0)`,
            }}
          />

          <NavLink
            to="/auth/register"
            className={({ isActive }) =>
              `relative z-10 flex flex-col items-center gap-1 rounded-xl py-1.5 text-[11px] font-medium transition-colors ${
                isActive ? 'text-[#F5F3FA]' : 'text-[#B9A7E8]/75'
              }`
            }
          >
            <UserPlus className="h-4 w-4" aria-hidden="true" />
            <span>Register</span>
          </NavLink>

          <NavLink
            to="/auth/login"
            className={({ isActive }) =>
              `relative z-10 flex flex-col items-center gap-1 rounded-xl py-1.5 text-[11px] font-medium transition-colors ${
                isActive ? 'text-[#F5F3FA]' : 'text-[#B9A7E8]/75'
              }`
            }
          >
            <LogIn className="h-4 w-4" aria-hidden="true" />
            <span>Login</span>
          </NavLink>

          <NavLink
            to="/auth/dashboard"
            onClick={handleDashboardClick}
            className={({ isActive }) =>
              `relative z-10 flex flex-col items-center gap-1 rounded-xl py-1.5 text-[11px] font-medium transition-colors ${
                isActive ? 'text-[#F5F3FA]' : 'text-[#B9A7E8]/75'
              }`
            }
          >
            {isAuthenticated ? (
              <LayoutDashboard className="h-4 w-4" aria-hidden="true" />
            ) : (
              <Lock className="h-4 w-4 text-[#C4738E]" aria-hidden="true" />
            )}
            <span>Dashboard</span>
          </NavLink>
        </div>
      </nav>
    </div>
  );
}
