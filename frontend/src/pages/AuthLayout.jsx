import { Suspense, lazy } from 'react';
import { Link, NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import { ArrowLeft, LayoutDashboard, Lock, LogIn, Shield, UserPlus } from 'lucide-react';
import { WebGLFallbackBackground } from '../components/CanvasErrorBoundary';
import CustomCursor from '../components/CustomCursor';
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
  const { isAuthenticated, user } = useAuth();
  const { showToast } = useToast();
  const navigate = useNavigate();
  const location = useLocation();
  const { isTouch, prefersReducedMotion } = useIsMobile();
  const mouseRef = useMouse({ disabled: isTouch || prefersReducedMotion });
  // Unmount R3F Canvas on /auth/dashboard so zero WebGL loop runs inside Dashboard or during leave
  const showAuthCanvas = !location.pathname.includes('/dashboard');

  const handleDashboardClick = (event) => {
    if (!isAuthenticated) {
      event.preventDefault();
      showToast('Login and pass MFBAS verification to unlock', 'info');
      return;
    }
    navigate('/auth/dashboard');
  };

  const navLinkClass = ({ isActive }) =>
    `flex items-center gap-2.5 rounded-xl px-3.5 py-2.5 text-xs font-semibold tracking-wide transition-colors sm:text-sm ${
      isActive
        ? 'glass-pill border-[#B9A7E8]/60 bg-[#6B4FBB]/45 text-[#F5F3FA]'
        : 'text-[#B9A7E8]/80 hover:bg-white/10 hover:text-[#F5F3FA]'
    }`;

  return (
    <div className="relative min-h-screen bg-[#07050D] text-[#F5F3FA]">
      {showAuthCanvas ? (
        <Suspense fallback={<WebGLFallbackBackground />}>
          <AuthScene3D mouseRef={mouseRef} />
        </Suspense>
      ) : (
        <WebGLFallbackBackground />
      )}

      <CustomCursor />

      <div className="relative z-10 mx-auto flex min-h-screen max-w-[1240px] flex-col gap-6 px-4 pt-6 pb-24 md:flex-row md:items-start md:px-6 md:py-10">
        {/* Desktop Glass Sidebar */}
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

            <nav className="flex flex-col gap-2">
              <NavLink to="/auth/register" data-cursor="Click" className={navLinkClass}>
                <UserPlus className="h-4 w-4" aria-hidden="true" />
                <span>Register</span>
              </NavLink>

              <NavLink to="/auth/login" data-cursor="Click" className={navLinkClass}>
                <LogIn className="h-4 w-4" aria-hidden="true" />
                <span>Login</span>
              </NavLink>

              <NavLink
                to="/auth/dashboard"
                data-cursor="Click"
                onClick={handleDashboardClick}
                className={navLinkClass}
              >
                {isAuthenticated ? (
                  <LayoutDashboard className="h-4 w-4" aria-hidden="true" />
                ) : (
                  <Lock className="h-4 w-4 text-[#C4738E]" aria-hidden="true" />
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
              <span>
                Signed in as <strong className="text-[#F5F3FA]">{user?.username}</strong>
              </span>
            ) : (
              <span>Session locked until keystroke pattern passes.</span>
            )}
          </div>
        </aside>

        {/* Mobile Top Back Link */}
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

        {/* Active Auth Page Outlet */}
        <main className="perspective-stage flex-1">
          <Outlet />
        </main>
      </div>

      {/* Mobile Bottom Glass Tab Bar */}
      <nav
        aria-label="Mobile auth tabs"
        className="glass glass-strong fixed inset-x-3 bottom-3 z-40 flex items-center justify-around rounded-2xl p-2 md:hidden"
      >
        <NavLink
          to="/auth/register"
          className={({ isActive }) =>
            `flex flex-1 flex-col items-center gap-1 rounded-xl py-1.5 text-[11px] font-medium ${
              isActive ? 'bg-[#6B4FBB]/40 text-[#F5F3FA]' : 'text-[#B9A7E8]/75'
            }`
          }
        >
          <UserPlus className="h-4 w-4" aria-hidden="true" />
          <span>Register</span>
        </NavLink>

        <NavLink
          to="/auth/login"
          className={({ isActive }) =>
            `flex flex-1 flex-col items-center gap-1 rounded-xl py-1.5 text-[11px] font-medium ${
              isActive ? 'bg-[#6B4FBB]/40 text-[#F5F3FA]' : 'text-[#B9A7E8]/75'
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
            `flex flex-1 flex-col items-center gap-1 rounded-xl py-1.5 text-[11px] font-medium ${
              isActive ? 'bg-[#6B4FBB]/40 text-[#F5F3FA]' : 'text-[#B9A7E8]/75'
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
      </nav>
    </div>
  );
}
