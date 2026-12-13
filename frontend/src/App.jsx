import { Suspense, lazy, startTransition, useCallback, useEffect, useState } from 'react';
import { Navigate, Route, Routes, useLocation, useNavigate } from 'react-router-dom';
import { Shield } from 'lucide-react';
import { ScrollTrigger } from 'gsap/ScrollTrigger';
import CustomCursor from './components/CustomCursor';
import GetStartedButton from './components/GetStartedButton';
import ProtectedRoute from './components/ProtectedRoute';
import ScrollProgress from './components/ScrollProgress';
import { WebGLFallbackBackground } from './components/CanvasErrorBoundary';
import { AuthProvider } from './context/AuthContext';
import { ToastProvider } from './context/ToastContext';
import {
  getLockdownSnapshot,
  initLockdownBootCheck,
  subscribeLockdown,
} from './utils/lockdownStore';
import useActiveSection from './hooks/useActiveSection';
import useIsMobile from './hooks/useIsMobile';
import useLenis from './hooks/useLenis';
import useMouse from './hooks/useMouse';
import Hero from './sections/Hero';

// Lazy-load 3D scene, showcase sections, and auth pages for fast initial paint
const WaveBackground = lazy(() => import('./components/WaveBackground'));
const Keystroke = lazy(() => import('./sections/Keystroke'));
const Abac = lazy(() => import('./sections/Abac'));
const RiskMalware = lazy(() => import('./sections/RiskMalware'));

const AuthLayout = lazy(() => import('./pages/AuthLayout'));
const Register = lazy(() => import('./pages/Register'));
const Login = lazy(() => import('./pages/Login'));
const Dashboard = lazy(() => import('./pages/Dashboard'));
const FileVaultPage = lazy(() => import('./pages/FileVaultPage'));
const AbacPolicyEnginePage = lazy(() => import('./pages/AbacPolicyEnginePage'));
const RiskAnalysisPage = lazy(() => import('./pages/RiskAnalysisPage'));
const ResetPassword = lazy(() => import('./pages/ResetPassword'));
const LockdownScreen = lazy(() => import('./components/LockdownScreen'));
const LockdownDecidePage = lazy(() => import('./pages/LockdownDecidePage'));

function GlassSectionLoader({ label }) {
  return (
    <div className="flex min-h-[40vh] items-center justify-center px-4 py-10">
      <div className="glass glass-strong flex items-center gap-3 px-6 py-4 text-sm text-[#F5F3FA]">
        <Shield className="h-4 w-4 text-[#B9A7E8]" aria-hidden="true" />
        <span className="font-heading text-xs tracking-[0.1em] uppercase">{label}</span>
      </div>
    </div>
  );
}

function HeroGlassLoadingScreen({ visible }) {
  if (!visible) return null;
  return (
    <div
      aria-live="polite"
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#07050D]/90"
    >
      <div className="glass glass-strong flex items-center gap-3 px-6 py-4">
        <span className="h-2.5 w-2.5 animate-ping rounded-full bg-[#B9A7E8]" aria-hidden="true" />
        <span className="font-heading text-xs font-semibold tracking-[0.16em] text-[#F5F3FA] uppercase">
          MFBAS Initializing
        </span>
      </div>
    </div>
  );
}

function LandingPage() {
  const navigate = useNavigate();
  const { isTouch, prefersReducedMotion } = useIsMobile();
  const [heroReady, setHeroReady] = useState(false);
  const [mount3D, setMount3D] = useState(false);

  const mouseRef = useMouse({ disabled: isTouch || prefersReducedMotion });
  const { scrollTo } = useLenis({ disabled: isTouch || prefersReducedMotion });
  const activeSection = useActiveSection();

  const handleHeroReady = useCallback(() => {
    setHeroReady(true);
    const schedule3D = () => startTransition(() => setMount3D(true));
    if (typeof window.requestIdleCallback === 'function') {
      window.requestIdleCallback(schedule3D, { timeout: 250 });
    } else {
      window.setTimeout(schedule3D, 60);
    }
  }, []);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      ScrollTrigger.refresh();
    }, 220);
    return () => window.clearTimeout(timer);
  }, [activeSection]);

  const handleOpenAuth = useCallback(() => {
    navigate('/auth/register');
  }, [navigate]);

  const handleFixedCtaAction = useCallback(
    (sectionId) => {
      if (sectionId === 'hero') {
        navigate('/auth/register');
        return;
      }
      if (sectionId === 'keystroke') {
        scrollTo('#keystroke-demo', { offset: -120 });
        window.dispatchEvent(new CustomEvent('mfbas:focus-keystroke'));
        return;
      }
      if (sectionId === 'abac') {
        scrollTo('#abac-simulator', { offset: -100 });
        return;
      }
      if (sectionId === 'risk') {
        scrollTo('#risk-scanner', { offset: -100 });
        window.dispatchEvent(new CustomEvent('mfbas:trigger-scan'));
      }
    },
    [navigate, scrollTo]
  );

  return (
    <div className="relative min-h-screen bg-[#07050D] text-[#F5F3FA]">
      <HeroGlassLoadingScreen visible={!heroReady} />

      <a href="#main-content" className="glass-pill skip-link text-xs font-semibold">
        Skip to main content
      </a>

      {mount3D ? (
        <Suspense fallback={<WebGLFallbackBackground />}>
          <WaveBackground mouseRef={mouseRef} />
        </Suspense>
      ) : (
        <WebGLFallbackBackground />
      )}

      <ScrollProgress activeSection={activeSection} onNavigate={scrollTo} />

      <main id="main-content" className="relative z-10">
        <Hero onGetStarted={handleOpenAuth} onHeroReady={handleHeroReady} />

        <Suspense fallback={<GlassSectionLoader label="Loading Keystroke Biometrics..." />}>
          <Keystroke />
        </Suspense>

        <Suspense fallback={<GlassSectionLoader label="Loading ABAC Policy Engine..." />}>
          <Abac />
        </Suspense>

        <Suspense fallback={<GlassSectionLoader label="Loading AI Risk & Malware Scanner..." />}>
          <RiskMalware />
        </Suspense>
      </main>

      <footer className="relative z-10 px-4 pb-24 pt-4 sm:px-6 md:pb-12">
        <div className="glass mx-auto flex max-w-[1240px] flex-col items-start justify-between gap-3 px-6 py-5 sm:flex-row sm:items-center">
          <div className="text-xs text-[#F5F3FA]/80 sm:text-sm">
            <strong className="font-heading tracking-[0.14em] text-[#F5F3FA]">MFBAS</strong> &mdash;
            Multi-Factor Biometric Authentication System with AI &amp; API&apos;s Integration
          </div>
          <div className="text-[11px] font-medium tracking-[0.1em] text-[#B9A7E8] uppercase">
            Keystroke Dynamics &middot; ABAC &middot; AI Risk &middot; Malware Detection
          </div>
        </div>
      </footer>

      <GetStartedButton activeSection={activeSection} onAction={handleFixedCtaAction} />
    </div>
  );
}

function LockdownGate({ children }) {
  const location = useLocation();
  const [lockState, setLockState] = useState(() => getLockdownSnapshot());

  useEffect(() => {
    const unsub = subscribeLockdown(setLockState);
    void initLockdownBootCheck();
    return unsub;
  }, []);

  // Permit email decision confirmation route ONLY when arriving via an email token query param (?t=...)
  const hasDecisionToken =
    location.pathname === '/lockdown/decide' &&
    Boolean(new URLSearchParams(location.search).get('t')?.trim());

  // Only show startup check spinner if a stored lockdown hint indicates this browser was locked
  if (lockState.bootChecking && !hasDecisionToken) {
    return <GlassSectionLoader label="Checking Security State..." />;
  }

  const showOverlay = (lockState.active || Boolean(lockState.endedReason)) && !hasDecisionToken;

  return (
    <>
      {showOverlay ? null : children}
      {showOverlay && (
        <Suspense fallback={null}>
          <LockdownScreen />
        </Suspense>
      )}
    </>
  );
}

export default function App() {
  return (
    <ToastProvider>
      <CustomCursor />
      <AuthProvider>
        <LockdownGate>
          <Suspense fallback={<GlassSectionLoader label="Loading MFBAS Workspace..." />}>
            <Routes>
              <Route path="/" element={<LandingPage />} />

              <Route path="/auth" element={<AuthLayout />}>
                <Route index element={<Navigate to="register" replace />} />
                <Route path="register" element={<Register />} />
                <Route path="login" element={<Login />} />
                <Route path="forgot-password" element={<Login initialForgot />} />
                <Route
                  path="dashboard"
                  element={
                    <ProtectedRoute>
                      <Dashboard />
                    </ProtectedRoute>
                  }
                />
                <Route
                  path="dashboard/vault"
                  element={
                    <ProtectedRoute>
                      <FileVaultPage />
                    </ProtectedRoute>
                  }
                />
                <Route
                  path="dashboard/abac"
                  element={
                    <ProtectedRoute>
                      <AbacPolicyEnginePage />
                    </ProtectedRoute>
                  }
                />
                <Route
                  path="dashboard/risk"
                  element={
                    <ProtectedRoute>
                      <RiskAnalysisPage />
                    </ProtectedRoute>
                  }
                />
              </Route>

              <Route path="/lockdown/decide" element={<LockdownDecidePage />} />
              <Route path="/reset-password" element={<ResetPassword />} />
              <Route path="*" element={<Navigate to="/" replace />} />
            </Routes>
          </Suspense>
        </LockdownGate>
      </AuthProvider>
    </ToastProvider>
  );
}
