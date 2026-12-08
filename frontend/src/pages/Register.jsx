import { useCallback, useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Eye, EyeOff, ShieldPlus, UserCheck } from 'lucide-react';
import GlassCard from '../components/GlassCard';
import KeystrokePhraseBox from '../components/KeystrokePhraseBox';
import { MIN_ELIGIBLE_WPM, MIN_MFBAS_WPM, evaluatePasswordStrength } from '../config/rules';
import { useToast } from '../context/ToastContext';
import useKeystroke from '../hooks/useKeystroke';
import { authApi } from '../services/authApi';

/**
 * Biometric Enrollment & Account Registration Page (/auth/register)
 */
export default function Register() {
  const navigate = useNavigate();
  const { showToast } = useToast();

  const [role, setRole] = useState('USER');
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [typingEligible, setTypingEligible] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  const handleEligibilityChange = useCallback((eligible) => {
    setTypingEligible(eligible);
  }, []);

  const keystroke = useKeystroke({ onEligibilityChange: handleEligibilityChange });
  const pwStrength = useMemo(() => evaluatePasswordStrength(password), [password]);

  const handleSubmit = async (event) => {
    event.preventDefault();

    if (!pwStrength.valid) {
      showToast('Password needs min 8 chars with uppercase, lowercase, and a number.', 'error');
      return;
    }

    const snap = keystroke.getSnapshot();
    if (!snap.isExact) {
      showToast('Phrase not exact, try again', 'error');
      return;
    }

    if (snap.wpm < MIN_ELIGIBLE_WPM) {
      showToast('Speed too low: minimum 65 WPM required', 'error');
      return;
    }

    setSubmitting(true);
    try {
      const res = await authApi.register({
        role,
        username: username.trim(),
        email: email.trim(),
        password,
        phrase: snap.phrase,
        wpm: snap.wpm,
        events: snap.events,
        challengeNonce: snap.challengeNonce,
      });

      showToast(res.message || `Profile created. Tier: ${res.tier}`, 'success');
      if (snap.wpm >= MIN_ELIGIBLE_WPM && snap.wpm < MIN_MFBAS_WPM) {
        showToast(
          `Registered at ${snap.wpm} WPM. Note: login requires ${MIN_MFBAS_WPM}+ WPM for MFBAS access.`,
          'info'
        );
      }

      navigate('/auth/login');
    } catch (err) {
      showToast(err.message || 'Registration failed.', 'error');
      keystroke.refreshChallenge();
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <GlassCard variant="strong" hoverScale={1.04} maxTilt={3} className="p-5 sm:p-8">
      <div className="mb-6 flex flex-wrap items-center justify-between gap-3">
        <div>
          <span className="glass-pill mb-2 inline-flex items-center gap-1.5 px-3 py-1 text-[11px] font-medium tracking-[0.12em] text-[#B9A7E8] uppercase">
            <UserCheck className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Biometric Enrollment</span>
          </span>
          <h1 className="font-heading text-2xl font-bold text-[#F5F3FA] sm:text-3xl">
            Create MFBAS Profile
          </h1>
        </div>
      </div>

      <form onSubmit={handleSubmit} className="space-y-4">
        {/* Role Selector: ADMIN / USER */}
        <div>
          <span className="mb-1.5 block text-xs font-medium text-[#B9A7E8]">Register as</span>
          <div className="grid grid-cols-2 gap-2.5" role="group" aria-label="Register as">
            {['USER', 'ADMIN'].map((option) => {
              const active = role === option;
              return (
                <button
                  key={option}
                  type="button"
                  data-cursor="Click"
                  aria-pressed={active}
                  onClick={() => setRole(option)}
                  className={`glass-pill py-2 text-xs font-semibold tracking-wider uppercase ${
                    active
                      ? 'border-[#B9A7E8]/65 bg-[#6B4FBB]/45 text-[#F5F3FA]'
                      : 'text-[#B9A7E8]/75 hover:text-[#F5F3FA]'
                  }`}
                >
                  {option}
                </button>
              );
            })}
          </div>
        </div>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <div>
            <label htmlFor="reg-username" className="mb-1.5 block text-xs font-medium text-[#B9A7E8]">
              Username
            </label>
            <input
              id="reg-username"
              type="text"
              required
              minLength={3}
              maxLength={24}
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="e.g. cyber_warden"
              className="w-full rounded-xl border border-white/15 bg-[#07050D]/65 px-3.5 py-2.5 text-sm text-[#F5F3FA] placeholder:text-[#B9A7E8]/40 focus:border-[#B9A7E8]/60 focus:outline-none"
            />
          </div>

          <div>
            <label htmlFor="reg-email" className="mb-1.5 block text-xs font-medium text-[#B9A7E8]">
              Email
            </label>
            <input
              id="reg-email"
              type="email"
              required
              maxLength={120}
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="you@gmail.com"
              className="w-full rounded-xl border border-white/15 bg-[#07050D]/65 px-3.5 py-2.5 text-sm text-[#F5F3FA] placeholder:text-[#B9A7E8]/40 focus:border-[#B9A7E8]/60 focus:outline-none"
            />
          </div>
        </div>

        {/* Password + Show/Hide + Strength Meter */}
        <div>
          <label htmlFor="reg-password" className="mb-1.5 block text-xs font-medium text-[#B9A7E8]">
            Password
          </label>
          <div className="relative">
            <input
              id="reg-password"
              type={showPassword ? 'text' : 'password'}
              required
              minLength={8}
              maxLength={128}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Min 8 chars, upper, lower & number"
              className="w-full rounded-xl border border-white/15 bg-[#07050D]/65 px-3.5 py-2.5 pr-11 text-sm text-[#F5F3FA] placeholder:text-[#B9A7E8]/40 focus:border-[#B9A7E8]/60 focus:outline-none"
            />
            <button
              type="button"
              aria-label={showPassword ? 'Hide password' : 'Show password'}
              onClick={() => setShowPassword((s) => !s)}
              className="absolute inset-y-0 right-2 flex items-center px-2 text-[#B9A7E8]/80 hover:text-[#F5F3FA]"
            >
              {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
            </button>
          </div>

          <div className="mt-2 flex items-center gap-2">
            <div className="grid flex-1 grid-cols-4 gap-1.5">
              {[1, 2, 3, 4].map((seg) => (
                <div
                  key={seg}
                  className="h-1.5 rounded-full transition-colors"
                  style={{
                    backgroundColor:
                      pwStrength.score >= seg
                        ? pwStrength.score <= 2
                          ? '#C4738E'
                          : '#B9A7E8'
                        : 'rgba(255,255,255,0.1)',
                  }}
                />
              ))}
            </div>
            <span className="text-[11px] font-medium text-[#B9A7E8]">{pwStrength.label}</span>
          </div>
        </div>

        {/* Biometric Enrollment Phrase */}
        <KeystrokePhraseBox
          idPrefix="register"
          title="Type the following phrase to enroll your pattern:"
          keystroke={keystroke}
          disabled={submitting}
        />

        <div className="flex flex-col items-stretch justify-between gap-3 pt-2 sm:flex-row sm:items-center">
          <button
            type="submit"
            data-cursor="Click"
            disabled={!typingEligible || submitting}
            className="glass-pill inline-flex items-center justify-center gap-2 border-[#B9A7E8]/50 bg-[#6B4FBB]/55 px-6 py-3 font-heading text-xs font-semibold tracking-[0.1em] text-[#F5F3FA] uppercase disabled:cursor-not-allowed disabled:opacity-45"
          >
            <ShieldPlus className="h-4 w-4" aria-hidden="true" />
            <span>{submitting ? 'Enrolling...' : 'CREATE PROFILE'}</span>
          </button>

          <Link
            to="/auth/login"
            data-cursor="Click"
            className="text-center text-xs font-medium tracking-wider text-[#B9A7E8] uppercase hover:text-[#F5F3FA]"
          >
            ALREADY HAVE AN ACCOUNT? GO TO LOGIN
          </Link>
        </div>
      </form>
    </GlassCard>
  );
}
