import { memo, useEffect, useRef } from 'react';
import gsap from 'gsap';
import { ScrollTrigger } from 'gsap/ScrollTrigger';
import { ArrowDownRight, Cpu, Lock, ShieldCheck, Sparkles } from 'lucide-react';
import GlassCard from '../components/GlassCard';
import useIsMobile from '../hooks/useIsMobile';

gsap.registerPlugin(ScrollTrigger);

const LETTERS = [
  { char: 'M', x: '-26vw', y: '-24vh', z: 180, rx: 32, ry: -38, rz: -22, scale: 1.4 },
  { char: 'F', x: '26vw', y: '-26vh', z: 160, rx: -28, ry: 34, rz: 20, scale: 1.38 },
  { char: 'B', x: '-24vw', y: '22vh', z: 200, rx: 36, ry: 30, rz: -18, scale: 1.4 },
  { char: 'A', x: '26vw', y: '20vh', z: 170, rx: -34, ry: -30, rz: 22, scale: 1.36 },
  { char: 'S', x: '0vw', y: '-30vh', z: 240, rx: 40, ry: 18, rz: 14, scale: 1.5 },
];

const SUBTITLE_WORDS = "WITH AI AND API'S INTEGRATION".split(' ');

const HERO_CARDS = [
  {
    title: 'Introduction',
    icon: ShieldCheck,
    copy: 'Multi-factor biometric security uniting typing rhythm, adaptive policies, and AI telemetry.',
  },
  {
    title: 'Our Aim',
    icon: Cpu,
    copy: 'Replace static passwords with continuous, frictionless identity verification across every API.',
  },
  {
    title: 'Main Objective',
    icon: Lock,
    copy: 'Detect behavioral anomalies, enforce fine-grained ABAC rules, and neutralize malware in real time.',
  },
];

/**
 * Section 1: Hero
 * - Animates strictly transform + opacity (zero filter/blur animations)
 * - Calls onHeroReady immediately on mount so the loading overlay clears right away
 * - Uses ScrollTrigger.batch for staggered card reveals & 1 scrubbed exit timeline
 */
const Hero = memo(function Hero({ onGetStarted, onHeroReady }) {
  const sectionRef = useRef(null);
  const titleWrapRef = useRef(null);
  const letterRefs = useRef([]);
  const subtitleRefs = useRef([]);
  const ctaRef = useRef(null);
  const { isMobile, prefersReducedMotion } = useIsMobile();

  useEffect(() => {
    const raf = window.requestAnimationFrame(() => onHeroReady?.());
    return () => window.cancelAnimationFrame(raf);
  }, [onHeroReady]);

  useEffect(() => {
    const section = sectionRef.current;
    if (!section) return undefined;

    if (prefersReducedMotion) {
      letterRefs.current.forEach((el) => el && el.classList.add('hero-letter-landed'));
      return undefined;
    }

    const ctx = gsap.context(() => {
      const tl = gsap.timeline({ defaults: { ease: 'expo.out' } });
      const factor = isMobile ? 0.55 : 1;

      letterRefs.current.forEach((el, idx) => {
        if (!el) return;
        const cfg = LETTERS[idx];

        tl.fromTo(
          el,
          {
            x: `calc(${cfg.x} * ${factor})`,
            y: `calc(${cfg.y} * ${factor})`,
            z: cfg.z * factor,
            rotateX: cfg.rx,
            rotateY: cfg.ry,
            rotateZ: cfg.rz,
            scale: cfg.scale,
            opacity: 0,
          },
          {
            x: 0,
            y: 0,
            z: 0,
            rotateX: 0,
            rotateY: 0,
            rotateZ: 0,
            scale: 1,
            opacity: 1,
            duration: 1.15,
            onComplete: () => {
              el.classList.add('hero-letter-landed');
              if (idx === LETTERS.length - 1) {
                window.dispatchEvent(new CustomEvent('mfbas:shockwave'));
              }
            },
          },
          idx * 0.075
        );
      });

      tl.fromTo(
        subtitleRefs.current.filter(Boolean),
        { opacity: 0, y: 14 },
        {
          opacity: 1,
          y: 0,
          duration: 0.45,
          stagger: 0.06,
          ease: 'power3.out',
        },
        0.65
      );

      if (ctaRef.current) {
        tl.fromTo(
          ctaRef.current,
          { opacity: 0, y: 18, scale: 0.96 },
          { opacity: 1, y: 0, scale: 1, duration: 0.65 },
          0.95
        );
      }

      // ScrollTrigger.batch for staggered card reveals
      const cardTargets = section.querySelectorAll('[data-hero-card]');
      gsap.set(cardTargets, { opacity: 0, y: 30, z: -45 });
      ScrollTrigger.batch(cardTargets, {
        start: 'top 92%',
        once: true,
        onEnter: (batch) =>
          gsap.to(batch, {
            opacity: 1,
            y: 0,
            z: 0,
            duration: 0.75,
            stagger: 0.1,
            ease: 'expo.out',
          }),
      });

      // Max 1 scrubbed timeline: transform & opacity only
      if (titleWrapRef.current) {
        gsap.to(titleWrapRef.current, {
          y: -46,
          scale: 0.94,
          opacity: 0.32,
          ease: 'none',
          scrollTrigger: {
            trigger: section,
            start: 'top top',
            end: 'bottom top',
            scrub: true,
          },
        });
      }
    }, sectionRef);

    return () => ctx.revert();
  }, [isMobile, prefersReducedMotion]);

  return (
    <section
      id="hero"
      data-section-id="hero"
      ref={sectionRef}
      aria-labelledby="hero-title"
      className="section-shell perspective-stage pt-28 sm:pt-32"
    >
      <div className="section-container flex flex-col items-center text-center">
        <div className="glass-pill mb-6 inline-flex items-center gap-2 px-4 py-1.5 text-xs font-medium tracking-[0.14em] text-[#B9A7E8] uppercase">
          <Sparkles className="h-3.5 w-3.5 text-[#B9A7E8]" aria-hidden="true" />
          <span>Multi-Factor Biometric Security</span>
        </div>

        <div ref={titleWrapRef} className="perspective-stage mb-4">
          <h1
            id="hero-title"
            aria-label="MFBAS"
            className="flex items-center justify-center gap-1.5 font-heading text-[clamp(3.6rem,13vw,8.75rem)] font-bold leading-none tracking-[0.06em] sm:gap-3"
          >
            {LETTERS.map((item, idx) => (
              <span
                key={item.char}
                ref={(el) => {
                  letterRefs.current[idx] = el;
                }}
                className="hero-letter-glow inline-block select-none"
              >
                {item.char}
              </span>
            ))}
          </h1>

          <p
            aria-label="WITH AI AND API'S INTEGRATION"
            className="mt-4 flex flex-wrap items-center justify-center gap-x-2.5 font-heading text-[clamp(0.85rem,2.1vw,1.35rem)] font-semibold tracking-[0.22em] text-[#B9A7E8] uppercase"
          >
            {SUBTITLE_WORDS.map((word, idx) => (
              <span
                key={`${word}-${idx}`}
                ref={(el) => {
                  subtitleRefs.current[idx] = el;
                }}
                className="inline-block"
              >
                {word}
              </span>
            ))}
          </p>
        </div>

        <div ref={ctaRef} className="mt-6 mb-12 sm:mb-14">
          <button
            type="button"
            data-cursor="Click"
            onClick={() => onGetStarted?.()}
            className="glass glass-strong glass-pill glass-pill-blur group inline-flex items-center gap-3 px-7 py-3.5 font-heading text-sm font-semibold tracking-[0.08em] text-[#F5F3FA] uppercase"
          >
            <span>Get Started</span>
            <ArrowDownRight
              className="h-4 w-4 text-[#B9A7E8] transition-transform duration-200 group-hover:translate-x-0.5 group-hover:translate-y-0.5"
              aria-hidden="true"
            />
          </button>
        </div>

        <div className="perspective-stage grid w-full grid-cols-1 gap-5 md:grid-cols-3 lg:gap-6">
          {HERO_CARDS.map((card, idx) => {
            const Icon = card.icon;
            return (
              <GlassCard
                key={card.title}
                as="article"
                data-hero-card
                className="flex h-full flex-col items-start p-6 text-left sm:p-7"
              >
                <div className="mb-4 flex w-full items-center justify-between">
                  <span className="glass-pill inline-flex h-10 w-10 items-center justify-center rounded-full">
                    <Icon className="h-4.5 w-4.5 text-[#B9A7E8]" aria-hidden="true" />
                  </span>
                  <span className="font-heading text-[11px] font-semibold tracking-[0.18em] text-[#B9A7E8]/75 uppercase">
                    0{idx + 1}
                  </span>
                </div>
                <h2 className="mb-2 font-heading text-lg font-semibold text-[#F5F3FA]">
                  {card.title}
                </h2>
                <p className="text-sm leading-relaxed text-[#F5F3FA]/80">
                  {card.copy}
                </p>
              </GlassCard>
            );
          })}
        </div>
      </div>
    </section>
  );
});

export default Hero;
