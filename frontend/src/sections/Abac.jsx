import { memo, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import gsap from 'gsap';
import { ScrollTrigger } from 'gsap/ScrollTrigger';
import {
  Activity,
  Clock,
  Cpu,
  Database,
  Laptop,
  MapPin,
  ShieldAlert,
  ShieldCheck,
  UserCheck,
} from 'lucide-react';
import GlassCard from '../components/GlassCard';
import useIsMobile from '../hooks/useIsMobile';
import { evaluateAbacSync } from '../services/api';

gsap.registerPlugin(ScrollTrigger);

const ATTRIBUTE_CONTROLS = [
  { key: 'role', label: 'Role', icon: UserCheck, options: ['Admin', 'Employee', 'Guest'] },
  { key: 'device', label: 'Device', icon: Laptop, options: ['Trusted', 'Unknown'] },
  { key: 'location', label: 'Location', icon: MapPin, options: ['Office', 'Remote', 'Foreign'] },
  { key: 'time', label: 'Time', icon: Clock, options: ['Working hours', 'After hours'] },
];

const ABAC_CARDS = [
  {
    title: 'Subject attributes',
    tag: 'WHO',
    icon: UserCheck,
    copy: 'User identity, assigned role, department, and authentication assurance level.',
  },
  {
    title: 'Resource attributes',
    tag: 'WHAT',
    icon: Database,
    copy: 'Data sensitivity classification, API endpoint tier, and vault ownership.',
  },
  {
    title: 'Action attributes',
    tag: 'READ / WRITE / DELETE',
    icon: Activity,
    copy: 'Requested operation scope distinguishing read queries from privileged mutations.',
  },
  {
    title: 'Environment attributes',
    tag: 'CONTEXT',
    icon: ShieldCheck,
    copy: 'Request time window, geo-location perimeter, device posture, and live risk level.',
  },
];

const AttributeChip = memo(function AttributeChip({ attrKey, option, selected, onSelect }) {
  return (
    <button
      type="button"
      data-cursor="Click"
      aria-pressed={selected}
      onClick={() => onSelect(attrKey, option)}
      className={`glass-pill px-3 py-1.5 text-xs font-medium ${
        selected
          ? 'border-[#B9A7E8]/65 bg-[#6B4FBB]/45 text-[#F5F3FA]'
          : 'text-[#B9A7E8]/75 hover:text-[#F5F3FA]'
      }`}
    >
      {option}
    </button>
  );
});

const AbacAttributeCard = memo(function AbacAttributeCard({ card }) {
  const Icon = card.icon;
  return (
    <GlassCard as="article" data-abac-card className="flex flex-col justify-between p-5">
      <div>
        <div className="mb-3 flex items-center justify-between">
          <span className="glass-pill flex h-9 w-9 items-center justify-center rounded-full">
            <Icon className="h-4 w-4 text-[#B9A7E8]" aria-hidden="true" />
          </span>
          <span className="font-heading text-[10px] font-semibold tracking-[0.14em] text-[#B9A7E8]/80 uppercase">
            {card.tag}
          </span>
        </div>
        <h3 className="font-heading text-base font-semibold text-[#F5F3FA]">
          {card.title}
        </h3>
        <p className="mt-1.5 text-xs leading-relaxed text-[#F5F3FA]/78">{card.copy}</p>
      </div>
    </GlassCard>
  );
});

/**
 * Section 3: Attribute-Based Access Control (ABAC)
 * - Instant synchronous policy evaluation (<1ms via abacRules.evaluate)
 * - Animated CSS/SVG policy flow surge played after synchronous state update
 * - ScrollTrigger.batch for repeated attribute cards & 1 scrubbed container timeline
 */
const Abac = memo(function Abac() {
  const sectionRef = useRef(null);
  const containerRef = useRef(null);
  const headingRef = useRef(null);
  const coreSpinRef = useRef(null);

  const { prefersReducedMotion } = useIsMobile();

  const [attributes, setAttributes] = useState({
    role: 'Admin',
    device: 'Trusted',
    location: 'Office',
    time: 'Working hours',
  });

  // Pure synchronous evaluation computed on click (<1ms)
  const policyResult = useMemo(() => evaluateAbacSync(attributes), [attributes]);

  useEffect(() => {
    const section = sectionRef.current;
    if (!section || prefersReducedMotion) return undefined;

    const ctx = gsap.context(() => {
      if (containerRef.current) {
        gsap.fromTo(
          containerRef.current,
          { opacity: 0.72, scale: 0.96, y: 24 },
          {
            opacity: 1,
            scale: 1,
            y: 0,
            ease: 'none',
            scrollTrigger: {
              trigger: section,
              start: 'top 92%',
              end: 'top 58%',
              scrub: true,
            },
          }
        );
      }

      if (headingRef.current) {
        const words = headingRef.current.querySelectorAll('.split-word');
        gsap.set(words, { opacity: 0, y: 22 });
        ScrollTrigger.batch(words, {
          start: 'top 84%',
          once: true,
          onEnter: (batch) =>
            gsap.to(batch, {
              opacity: 1,
              y: 0,
              duration: 0.7,
              stagger: 0.07,
              ease: 'expo.out',
            }),
        });
      }

      const cards = section.querySelectorAll('[data-abac-card]');
      gsap.set(cards, { opacity: 0, y: 26 });
      ScrollTrigger.batch(cards, {
        start: 'top 88%',
        once: true,
        onEnter: (batch) =>
          gsap.to(batch, {
            opacity: 1,
            y: 0,
            duration: 0.7,
            stagger: 0.08,
            ease: 'expo.out',
          }),
      });
    }, sectionRef);

    return () => ctx.revert();
  }, [prefersReducedMotion]);

  const handleToggleAttribute = useCallback(
    (key, value) => {
      setAttributes((prev) => ({ ...prev, [key]: value }));

      // Play brief Policy Engine core spin pulse *after* synchronous state update
      if (!prefersReducedMotion && coreSpinRef.current) {
        window.requestAnimationFrame(() => {
          gsap.fromTo(
            coreSpinRef.current,
            { rotate: 0, scale: 1.08 },
            { rotate: 180, scale: 1, duration: 0.45, ease: 'expo.out', overwrite: 'auto' }
          );
        });
      }
    },
    [prefersReducedMotion]
  );

  const isAllowed = policyResult.decision === 'ALLOW';
  const headingWords = useMemo(
    () => 'Attribute-Based Access Control (ABAC)'.split(' '),
    []
  );

  const pipelineNodes = useMemo(
    () => [
      { title: 'User Attributes', sub: `${attributes.role} · ${attributes.device}` },
      { title: 'Policy Engine', sub: policyResult.matchedRule, isCore: true },
      { title: policyResult.decision, sub: 'Decision Gate', isDecision: true },
      { title: 'Protected Resource', sub: isAllowed ? 'Vault Unlocked' : 'Access Blocked' },
    ],
    [attributes.device, attributes.role, isAllowed, policyResult.decision, policyResult.matchedRule]
  );

  return (
    <section
      id="abac"
      data-section-id="abac"
      ref={sectionRef}
      aria-labelledby="abac-heading"
      className="section-shell perspective-stage"
    >
      <div ref={containerRef} className="section-container">
        <div className="mb-10 max-w-3xl">
          <div className="glass-pill mb-4 inline-flex items-center gap-2 px-3.5 py-1.5 text-xs font-medium tracking-[0.14em] text-[#B9A7E8] uppercase">
            <Cpu className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Dynamic Policy Engine</span>
          </div>

          <h2
            id="abac-heading"
            ref={headingRef}
            className="font-heading text-[clamp(2rem,4.6vw,3.4rem)] font-bold leading-tight text-[#F5F3FA]"
          >
            {headingWords.map((word, idx) => (
              <span key={`${word}-${idx}`} className="split-word mr-3 inline-block">
                {word}
              </span>
            ))}
          </h2>
          <p className="mt-3 text-base text-[#B9A7E8]/85 sm:text-lg">
            Controls access to sensitive resources based on user attributes and security policies.
          </p>
        </div>

        {/* Interactive Policy Pipeline Flow (zero extra WebGL context) */}
        <GlassCard variant="strong" maxTilt={3} hoverScale={1.015} className="mb-6 p-5 sm:p-6">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-medium tracking-[0.12em] text-[#B9A7E8] uppercase">
              Policy Evaluation Pipeline
            </span>
            <span
              className={`glass-pill px-3 py-1 text-xs font-semibold ${
                isAllowed
                  ? 'border-[#B9A7E8]/45 text-[#F5F3FA]'
                  : 'border-[#C4738E]/55 bg-[#A24A6C]/25 text-[#F5F3FA]'
              }`}
            >
              Decision: {policyResult.decision}
            </span>
          </div>

          <div className="grid grid-cols-1 items-center gap-3 md:grid-cols-7">
            {pipelineNodes.map((node, idx) => (
              <div key={node.title} className="contents">
                <div
                  className={`glass-tile flex flex-col items-center justify-center p-4 text-center md:col-span-1 ${
                    node.isDecision && !isAllowed
                      ? 'border-[#C4738E]/55 bg-[#A24A6C]/22'
                      : ''
                  }`}
                >
                  {node.isCore && (
                    <div
                      ref={coreSpinRef}
                      className="mb-2 flex h-9 w-9 items-center justify-center rounded-xl border border-[#B9A7E8]/45 bg-[#6B4FBB]/35"
                    >
                      <Cpu className="h-4 w-4 text-[#F5F3FA]" aria-hidden="true" />
                    </div>
                  )}
                  <div className="font-heading text-xs font-semibold text-[#F5F3FA]">
                    {node.title}
                  </div>
                  <div className="mt-1 text-[11px] text-[#B9A7E8]/80">{node.sub}</div>
                </div>

                {idx < pipelineNodes.length - 1 && (
                  <div
                    aria-hidden="true"
                    className="flex items-center justify-center md:col-span-1"
                  >
                    <svg viewBox="0 0 60 16" className="h-4 w-14 rotate-90 md:rotate-0">
                      <line
                        x1="2"
                        y1="8"
                        x2="58"
                        y2="8"
                        stroke={isAllowed ? '#B9A7E8' : '#C4738E'}
                        strokeOpacity="0.45"
                        strokeWidth="2"
                        strokeDasharray="4 4"
                      />
                      <circle r="3" cy="8" fill="#F5F3FA">
                        <animate attributeName="cx" values="4;56" dur="1.4s" repeatCount="indefinite" />
                      </circle>
                    </svg>
                  </div>
                )}
              </div>
            ))}
          </div>
        </GlassCard>

        {/* Interactive Policy Simulator + Synchronous Decision Readout */}
        <GlassCard id="abac-simulator" className="mb-6 p-5 sm:p-7">
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:col-span-7">
              {ATTRIBUTE_CONTROLS.map((ctrl) => {
                const Icon = ctrl.icon;
                return (
                  <div key={ctrl.key} className="glass-tile p-4">
                    <div className="mb-2.5 flex items-center gap-2 text-xs font-semibold tracking-[0.1em] text-[#B9A7E8] uppercase">
                      <Icon className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>{ctrl.label}</span>
                    </div>
                    <div className="flex flex-wrap gap-2" role="group" aria-label={ctrl.label}>
                      {ctrl.options.map((opt) => (
                        <AttributeChip
                          key={opt}
                          attrKey={ctrl.key}
                          option={opt}
                          selected={attributes[ctrl.key] === opt}
                          onSelect={handleToggleAttribute}
                        />
                      ))}
                    </div>
                  </div>
                );
              })}
            </div>

            <div className="glass-tile flex flex-col justify-between p-5 lg:col-span-5">
              <div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-medium tracking-[0.14em] text-[#B9A7E8] uppercase">
                    Policy Engine Outcome
                  </span>
                  <span className="glass-pill px-2.5 py-0.5 text-[11px] font-medium text-[#B9A7E8]">
                    {policyResult.matchedRule}
                  </span>
                </div>

                <div className="mt-4 flex items-center gap-3">
                  <span
                    className={`glass-pill inline-flex h-12 w-12 items-center justify-center rounded-full ${
                      isAllowed
                        ? 'border-[#B9A7E8]/55 bg-[#6B4FBB]/35'
                        : 'border-[#C4738E]/55 bg-[#A24A6C]/28'
                    }`}
                  >
                    {isAllowed ? (
                      <ShieldCheck className="h-6 w-6 text-[#F5F3FA]" aria-hidden="true" />
                    ) : (
                      <ShieldAlert className="h-6 w-6 text-[#E8B8C8]" aria-hidden="true" />
                    )}
                  </span>
                  <div>
                    <div className="font-heading text-2xl font-bold tracking-wide text-[#F5F3FA]">
                      {policyResult.decision}
                    </div>
                    <div className="text-xs text-[#B9A7E8]">
                      Risk Posture: {policyResult.riskFactor}
                    </div>
                  </div>
                </div>

                <p className="mt-4 text-sm font-medium text-[#F5F3FA]">
                  {policyResult.reason}
                </p>
                <p className="mt-2 text-xs leading-relaxed text-[#B9A7E8]/80">
                  {policyResult.explanation}
                </p>
              </div>

              <div className="mt-4 border-t border-white/10 pt-3 text-[11px] text-[#B9A7E8]/75">
                Context: {attributes.role} &middot; {attributes.device} &middot; {attributes.location} &middot; {attributes.time}
              </div>
            </div>
          </div>
        </GlassCard>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {ABAC_CARDS.map((card) => (
            <AbacAttributeCard key={card.title} card={card} />
          ))}
        </div>
      </div>
    </section>
  );
});

export default Abac;
