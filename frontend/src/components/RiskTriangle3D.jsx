import { memo, useEffect, useMemo, useRef, useState } from 'react';
import * as THREE from 'three';
import { Canvas, useFrame } from '@react-three/fiber';
import { Environment, Lightformer } from '@react-three/drei';
import { Shield } from 'lucide-react';
import CanvasErrorBoundary from './CanvasErrorBoundary';
import { hasWebGLSupport } from '../config/quality';
import { getRiskBandMeta } from '../config/rules';
import useIsMobile from '../hooks/useIsMobile';

const CAMERA_CFG = { position: [0, 0.1, 5.2], fov: 38, near: 0.1, far: 30 };

// Three canonical vertices for the MFBAS Security Triangle
const VERTICES = [
  [0, 1.45, 0],     // Top: Identity & Biometrics
  [-1.35, -1.0, 0], // Bottom Left: Vault & ABAC Guard
  [1.35, -1.0, 0],  // Bottom Right: Context & Correlation
];

function FallbackTriangleSvg({ bandMeta, axes }) {
  return (
    <div className="flex h-full w-full flex-col items-center justify-center p-4 text-center">
      <svg viewBox="0 0 180 156" className="h-36 w-40" aria-hidden="true">
        <defs>
          <linearGradient id="mfbasTriGrad" x1="0%" y1="0%" x2="100%" y2="100%">
            <stop offset="0%" stopColor="#B9A7E8" stopOpacity="0.6" />
            <stop offset="100%" stopColor={bandMeta.bar} stopOpacity="0.85" />
          </linearGradient>
        </defs>
        <polygon
          points="90,14 20,136 160,136"
          fill="rgba(42, 27, 78, 0.45)"
          stroke="url(#mfbasTriGrad)"
          strokeWidth="2.5"
          strokeLinejoin="round"
        />
        <circle cx="90" cy="14" r="6" fill="#DCD3FA" />
        <circle cx="20" cy="136" r="6" fill="#957CE0" />
        <circle cx="160" cy="136" r="6" fill={bandMeta.bar} />
      </svg>
      <p className="mt-1 text-[11px] font-medium text-[#B9A7E8]/80">
        Identity {axes.identity} &middot; Vault {axes.vault} &middot; Context {axes.context}
      </p>
    </div>
  );
}

function SecurityTriangleMesh({ pointerRef, scoreInt, bandColor, prefersReducedMotion }) {
  const rootRef = useRef(null);
  const coreRef = useRef(null);
  const nodesRef = useRef([]);
  const elapsedRef = useRef(0);

  const geos = useMemo(() => {
    const triPts = [
      new THREE.Vector3(...VERTICES[0]),
      new THREE.Vector3(...VERTICES[1]),
      new THREE.Vector3(...VERTICES[2]),
      new THREE.Vector3(...VERTICES[0]),
    ];
    const edgeGeo = new THREE.BufferGeometry().setFromPoints(triPts);

    // Center spokes connecting triangle apexes to center security core
    const spokePts = [
      new THREE.Vector3(0, 0.05, 0), new THREE.Vector3(...VERTICES[0]),
      new THREE.Vector3(0, 0.05, 0), new THREE.Vector3(...VERTICES[1]),
      new THREE.Vector3(0, 0.05, 0), new THREE.Vector3(...VERTICES[2]),
    ];
    const spokeGeo = new THREE.BufferGeometry().setFromPoints(spokePts);

    const nodeGeo = new THREE.OctahedronGeometry(0.24, 0);
    const coreGeo = new THREE.OctahedronGeometry(0.46, 0);
    const ringGeo = new THREE.TorusGeometry(1.56, 0.02, 12, 64);
    return { edgeGeo, spokeGeo, nodeGeo, coreGeo, ringGeo };
  }, []);

  const mats = useMemo(
    () => ({
      edge: new THREE.LineBasicMaterial({ color: '#B9A7E8', transparent: true, opacity: 0.78 }),
      spoke: new THREE.LineBasicMaterial({ color: '#6B4FBB', transparent: true, opacity: 0.55 }),
      node: new THREE.MeshPhysicalMaterial({
        color: new THREE.Color('#DCD3FA'),
        emissive: new THREE.Color('#2A1B4E'),
        emissiveIntensity: 0.45,
        roughness: 0.16,
        metalness: 0.15,
        transparent: true,
        opacity: 0.85,
        clearcoat: 1,
      }),
      core: new THREE.MeshPhysicalMaterial({
        color: new THREE.Color(bandColor),
        emissive: new THREE.Color('#2A1B4E'),
        emissiveIntensity: 0.5,
        roughness: 0.15,
        metalness: 0.12,
        transparent: true,
        opacity: 0.78,
        clearcoat: 1,
      }),
      ring: new THREE.MeshPhysicalMaterial({
        color: new THREE.Color('#957CE0'),
        roughness: 0.25,
        metalness: 0.15,
        transparent: true,
        opacity: 0.34,
      }),
    }),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    []
  );

  // Sync material core tint cleanly without rebuilding geometry
  useEffect(() => {
    mats.core.color.set(bandColor);
    mats.edge.color.set(scoreInt >= 60 ? bandColor : '#B9A7E8');
  }, [bandColor, mats, scoreInt]);

  useEffect(() => {
    return () => {
      Object.values(geos).forEach((g) => g.dispose());
      Object.values(mats).forEach((m) => m.dispose());
    };
  }, [geos, mats]);

  useFrame((_, rawDelta) => {
    const dt = Math.min(rawDelta, 0.05);
    elapsedRef.current += dt;
    const t = elapsedRef.current;

    const ptr = pointerRef.current || { x: 0, y: 0 };
    if (rootRef.current) {
      if (prefersReducedMotion) {
        rootRef.current.rotation.set(0, 0, 0);
      } else {
        const targetY = Math.sin(t * 0.45) * 0.24 + ptr.x * 0.32;
        const targetX = Math.cos(t * 0.35) * 0.1 + ptr.y * -0.22;
        rootRef.current.rotation.y += (targetY - rootRef.current.rotation.y) * Math.min(1, dt * 4.5);
        rootRef.current.rotation.x += (targetX - rootRef.current.rotation.x) * Math.min(1, dt * 4.5);
        rootRef.current.position.y = Math.sin(t * 1.1) * 0.06;
      }
    }

    if (coreRef.current && !prefersReducedMotion) {
      const pulseSpeed = scoreInt >= 80 ? 4.2 : scoreInt >= 40 ? 2.4 : 1.4;
      const pulse = 1 + Math.sin(t * pulseSpeed) * (scoreInt >= 60 ? 0.08 : 0.04);
      coreRef.current.scale.setScalar(pulse);
      coreRef.current.rotation.y = t * 0.6;
    }

    if (!prefersReducedMotion) {
      nodesRef.current.forEach((mesh, idx) => {
        if (!mesh) return;
        mesh.rotation.y = t * (0.5 + idx * 0.15);
        mesh.rotation.x = t * 0.35;
      });
    }
  });

  return (
    <>
      <Environment resolution={64} frames={1}>
        <Lightformer form="rect" intensity={2.2} color="#F5F3FA" position={[-4, 3, 4]} scale={[5, 5, 1]} />
        <Lightformer form="circle" intensity={2.0} color="#B9A7E8" position={[4, -2, 3]} scale={[4, 4, 1]} />
      </Environment>
      <ambientLight intensity={0.55} color="#B9A7E8" />
      <directionalLight position={[3, 5, 4]} intensity={1.3} color="#F5F3FA" />

      <group ref={rootRef}>
        <line geometry={geos.edgeGeo} material={mats.edge} />
        <lineSegments geometry={geos.spokeGeo} material={mats.spoke} />
        <mesh ref={coreRef} position={[0, 0.05, 0]} geometry={geos.coreGeo} material={mats.core} />
        <mesh geometry={geos.ringGeo} material={mats.ring} rotation={[Math.PI * 0.35, 0.15, 0]} />
        {VERTICES.map((pos, idx) => (
          <mesh
            key={pos.join(',')}
            ref={(el) => {
              nodesRef.current[idx] = el;
            }}
            position={pos}
            geometry={geos.nodeGeo}
            material={mats.node}
          />
        ))}
      </group>
    </>
  );
}

/**
 * Phase B Animated 3D Security Triangle Hero Widget
 * - Visualizes Identity (Auth/Biometrics), Vault (ABAC/ClamAV), and Context (Device/IPinfo/Correlation)
 * - Zero setState on pointer move or animation frames; pauses offscreen & when tab is hidden
 */
const RiskTriangle3D = memo(function RiskTriangle3D({
  scoreInt = 0,
  axes = { identity: 0, vault: 0, context: 0 },
}) {
  const { isMobile, isTouch, prefersReducedMotion } = useIsMobile();
  const [webGLOk] = useState(() => hasWebGLSupport());
  const [inView, setInView] = useState(true);
  const [tabHidden, setTabHidden] = useState(
    () => typeof document !== 'undefined' && document.hidden
  );

  const containerRef = useRef(null);
  const pointerRef = useRef({ x: 0, y: 0 });
  const glRef = useRef(null);

  const bandMeta = getRiskBandMeta(scoreInt);

  useEffect(() => {
    const onVis = () => setTabHidden(document.hidden);
    document.addEventListener('visibilitychange', onVis);
    return () => {
      document.removeEventListener('visibilitychange', onVis);
      glRef.current?.dispose?.();
      glRef.current = null;
    };
  }, []);

  useEffect(() => {
    const el = containerRef.current;
    if (!el || typeof IntersectionObserver === 'undefined') return undefined;
    const obs = new IntersectionObserver(
      (entries) => {
        if (entries[0]) {
          setInView(entries[0].isIntersecting);
        }
      },
      { threshold: 0.1 }
    );
    obs.observe(el);
    return () => obs.disconnect();
  }, []);

  const handlePointerMove = (e) => {
    if (isTouch || prefersReducedMotion || !containerRef.current) return;
    const rect = containerRef.current.getBoundingClientRect();
    if (!rect.width || !rect.height) return;
    pointerRef.current.x = ((e.clientX - rect.left) / rect.width - 0.5) * 2;
    pointerRef.current.y = ((e.clientY - rect.top) / rect.height - 0.5) * 2;
  };

  const handlePointerLeave = () => {
    pointerRef.current.x = 0;
    pointerRef.current.y = 0;
  };

  const axisRows = [
    { key: 'identity', label: 'Identity & Biometrics', hint: 'Keystroke · OTP · Auth', val: axes?.identity || 0 },
    { key: 'vault', label: 'Vault & ABAC Shield', hint: 'ClamAV · 6 Policies', val: axes?.vault || 0 },
    { key: 'context', label: 'Context & Correlation', hint: 'Device · IPinfo · Burst', val: axes?.context || 0 },
  ];

  return (
    <div className="glass-tile rounded-2xl border border-[#B9A7E8]/28 bg-[#120C22]/85 p-4">
      <div className="mb-2 flex items-center justify-between gap-2">
        <span className="flex items-center gap-1.5 text-[10px] font-semibold tracking-[0.14em] text-[#B9A7E8] uppercase">
          <Shield className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>Security Triangle</span>
        </span>
        <span className={`rounded-full border px-2 py-0.5 text-[10px] font-bold uppercase ${bandMeta.border} ${bandMeta.bg} ${bandMeta.text}`}>
          {bandMeta.label}
        </span>
      </div>

      <div
        ref={containerRef}
        onMouseMove={handlePointerMove}
        onMouseLeave={handlePointerLeave}
        className="relative h-52 w-full overflow-hidden rounded-xl border border-white/10 bg-[#07050D]/90"
      >
        {webGLOk ? (
          <CanvasErrorBoundary>
            <Canvas
              dpr={isMobile ? 1 : [1, 1.5]}
              frameloop={tabHidden || prefersReducedMotion || !inView ? 'demand' : 'always'}
              camera={CAMERA_CFG}
              gl={{ antialias: !isMobile, alpha: true, powerPreference: 'high-performance' }}
              onCreated={({ gl }) => {
                glRef.current = gl;
              }}
            >
              <SecurityTriangleMesh
                pointerRef={pointerRef}
                scoreInt={scoreInt}
                bandColor={bandMeta.bar}
                prefersReducedMotion={prefersReducedMotion}
              />
            </Canvas>
          </CanvasErrorBoundary>
        ) : (
          <FallbackTriangleSvg bandMeta={bandMeta} axes={axes} />
        )}
      </div>

      {/* 3-Axis Quantitative Breakdown Bars (GPU scaleX only) */}
      <div className="mt-3 space-y-2">
        {axisRows.map((row) => {
          const pct = Math.max(0.03, Math.min(1, Number(row.val || 0) / 100));
          return (
            <div key={row.key}>
              <div className="flex items-center justify-between text-[11px]">
                <span className="font-medium text-[#F5F3FA]">{row.label}</span>
                <span className="font-mono text-[#DCD3FA]">{row.val} pts</span>
              </div>
              <div className="mt-1 h-1.5 w-full overflow-hidden rounded-full bg-[#2A1B4E]/75">
                <div
                  className="h-full w-full origin-left rounded-full transition-transform duration-300"
                  style={{
                    backgroundColor: bandMeta.bar,
                    transform: `scaleX(${pct})`,
                  }}
                />
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
});

export default RiskTriangle3D;
