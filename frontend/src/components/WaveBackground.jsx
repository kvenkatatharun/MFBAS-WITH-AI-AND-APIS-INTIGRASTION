import { useEffect, useMemo, useRef, useState } from 'react';
import * as THREE from 'three';
import { Canvas, useFrame, useThree } from '@react-three/fiber';
import { PerformanceMonitor } from '@react-three/drei';
import CanvasErrorBoundary, { WebGLFallbackBackground } from './CanvasErrorBoundary';
import { hasWebGLSupport } from '../config/quality';
import Scene3D from './Scene3D';
import useIsMobile from '../hooks/useIsMobile';

const CAMERA_CONFIG = { position: [0, 1.85, 9.2], fov: 46, near: 0.1, far: 75 };
const BG_COLOR = ['#07050D'];
const FOG_ARGS = ['#07050D', 0.044];

// Pure vertex-driven multi-layer sine wave + Hero shockwave ripple
const WAVE_VERTEX_SHADER = /* glsl */ `
  uniform float uTime;
  uniform float uShockTime;
  uniform float uShockStrength;

  varying float vElevation;
  varying float vShockRing;
  varying vec3 vWorldPos;
  varying vec3 vNormalApprox;

  float waveHeight(vec2 pos, float t, float shockT, float shockAmp) {
    float w1 = sin(pos.x * 0.24 + t * 0.72) * 0.62;
    float w2 = cos(pos.y * 0.21 - t * 0.56) * 0.58;
    float w3 = sin((pos.x * 0.32 + pos.y * 0.26) + t * 0.95) * 0.34;
    float radius = length(pos - vec2(0.0, 2.5));
    float waveFront = shockT * 18.0;
    float ringEnv = exp(-pow(radius - waveFront, 2.0) * 0.22) * exp(-shockT * 0.65);
    float shock = sin((radius - waveFront) * 1.8) * ringEnv * shockAmp;
    return w1 + w2 + w3 + shock;
  }

  void main() {
    vec3 displaced = position;
    vec2 planePos = position.xy;
    float h = waveHeight(planePos, uTime, uShockTime, uShockStrength);
    displaced.z += h;

    float eps = 0.2;
    float hx = waveHeight(planePos + vec2(eps, 0.0), uTime, uShockTime, uShockStrength);
    float hy = waveHeight(planePos + vec2(0.0, eps), uTime, uShockTime, uShockStrength);
    vec3 calcNormal = normalize(vec3(h - hx, h - hy, eps));

    vElevation = h;
    float r = length(planePos - vec2(0.0, 2.5));
    vShockRing = exp(-pow(r - uShockTime * 18.0, 2.0) * 0.25) * exp(-uShockTime * 0.7) * uShockStrength;

    vec4 worldPosition = modelMatrix * vec4(displaced, 1.0);
    vWorldPos = worldPosition.xyz;
    vNormalApprox = normalize(mat3(modelMatrix) * calcNormal);
    gl_Position = projectionMatrix * viewMatrix * worldPosition;
  }
`;

const WAVE_FRAGMENT_SHADER = /* glsl */ `
  uniform vec3 uColorBlack;
  uniform vec3 uColorDeepPurple;
  uniform vec3 uColorRoyalPurple;
  uniform vec3 uColorLavender;
  uniform vec3 uFogColor;
  uniform float uFogDensity;

  varying float vElevation;
  varying float vShockRing;
  varying vec3 vWorldPos;
  varying vec3 vNormalApprox;

  void main() {
    float elevNorm = clamp((vElevation + 1.5) / 3.0, 0.0, 1.0);
    vec3 baseColor = mix(uColorBlack, uColorDeepPurple, smoothstep(0.08, 0.62, elevNorm));
    baseColor = mix(baseColor, uColorRoyalPurple, smoothstep(0.55, 0.98, elevNorm) * 0.55);

    vec3 viewDir = normalize(cameraPosition - vWorldPos);
    vec3 lightDir = normalize(vec3(-0.35, 0.75, 0.55));
    vec3 halfVec = normalize(lightDir + viewDir);

    float fresnel = pow(1.0 - max(dot(vNormalApprox, viewDir), 0.0), 3.0);
    float spec = pow(max(dot(vNormalApprox, halfVec), 0.0), 32.0);

    vec3 finalColor = baseColor;
    finalColor += uColorLavender * spec * 0.4;
    finalColor += uColorRoyalPurple * fresnel * 0.34;
    finalColor += uColorLavender * vShockRing * 0.3;

    float dist = length(cameraPosition - vWorldPos);
    float fogFactor = 1.0 - exp(-pow(dist * uFogDensity, 2.0));
    gl_FragColor = vec4(mix(finalColor, uFogColor, clamp(fogFactor, 0.0, 1.0)), 1.0);
  }
`;

const DUST_VERTEX_SHADER = /* glsl */ `
  attribute float aScale;
  attribute vec3 aColor;
  varying vec3 vColor;
  varying float vAlpha;

  void main() {
    vColor = aColor;
    vec4 mvPosition = modelViewMatrix * vec4(position, 1.0);
    float dist = max(1.0, -mvPosition.z);
    vAlpha = clamp(1.1 - dist / 28.0, 0.15, 0.85);
    gl_PointSize = aScale * (110.0 / dist);
    gl_Position = projectionMatrix * mvPosition;
  }
`;

const DUST_FRAGMENT_SHADER = /* glsl */ `
  varying vec3 vColor;
  varying float vAlpha;

  void main() {
    float d = length(gl_PointCoord - vec2(0.5));
    if (d > 0.5) discard;
    float radial = smoothstep(0.5, 0.04, d);
    gl_FragColor = vec4(vColor, radial * vAlpha * 0.72);
  }
`;

/**
 * Single Wave Shader Plane (64x64 desktop, 32x32 mobile, zero JS vertex loops)
 */
function ShaderWavePlane({ segments, prefersReducedMotion }) {
  const materialRef = useRef(null);
  const shockActiveRef = useRef(false);
  const shockElapsedRef = useRef(0);

  const geometry = useMemo(
    () => new THREE.PlaneGeometry(56, 62, segments, segments),
    [segments]
  );

  const uniforms = useMemo(
    () => ({
      uTime: { value: 0 },
      uShockTime: { value: 0 },
      uShockStrength: { value: 0 },
      uColorBlack: { value: new THREE.Color('#07050D') },
      uColorDeepPurple: { value: new THREE.Color('#2A1B4E') },
      uColorRoyalPurple: { value: new THREE.Color('#6B4FBB') },
      uColorLavender: { value: new THREE.Color('#B9A7E8') },
      uFogColor: { value: new THREE.Color('#07050D') },
      uFogDensity: { value: 0.044 },
    }),
    []
  );

  useEffect(() => () => geometry.dispose(), [geometry]);

  useEffect(() => {
    const triggerShock = () => {
      if (prefersReducedMotion) return;
      shockActiveRef.current = true;
      shockElapsedRef.current = 0;
      if (materialRef.current) {
        materialRef.current.uniforms.uShockStrength.value = 1.15;
      }
    };
    window.addEventListener('mfbas:shockwave', triggerShock);
    return () => window.removeEventListener('mfbas:shockwave', triggerShock);
  }, [prefersReducedMotion]);

  useFrame((_, delta) => {
    const mat = materialRef.current;
    if (!mat) return;
    if (!prefersReducedMotion) mat.uniforms.uTime.value += delta;

    if (shockActiveRef.current) {
      shockElapsedRef.current += delta * 0.9;
      mat.uniforms.uShockTime.value = shockElapsedRef.current;
      if (shockElapsedRef.current > 3.0) {
        shockActiveRef.current = false;
        mat.uniforms.uShockStrength.value = 0;
      }
    }
  });

  return (
    <mesh position={[0, -2.55, -8]} rotation={[-Math.PI / 2.22, 0, 0]} geometry={geometry}>
      <shaderMaterial
        ref={materialRef}
        uniforms={uniforms}
        vertexShader={WAVE_VERTEX_SHADER}
        fragmentShader={WAVE_FRAGMENT_SHADER}
      />
    </mesh>
  );
}

/**
 * Single BufferGeometry Dust Particles (<=360 desktop, <=120 mobile)
 */
function DustParticles({ count, isMobile, prefersReducedMotion }) {
  const pointsRef = useRef(null);

  const geometry = useMemo(() => {
    const geo = new THREE.BufferGeometry();
    const pos = new Float32Array(count * 3);
    const col = new Float32Array(count * 3);
    const scl = new Float32Array(count);

    const cLavender = new THREE.Color('#B9A7E8');
    const cWhite = new THREE.Color('#F5F3FA');
    const cPurple = new THREE.Color('#6B4FBB');

    for (let i = 0; i < count; i += 1) {
      const i3 = i * 3;
      const r1 = (Math.sin(i * 12.9898) * 43758.5453) % 1;
      const r2 = (Math.sin(i * 78.233) * 43758.5453) % 1;
      const r3 = (Math.sin(i * 45.164) * 43758.5453) % 1;
      const u1 = r1 < 0 ? r1 + 1 : r1;
      const u2 = r2 < 0 ? r2 + 1 : r2;
      const u3 = r3 < 0 ? r3 + 1 : r3;

      pos[i3] = (u1 - 0.5) * 24;
      pos[i3 + 1] = u2 * 8.5 - 2.0;
      pos[i3 + 2] = 7.5 - u3 * 28;
      scl[i] = isMobile ? 0.65 + u1 * 0.8 : 0.75 + u2 * 1.1;

      const c = i % 3 === 0 ? cWhite : i % 2 === 0 ? cLavender : cPurple;
      col[i3] = c.r;
      col[i3 + 1] = c.g;
      col[i3 + 2] = c.b;
    }

    geo.setAttribute('position', new THREE.BufferAttribute(pos, 3));
    geo.setAttribute('aColor', new THREE.BufferAttribute(col, 3));
    geo.setAttribute('aScale', new THREE.BufferAttribute(scl, 1));
    return geo;
  }, [count, isMobile]);

  const material = useMemo(
    () =>
      new THREE.ShaderMaterial({
        vertexShader: DUST_VERTEX_SHADER,
        fragmentShader: DUST_FRAGMENT_SHADER,
        transparent: true,
        depthWrite: false,
        blending: THREE.AdditiveBlending,
      }),
    []
  );

  useEffect(
    () => () => {
      geometry.dispose();
      material.dispose();
    },
    [geometry, material]
  );

  useFrame((_, delta) => {
    if (!pointsRef.current || prefersReducedMotion) return;
    pointsRef.current.rotation.y += delta * 0.014;
  });

  return <points ref={pointsRef} geometry={geometry} material={material} />;
}

/**
 * Triggers demand-mode invalidation on scroll/resize when reduced motion is enabled.
 */
function DemandInvalidator({ enabled }) {
  const { invalidate } = useThree();

  useEffect(() => {
    if (!enabled) return undefined;
    const handleEvent = () => invalidate();
    window.addEventListener('scroll', handleEvent, { passive: true });
    window.addEventListener('resize', handleEvent, { passive: true });
    return () => {
      window.removeEventListener('scroll', handleEvent);
      window.removeEventListener('resize', handleEvent);
    };
  }, [enabled, invalidate]);

  return null;
}

/**
 * Single Global R3F Canvas Background
 * - Wrapped in WebGL support check & CanvasErrorBoundary with CSS gradient fallback
 * - Pauses rendering on document.hidden and uses PerformanceMonitor to step DPR down
 */
export default function WaveBackground({ mouseRef }) {
  const { isMobile, prefersReducedMotion, quality, dpr } = useIsMobile();
  const [webGLOk] = useState(() => hasWebGLSupport());
  const [tabHidden, setTabHidden] = useState(
    () => typeof document !== 'undefined' && document.hidden
  );
  const [dprDeclined, setDprDeclined] = useState(false);

  const adaptiveDpr = dprDeclined ? 1 : dpr;

  useEffect(() => {
    const onVis = () => setTabHidden(document.hidden);
    document.addEventListener('visibilitychange', onVis);
    return () => document.removeEventListener('visibilitychange', onVis);
  }, []);

  const glConfig = useMemo(
    () => ({
      antialias: !isMobile && quality.antialias,
      alpha: false,
      powerPreference: 'high-performance',
      toneMapping: THREE.ACESFilmicToneMapping,
      toneMappingExposure: 1.04,
    }),
    [isMobile, quality.antialias]
  );

  if (!webGLOk) {
    return <WebGLFallbackBackground />;
  }

  const demandOnly = tabHidden || prefersReducedMotion;

  return (
    <CanvasErrorBoundary>
      <div
        aria-hidden="true"
        className="pointer-events-none fixed inset-0 z-0 overflow-hidden bg-[#07050D]"
      >
        <Canvas
          dpr={adaptiveDpr}
          frameloop={demandOnly ? 'demand' : 'always'}
          camera={CAMERA_CONFIG}
          gl={glConfig}
        >
          <color attach="background" args={BG_COLOR} />
          <fogExp2 attach="fog" args={FOG_ARGS} />

          <PerformanceMonitor
            onDecline={() => setDprDeclined(true)}
            onIncline={() => setDprDeclined(false)}
          />
          <DemandInvalidator enabled={demandOnly} />

          <ShaderWavePlane
            segments={isMobile ? 32 : quality.waveSegments}
            prefersReducedMotion={prefersReducedMotion}
          />
          <DustParticles
            count={isMobile ? 120 : quality.particleCount}
            isMobile={isMobile}
            prefersReducedMotion={prefersReducedMotion}
          />
          <Scene3D
            mouseRef={mouseRef}
            quality={quality}
            isMobile={isMobile}
            prefersReducedMotion={prefersReducedMotion}
          />
        </Canvas>
      </div>
    </CanvasErrorBoundary>
  );
}
