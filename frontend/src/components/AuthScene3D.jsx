import { memo, useEffect, useMemo, useRef, useState } from 'react';
import * as THREE from 'three';
import { Canvas, useFrame } from '@react-three/fiber';
import { Environment, Float, Lightformer } from '@react-three/drei';
import CanvasErrorBoundary, { WebGLFallbackBackground } from './CanvasErrorBoundary';
import { hasWebGLSupport } from '../config/quality';
import useIsMobile from '../hooks/useIsMobile';

const AUTH_CAMERA = { position: [0, 0.4, 7.6], fov: 42, near: 0.1, far: 45 };
const BG_ARGS = ['#07050D'];

const KEY_OFFSETS = [
  [-2.6, 1.4, -1.6],
  [2.5, 1.2, -1.2],
  [-2.9, -1.1, -0.8],
  [2.8, -1.2, -1.5],
  [0.0, 2.2, -2.4],
  [-1.6, -1.8, -1.8],
  [1.8, 1.9, -2.0],
  [0.0, -2.1, -1.5],
];

/**
 * Calm rotating glass shield + instanced floating keys + soft bokeh particles (<250).
 * No MeshTransmissionMaterial and no Bloom for locked 60fps.
 */
function AuthSceneContent({ mouseRef, isMobile, prefersReducedMotion, transitionImpulse = 0 }) {
  const parallaxRef = useRef(null);
  const shieldRef = useRef(null);
  const ringRef = useRef(null);
  const keysInstRef = useRef(null);
  const particlesRef = useRef(null);
  const driftRef = useRef(0);

  // Subtle camera/scene drift pulse whenever user switches route or login gateway
  useEffect(() => {
    if (prefersReducedMotion || !transitionImpulse) return;
    driftRef.current = transitionImpulse % 2 === 0 ? 0.14 : -0.14;
  }, [transitionImpulse, prefersReducedMotion]);

  const particleCount = isMobile ? 100 : 220;

  const geometries = useMemo(
    () => ({
      shield: new THREE.OctahedronGeometry(1.3, 0),
      core: new THREE.IcosahedronGeometry(0.68, 0),
      ring: new THREE.TorusGeometry(2.1, 0.032, 14, 64),
      keycap: new THREE.BoxGeometry(0.46, 0.12, 0.44),
      particles: (() => {
        const geo = new THREE.BufferGeometry();
        const pos = new Float32Array(particleCount * 3);
        for (let i = 0; i < particleCount; i += 1) {
          const i3 = i * 3;
          const s1 = (Math.sin(i * 19.31) * 43758.54) % 1;
          const s2 = (Math.sin(i * 71.17) * 43758.54) % 1;
          const s3 = (Math.sin(i * 43.91) * 43758.54) % 1;
          pos[i3] = ((s1 < 0 ? s1 + 1 : s1) - 0.5) * 14;
          pos[i3 + 1] = ((s2 < 0 ? s2 + 1 : s2) - 0.5) * 9;
          pos[i3 + 2] = -1 - (s3 < 0 ? s3 + 1 : s3) * 8;
        }
        geo.setAttribute('position', new THREE.BufferAttribute(pos, 3));
        return geo;
      })(),
    }),
    [particleCount]
  );

  const materials = useMemo(
    () => ({
      glass: new THREE.MeshPhysicalMaterial({
        color: new THREE.Color('#D7CDF8'),
        emissive: new THREE.Color('#2A1B4E'),
        emissiveIntensity: 0.45,
        roughness: 0.14,
        metalness: 0.12,
        transparent: true,
        opacity: 0.34,
        clearcoat: 1,
        clearcoatRoughness: 0.08,
        envMapIntensity: 1.5,
        depthWrite: false,
      }),
      wire: new THREE.MeshStandardMaterial({
        color: '#6B4FBB',
        emissive: '#2A1B4E',
        emissiveIntensity: 0.7,
        wireframe: true,
        transparent: true,
        opacity: 0.5,
      }),
      keyMat: new THREE.MeshPhysicalMaterial({
        color: new THREE.Color('#8D73D8'),
        emissive: new THREE.Color('#2A1B4E'),
        emissiveIntensity: 0.4,
        roughness: 0.2,
        metalness: 0.18,
        transparent: true,
        opacity: 0.58,
      }),
      particleMat: new THREE.PointsMaterial({
        size: 0.055,
        color: '#B9A7E8',
        transparent: true,
        opacity: 0.55,
        sizeAttenuation: true,
        depthWrite: false,
      }),
    }),
    []
  );

  useEffect(() => {
    const inst = keysInstRef.current;
    if (inst) {
      const dummy = new THREE.Object3D();
      KEY_OFFSETS.forEach(([x, y, z], i) => {
        dummy.position.set(x, y, z);
        dummy.rotation.set(0.35 + i * 0.12, i * 0.4, 0.18);
        dummy.updateMatrix();
        inst.setMatrixAt(i, dummy.matrix);
      });
      inst.instanceMatrix.needsUpdate = true;
    }

    return () => {
      Object.values(geometries).forEach((g) => g.dispose());
      Object.values(materials).forEach((m) => m.dispose());
    };
  }, [geometries, materials]);

  useFrame((_, delta) => {
    if (prefersReducedMotion) return;
    if (shieldRef.current) shieldRef.current.rotation.y += delta * 0.2;
    if (ringRef.current) ringRef.current.rotation.z -= delta * 0.16;
    if (particlesRef.current) particlesRef.current.rotation.y += delta * 0.015;

    if (parallaxRef.current && mouseRef?.current) {
      driftRef.current = THREE.MathUtils.damp(driftRef.current, 0, 2.4, delta);
      parallaxRef.current.rotation.y = THREE.MathUtils.damp(
        parallaxRef.current.rotation.y,
        mouseRef.current.nx * 0.09 + driftRef.current,
        3.5,
        delta
      );
      parallaxRef.current.rotation.x = THREE.MathUtils.damp(
        parallaxRef.current.rotation.x,
        -mouseRef.current.ny * 0.06,
        3.5,
        delta
      );
    }
  });

  return (
    <>
      <Environment resolution={64} frames={1}>
        <Lightformer
          form="ring"
          intensity={2.0}
          color="#B9A7E8"
          position={[0, 5, 4]}
          rotation={[Math.PI / 2, 0, 0]}
          scale={[7, 7, 1]}
        />
      </Environment>

      <ambientLight intensity={0.48} color="#B9A7E8" />
      <directionalLight position={[4, 6, 5]} intensity={1.25} color="#F5F3FA" />
      <pointLight position={[-4, -2, 2]} intensity={1.9} color="#6B4FBB" />

      <group ref={parallaxRef}>
        <Float speed={1.2} rotationIntensity={0.22} floatIntensity={0.4}>
          <group ref={shieldRef} scale={isMobile ? 0.9 : 1.15}>
            <mesh geometry={geometries.shield} material={materials.glass} />
            <mesh geometry={geometries.core} material={materials.wire} />
          </group>
          <mesh
            ref={ringRef}
            geometry={geometries.ring}
            material={materials.glass}
            rotation={[Math.PI * 0.38, 0.25, 0]}
          />
        </Float>

        <instancedMesh
          ref={keysInstRef}
          args={[geometries.keycap, materials.keyMat, KEY_OFFSETS.length]}
        />
        <points ref={particlesRef} geometry={geometries.particles} material={materials.particleMat} />
      </group>
    </>
  );
}

/**
 * Calm, Single-Canvas 3D Background for /auth and /reset-password
 */
const AuthScene3D = memo(function AuthScene3D({ mouseRef, transitionImpulse = 0 }) {
  const { isMobile, prefersReducedMotion } = useIsMobile();
  const [webGLOk] = useState(() => hasWebGLSupport());
  const [tabHidden, setTabHidden] = useState(
    () => typeof document !== 'undefined' && document.hidden
  );
  const glRef = useRef(null);

  useEffect(() => {
    const onVis = () => setTabHidden(document.hidden);
    document.addEventListener('visibilitychange', onVis);
    return () => {
      document.removeEventListener('visibilitychange', onVis);
      // Release WebGL renderer cleanly when unmounting R3F canvas
      glRef.current?.dispose?.();
      glRef.current = null;
    };
  }, []);

  const glConfig = useMemo(
    () => ({
      antialias: !isMobile,
      alpha: false,
      powerPreference: 'high-performance',
    }),
    [isMobile]
  );

  if (!webGLOk) return <WebGLFallbackBackground />;

  return (
    <CanvasErrorBoundary>
      <div aria-hidden="true" className="pointer-events-none fixed inset-0 z-0 bg-[#07050D]">
        <Canvas
          dpr={isMobile ? 1 : [1, 1.5]}
          frameloop={tabHidden || prefersReducedMotion ? 'demand' : 'always'}
          camera={AUTH_CAMERA}
          gl={glConfig}
          onCreated={({ gl }) => {
            glRef.current = gl;
          }}
        >
          <color attach="background" args={BG_ARGS} />
          <AuthSceneContent
            mouseRef={mouseRef}
            isMobile={isMobile}
            prefersReducedMotion={prefersReducedMotion}
            transitionImpulse={transitionImpulse}
          />
        </Canvas>
      </div>
    </CanvasErrorBoundary>
  );
});

export default AuthScene3D;
