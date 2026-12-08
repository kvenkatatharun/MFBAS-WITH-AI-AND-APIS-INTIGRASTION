import { useEffect, useMemo, useRef } from 'react';
import * as THREE from 'three';
import { useFrame, useThree } from '@react-three/fiber';
import { Environment, Float, Lightformer } from '@react-three/drei';
import { COLORS, SECTION_LIGHT_HEX } from '../config/theme';

const SECTION_LIGHTS = SECTION_LIGHT_HEX.map((hex) => new THREE.Color(hex));

// Instanced 3D laptop keyboard layout (36 keys rendered in ONE draw call)
const KEY_POSITIONS = (() => {
  const coords = [];
  const rows = [10, 10, 9, 7];
  rows.forEach((count, r) => {
    const pitch = 0.21;
    const width = (count - 1) * pitch;
    for (let c = 0; c < count; c += 1) {
      coords.push([-width * 0.5 + c * pitch, 0.06, -0.32 + r * 0.21]);
    }
  });
  return coords;
})();

/**
 * Creates reusable fake-glass MeshPhysicalMaterial (NO transmission pass, NO bloom)
 * using Fresnel-like clearcoat, opacity, roughness, and envMap reflection.
 */
function createFakeGlassMaterial({ color = '#CFC3F2', opacity = 0.34, emissive = '#2A1B4E' } = {}) {
  return new THREE.MeshPhysicalMaterial({
    color: new THREE.Color(color),
    emissive: new THREE.Color(emissive),
    emissiveIntensity: 0.45,
    metalness: 0.12,
    roughness: 0.14,
    transparent: true,
    opacity,
    ior: 1.45,
    reflectivity: 0.9,
    clearcoat: 1,
    clearcoatRoughness: 0.08,
    envMapIntensity: 1.55,
    depthWrite: false,
  });
}

/**
 * Hero Centerpiece: Rotating Fake-Glass Crystal & Orbiting Rings
 */
function HeroCrystal({ isMobile, geometries, materials }) {
  const crystalRef = useRef(null);
  const ringARef = useRef(null);
  const ringBRef = useRef(null);

  useFrame((_, delta) => {
    if (crystalRef.current) {
      crystalRef.current.rotation.y += delta * 0.22;
      crystalRef.current.rotation.x += delta * 0.06;
    }
    if (ringARef.current) {
      ringARef.current.rotation.z += delta * 0.24;
      ringARef.current.rotation.x += delta * 0.1;
    }
    if (ringBRef.current) {
      ringBRef.current.rotation.y -= delta * 0.18;
    }
  });

  const scale = isMobile ? 1.0 : 1.32;

  return (
    <group position={[0, 0.35, 0.4]} scale={scale}>
      <Float speed={1.3} rotationIntensity={0.25} floatIntensity={0.45}>
        <group ref={crystalRef}>
          <mesh geometry={geometries.octa} material={materials.glassMain} scale={1.15} />
          <mesh geometry={geometries.ico} material={materials.wireCore} scale={0.55} />
        </group>
        <mesh
          ref={ringARef}
          geometry={geometries.torusA}
          material={materials.glassRing}
          rotation={[Math.PI * 0.36, 0.2, 0]}
        />
        <mesh
          ref={ringBRef}
          geometry={geometries.torusB}
          material={materials.glassRing}
          rotation={[-Math.PI * 0.28, -0.45, 0.2]}
        />
      </Float>
    </group>
  );
}

/**
 * Keystroke Zone 3D Laptop:
 * All 36 keyboard keys rendered with ONE InstancedMesh (1 draw call).
 */
function InstancedLaptop3D({ scrollSmoothRef, geometries, materials }) {
  const groupRef = useRef(null);
  const lidRef = useRef(null);
  const keysMeshRef = useRef(null);
  const activeIndexRef = useRef(-1);
  const dummy = useMemo(() => new THREE.Object3D(), []);
  const restColor = useMemo(() => new THREE.Color('#6B4FBB'), []);
  const activeColor = useMemo(() => new THREE.Color('#F5F3FA'), []);

  // Populate all 36 instanced key transforms once on mount
  useEffect(() => {
    const inst = keysMeshRef.current;
    if (!inst) return;
    KEY_POSITIONS.forEach(([x, y, z], idx) => {
      dummy.position.set(x, y, z);
      dummy.scale.set(1, 1, 1);
      dummy.updateMatrix();
      inst.setMatrixAt(idx, dummy.matrix);
      inst.setColorAt(idx, restColor);
    });
    inst.instanceMatrix.needsUpdate = true;
    if (inst.instanceColor) inst.instanceColor.needsUpdate = true;
  }, [dummy, restColor]);

  // Listen for live key events from Keystroke.jsx without React re-renders
  useEffect(() => {
    const handleKeyPulse = (event) => {
      const inst = keysMeshRef.current;
      if (!inst) return;
      const code = event.detail?.label || '';
      const nextIdx = code
        ? Math.abs(code.charCodeAt(0) * 7) % KEY_POSITIONS.length
        : -1;

      if (activeIndexRef.current >= 0) {
        const [ox, oy, oz] = KEY_POSITIONS[activeIndexRef.current];
        dummy.position.set(ox, oy, oz);
        dummy.updateMatrix();
        inst.setMatrixAt(activeIndexRef.current, dummy.matrix);
        inst.setColorAt(activeIndexRef.current, restColor);
      }

      if (nextIdx >= 0) {
        const [nx, ny, nz] = KEY_POSITIONS[nextIdx];
        dummy.position.set(nx, ny - 0.025, nz);
        dummy.updateMatrix();
        inst.setMatrixAt(nextIdx, dummy.matrix);
        inst.setColorAt(nextIdx, activeColor);
      }

      activeIndexRef.current = nextIdx;
      inst.instanceMatrix.needsUpdate = true;
      if (inst.instanceColor) inst.instanceColor.needsUpdate = true;
    };

    window.addEventListener('mfbas:keypress-3d', handleKeyPulse);
    return () => window.removeEventListener('mfbas:keypress-3d', handleKeyPulse);
  }, [activeColor, dummy, restColor]);

  useFrame((_, delta) => {
    const open = THREE.MathUtils.clamp((scrollSmoothRef.current - 0.12) * 3.5, 0.1, 1);
    if (lidRef.current) {
      const target = -Math.PI * 0.08 - open * 1.65;
      lidRef.current.rotation.x = THREE.MathUtils.lerp(lidRef.current.rotation.x, target, delta * 6);
    }
    if (groupRef.current) {
      groupRef.current.rotation.y += delta * 0.12;
    }
  });

  return (
    <group ref={groupRef} position={[1.7, -0.3, -5.2]} rotation={[0.24, -0.38, 0]} scale={0.78}>
      <mesh geometry={geometries.laptopBase} material={materials.glassDark} />
      <instancedMesh
        ref={keysMeshRef}
        args={[geometries.keycap, materials.keycapMat, KEY_POSITIONS.length]}
      />
      <group ref={lidRef} position={[0, 0.06, -0.78]}>
        <mesh
          geometry={geometries.laptopLid}
          material={materials.glassMain}
          position={[0, 0, 0.78]}
        />
      </group>
    </group>
  );
}

/**
 * Risk & Malware Zone 3D Shield Globe with Orbiting Threat Nodes
 */
function RiskGlobeShield({ isMobile, geometries, materials }) {
  const globeRef = useRef(null);
  const orbitRef = useRef(null);

  useFrame((_, delta) => {
    if (globeRef.current) globeRef.current.rotation.y += delta * 0.18;
    if (orbitRef.current) orbitRef.current.rotation.y -= delta * 0.34;
  });

  const nodes = useMemo(() => {
    const count = isMobile ? 3 : 5;
    return Array.from({ length: count }, (_, i) => {
      const a = (i / count) * Math.PI * 2;
      return {
        pos: [Math.cos(a) * 2.25, Math.sin(a * 2) * 0.5, Math.sin(a) * 2.25],
        threat: i % 2 === 0,
      };
    });
  }, [isMobile]);

  return (
    <group position={[0, 0.25, -16.6]} scale={isMobile ? 0.95 : 1.25}>
      <group ref={globeRef}>
        <mesh geometry={geometries.globe} material={materials.glassMain} />
        <mesh geometry={geometries.globe} material={materials.wireCore} scale={1.06} />
      </group>
      <group ref={orbitRef}>
        <mesh
          geometry={geometries.torusB}
          material={materials.glassRing}
          rotation={[Math.PI * 0.42, 0.2, 0]}
        />
        {nodes.map((n, idx) => (
          <mesh
            key={idx}
            position={n.pos}
            geometry={geometries.nodeSphere}
            material={n.threat ? materials.threatNode : materials.safeNode}
          />
        ))}
      </group>
    </group>
  );
}

/**
 * Global Scene Controller inside the Single Canvas
 * - Creates all shared geometries & materials once via useMemo and disposes on unmount
 * - Drives smooth scroll-linked camera path & mouse parallax without React state
 */
export default function Scene3D({ mouseRef, quality, isMobile, prefersReducedMotion }) {
  const { camera } = useThree();
  const parallaxRef = useRef(null);
  const accentLightRef = useRef(null);
  const scrollSmoothRef = useRef(0);
  const lookTarget = useMemo(() => new THREE.Vector3(), []);
  const tempCamPos = useMemo(() => new THREE.Vector3(), []);
  const tempLookPos = useMemo(() => new THREE.Vector3(), []);
  const tempLightColor = useMemo(() => new THREE.Color(), []);

  // Reusable shared geometries (allocated once, disposed on unmount)
  const geometries = useMemo(
    () => ({
      octa: new THREE.OctahedronGeometry(1.1, 0),
      ico: new THREE.IcosahedronGeometry(0.95, 0),
      torusA: new THREE.TorusGeometry(1.85, 0.042, 14, 64),
      torusB: new THREE.TorusGeometry(2.28, 0.028, 12, 64),
      laptopBase: new THREE.BoxGeometry(2.6, 0.1, 1.65),
      laptopLid: new THREE.BoxGeometry(2.58, 0.06, 1.56),
      keycap: new THREE.BoxGeometry(0.17, 0.036, 0.16),
      globe: new THREE.IcosahedronGeometry(1.25, 1),
      nodeSphere: new THREE.SphereGeometry(0.11, 12, 12),
    }),
    []
  );

  // Reusable fake-glass materials (NO transmission pass)
  const materials = useMemo(
    () => ({
      glassMain: createFakeGlassMaterial({ color: '#DCD2FA', opacity: 0.36 }),
      glassDark: createFakeGlassMaterial({ color: '#2A1B4E', opacity: 0.62, emissive: '#160E2E' }),
      glassRing: createFakeGlassMaterial({ color: '#B9A7E8', opacity: 0.42 }),
      wireCore: new THREE.MeshStandardMaterial({
        color: '#6B4FBB',
        emissive: '#2A1B4E',
        emissiveIntensity: 0.75,
        wireframe: true,
        transparent: true,
        opacity: 0.55,
      }),
      keycapMat: new THREE.MeshStandardMaterial({
        color: '#8D73D8',
        emissive: '#2A1B4E',
        emissiveIntensity: 0.4,
        roughness: 0.25,
        metalness: 0.2,
      }),
      threatNode: new THREE.MeshStandardMaterial({
        color: COLORS.threat,
        emissive: COLORS.threatEmissive,
        emissiveIntensity: 0.9,
      }),
      safeNode: new THREE.MeshStandardMaterial({
        color: COLORS.softLavender,
        emissive: COLORS.royalPurple,
        emissiveIntensity: 0.6,
      }),
    }),
    []
  );

  useEffect(() => {
    return () => {
      Object.values(geometries).forEach((g) => g.dispose());
      Object.values(materials).forEach((m) => m.dispose());
    };
  }, [geometries, materials]);

  const cameraPath = useMemo(
    () =>
      new THREE.CatmullRomCurve3([
        new THREE.Vector3(0, 1.85, 9.2),
        new THREE.Vector3(-1.1, 2.0, 4.0),
        new THREE.Vector3(1.2, 1.9, -1.6),
        new THREE.Vector3(0, 2.0, -7.8),
      ]),
    []
  );

  const lookPath = useMemo(
    () =>
      new THREE.CatmullRomCurve3([
        new THREE.Vector3(0, 0.25, 0),
        new THREE.Vector3(0.2, 0.15, -4.5),
        new THREE.Vector3(-0.15, 0.2, -10.2),
        new THREE.Vector3(0, 0.25, -16.6),
      ]),
    []
  );

  const ambientProps = useMemo(() => {
    const all = [
      { id: 'p1', pos: [-3.4, 1.3, -4.6], geo: 'ico', scale: 0.45 },
      { id: 'p2', pos: [-3.0, 0.7, -10.2], geo: 'octa', scale: 0.55 },
      { id: 'p3', pos: [3.2, 1.4, -11.2], geo: 'ico', scale: 0.5 },
      { id: 'p4', pos: [3.6, -0.4, -5.8], geo: 'octa', scale: 0.44 },
      { id: 'p5', pos: [-3.6, 1.0, -15.4], geo: 'ico', scale: 0.52 },
    ];
    return all.slice(0, quality.propCount);
  }, [quality.propCount]);

  useFrame((_, delta) => {
    const docHeight = document.documentElement.scrollHeight - window.innerHeight;
    const rawProgress =
      docHeight > 0 ? Math.min(1, Math.max(0, window.scrollY / docHeight)) : 0;

    scrollSmoothRef.current = prefersReducedMotion
      ? rawProgress
      : THREE.MathUtils.damp(scrollSmoothRef.current, rawProgress, 4.5, delta);

    const p = scrollSmoothRef.current;
    cameraPath.getPointAt(p, tempCamPos);
    lookPath.getPointAt(p, tempLookPos);

    camera.position.copy(tempCamPos);
    lookTarget.copy(tempLookPos);
    camera.lookAt(lookTarget);

    if (parallaxRef.current && mouseRef?.current && !prefersReducedMotion) {
      parallaxRef.current.rotation.y = THREE.MathUtils.damp(
        parallaxRef.current.rotation.y,
        mouseRef.current.nx * 0.1,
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

    if (accentLightRef.current) {
      const scaled = p * (SECTION_LIGHTS.length - 1);
      const idx = Math.min(SECTION_LIGHTS.length - 2, Math.floor(scaled));
      const frac = scaled - idx;
      tempLightColor.copy(SECTION_LIGHTS[idx]).lerp(SECTION_LIGHTS[idx + 1], frac);
      accentLightRef.current.color.copy(tempLightColor);
    }
  });

  return (
    <>
      <Environment resolution={64} frames={1}>
        <Lightformer
          form="ring"
          intensity={2.2}
          color="#B9A7E8"
          position={[0, 6, 4]}
          rotation={[Math.PI / 2, 0, 0]}
          scale={[8, 8, 1]}
        />
        <Lightformer
          form="rect"
          intensity={1.6}
          color="#F5F3FA"
          position={[-6, 4, 2]}
          rotation={[0, Math.PI / 3, 0]}
          scale={[5, 8, 1]}
        />
      </Environment>

      <ambientLight intensity={0.45} color="#B9A7E8" />
      <directionalLight position={[5, 8, 6]} intensity={1.3} color="#F5F3FA" />
      <pointLight
        ref={accentLightRef}
        position={[-4, 3.5, 2]}
        intensity={2.4}
        distance={28}
        color="#B9A7E8"
      />

      <group ref={parallaxRef}>
        <HeroCrystal isMobile={isMobile} geometries={geometries} materials={materials} />

        <InstancedLaptop3D
          scrollSmoothRef={scrollSmoothRef}
          geometries={geometries}
          materials={materials}
        />

        {ambientProps.map((item) => (
          <Float key={item.id} position={item.pos} speed={1.1} floatIntensity={0.45}>
            <mesh
              geometry={item.geo === 'ico' ? geometries.ico : geometries.octa}
              material={materials.glassMain}
              scale={item.scale}
            />
          </Float>
        ))}

        <RiskGlobeShield isMobile={isMobile} geometries={geometries} materials={materials} />
      </group>
    </>
  );
}
