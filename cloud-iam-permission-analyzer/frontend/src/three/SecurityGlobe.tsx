import React, { useEffect, useRef, useState } from 'react';
import * as THREE from 'three';

interface SecurityGlobeProps {
  className?: string;
}

const REGION_COORDS = [
  { lat: 38.9, lon: -77.0, color: 0x00f0ff }, // us-east-1
  { lat: 45.8, lon: -119.3, color: 0x00f0ff }, // us-west-2
  { lat: 53.3, lon: -6.2, color: 0x8b5cf6 }, // eu-west-1
  { lat: 50.1, lon: 8.6, color: 0x00f0ff }, // eu-central-1
  { lat: 19.0, lon: 72.8, color: 0x10b981 }, // ap-south-1
  { lat: 1.35, lon: 103.8, color: 0x8b5cf6 }, // ap-southeast-1
  { lat: 35.6, lon: 139.7, color: 0x00f0ff }, // ap-northeast-1
  { lat: -33.8, lon: 151.2, color: 0x00f0ff }, // ap-southeast-2
];

function latLonToVec3(lat: number, lon: number, radius: number): THREE.Vector3 {
  const phi = (90 - lat) * (Math.PI / 180);
  const theta = (lon + 180) * (Math.PI / 180);
  return new THREE.Vector3(
    -radius * Math.sin(phi) * Math.cos(theta),
    radius * Math.cos(phi),
    radius * Math.sin(phi) * Math.sin(theta),
  );
}

export const SecurityGlobe: React.FC<SecurityGlobeProps> = ({ className = '' }) => {
  const containerRef = useRef<HTMLDivElement>(null);
  const [fallback, setFallback] = useState(false);

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;

    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true, powerPreference: 'low-power' });
    } catch {
      setFallback(true);
      return;
    }

    const width = container.clientWidth || 420;
    const height = container.clientHeight || 420;
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.setSize(width, height);
    container.appendChild(renderer.domElement);

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(42, width / height, 0.1, 100);
    camera.position.z = 5.4;

    const group = new THREE.Group();
    scene.add(group);

    // Core dark sphere
    const coreGeo = new THREE.SphereGeometry(1.62, 40, 40);
    const coreMat = new THREE.MeshBasicMaterial({ color: 0x07102a, transparent: true, opacity: 0.88 });
    group.add(new THREE.Mesh(coreGeo, coreMat));

    // Wireframe globe shell
    const wireGeo = new THREE.SphereGeometry(1.65, 28, 22);
    const wireMat = new THREE.MeshBasicMaterial({
      color: 0x00f0ff,
      wireframe: true,
      transparent: true,
      opacity: 0.16,
    });
    group.add(new THREE.Mesh(wireGeo, wireMat));

    // Orbital security rings
    const ringGeo = new THREE.TorusGeometry(2.12, 0.012, 12, 96);
    const ringMat = new THREE.MeshBasicMaterial({ color: 0x8b5cf6, transparent: true, opacity: 0.45 });
    const ring1 = new THREE.Mesh(ringGeo, ringMat);
    ring1.rotation.x = Math.PI / 2.6;
    ring1.rotation.y = 0.25;
    group.add(ring1);

    const ring2 = new THREE.Mesh(
      new THREE.TorusGeometry(2.38, 0.008, 12, 96),
      new THREE.MeshBasicMaterial({ color: 0x00f0ff, transparent: true, opacity: 0.28 }),
    );
    ring2.rotation.x = Math.PI / 1.8;
    ring2.rotation.z = -0.35;
    group.add(ring2);

    // Region nodes & animated telemetry arcs
    const nodeVecs: THREE.Vector3[] = [];
    REGION_COORDS.forEach((coord) => {
      const pos = latLonToVec3(coord.lat, coord.lon, 1.69);
      nodeVecs.push(pos);
      const node = new THREE.Mesh(
        new THREE.SphereGeometry(0.055, 16, 16),
        new THREE.MeshBasicMaterial({ color: coord.color }),
      );
      node.position.copy(pos);
      group.add(node);

      const halo = new THREE.Mesh(
        new THREE.RingGeometry(0.07, 0.1, 20),
        new THREE.MeshBasicMaterial({ color: coord.color, side: THREE.DoubleSide, transparent: true, opacity: 0.5 }),
      );
      halo.position.copy(pos);
      halo.lookAt(pos.clone().multiplyScalar(2));
      group.add(halo);
    });

    // Connect regions with curved telemetry arcs
    const arcPairs = [
      [0, 2],
      [0, 3],
      [2, 4],
      [3, 4],
      [4, 5],
      [5, 6],
      [6, 1],
      [5, 7],
    ];
    arcPairs.forEach(([a, b], idx) => {
      const start = nodeVecs[a];
      const end = nodeVecs[b];
      const mid = start.clone().add(end).multiplyScalar(0.5).normalize().multiplyScalar(2.25);
      const curve = new THREE.QuadraticBezierCurve3(start, mid, end);
      const curveGeo = new THREE.BufferGeometry().setFromPoints(curve.getPoints(42));
      const curveMat = new THREE.LineBasicMaterial({
        color: idx % 2 === 0 ? 0x00f0ff : 0x8b5cf6,
        transparent: true,
        opacity: 0.65,
      });
      group.add(new THREE.Line(curveGeo, curveMat));
    });

    // Ambient starfield
    const starPositions = new Float32Array(260 * 3);
    for (let i = 0; i < 260; i++) {
      starPositions[i * 3] = (Math.random() - 0.5) * 14;
      starPositions[i * 3 + 1] = (Math.random() - 0.5) * 10;
      starPositions[i * 3 + 2] = (Math.random() - 0.5) * 8 - 2;
    }
    const starGeo = new THREE.BufferGeometry();
    starGeo.setAttribute('position', new THREE.BufferAttribute(starPositions, 3));
    const stars = new THREE.Points(
      starGeo,
      new THREE.PointsMaterial({ color: 0x38bdf8, size: 0.035, transparent: true, opacity: 0.65 }),
    );
    scene.add(stars);

    let targetRotX = 0.25;
    let targetRotY = 0;
    const onPointerMove = (e: MouseEvent) => {
      const rect = container.getBoundingClientRect();
      const nx = (e.clientX - rect.left) / rect.width - 0.5;
      const ny = (e.clientY - rect.top) / rect.height - 0.5;
      targetRotY = nx * 0.8;
      targetRotX = 0.22 + ny * 0.45;
    };
    container.addEventListener('mousemove', onPointerMove);

    const onResize = () => {
      const w = container.clientWidth || 420;
      const h = container.clientHeight || 420;
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h);
    };
    window.addEventListener('resize', onResize);

    let rafId = 0;
    const animate = () => {
      rafId = requestAnimationFrame(animate);
      group.rotation.y += 0.0045 + (targetRotY - group.rotation.y * 0.05) * 0.005;
      group.rotation.x += (targetRotX - group.rotation.x) * 0.04;
      ring1.rotation.z += 0.003;
      ring2.rotation.z -= 0.002;
      renderer.render(scene, camera);
    };
    animate();

    return () => {
      cancelAnimationFrame(rafId);
      container.removeEventListener('mousemove', onPointerMove);
      window.removeEventListener('resize', onResize);
      renderer.dispose();
      if (renderer.domElement.parentNode === container) {
        container.removeChild(renderer.domElement);
      }
    };
  }, []);

  if (fallback) {
    return (
      <div className={`flex items-center justify-center rounded-full border border-cyber-cyan/30 bg-navy-900/70 ${className}`}>
        <div className="h-56 w-56 animate-pulse rounded-full bg-gradient-to-br from-cyber-cyan/20 via-navy-800 to-cyber-purple/25 shadow-glowCyan" />
      </div>
    );
  }

  return <div ref={containerRef} className={`h-full w-full ${className}`} aria-label="Interactive 3D Cloud Security Globe" />;
};
