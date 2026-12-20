import React, { useEffect, useRef, useState } from 'react';
import * as THREE from 'three';

export const CloudTopology: React.FC<{ className?: string }> = ({ className = '' }) => {
  const ref = useRef<HTMLDivElement>(null);
  const [fallback, setFallback] = useState(false);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true, powerPreference: 'low-power' });
    } catch {
      setFallback(true);
      return;
    }
    const w = el.clientWidth || 360;
    const h = el.clientHeight || 220;
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.setSize(w, h);
    el.appendChild(renderer.domElement);

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(45, w / h, 0.1, 100);
    camera.position.set(0, 1.2, 5.2);

    const group = new THREE.Group();
    scene.add(group);

    // Central IAM Shield Core
    const hub = new THREE.Mesh(
      new THREE.OctahedronGeometry(0.68, 0),
      new THREE.MeshBasicMaterial({ color: 0x00f0ff, wireframe: true }),
    );
    group.add(hub);

    const nodes: THREE.Mesh[] = [];
    const count = 6;
    for (let i = 0; i < count; i++) {
      const angle = (i / count) * Math.PI * 2;
      const mesh = new THREE.Mesh(
        new THREE.BoxGeometry(0.32, 0.32, 0.32),
        new THREE.MeshBasicMaterial({ color: i % 2 === 0 ? 0x8b5cf6 : 0x00f0ff, wireframe: true }),
      );
      mesh.position.set(Math.cos(angle) * 2.1, Math.sin(angle * 2) * 0.25, Math.sin(angle) * 1.4);
      group.add(mesh);
      nodes.push(mesh);

      const lineGeo = new THREE.BufferGeometry().setFromPoints([new THREE.Vector3(0, 0, 0), mesh.position]);
      group.add(new THREE.Line(lineGeo, new THREE.LineBasicMaterial({ color: 0x38bdf8, transparent: true, opacity: 0.45 })));
    }

    let raf = 0;
    const animate = () => {
      raf = requestAnimationFrame(animate);
      group.rotation.y += 0.006;
      hub.rotation.x += 0.01;
      nodes.forEach((n, idx) => {
        n.rotation.y += 0.01 + idx * 0.002;
      });
      renderer.render(scene, camera);
    };
    animate();

    return () => {
      cancelAnimationFrame(raf);
      renderer.dispose();
      if (renderer.domElement.parentNode === el) el.removeChild(renderer.domElement);
    };
  }, []);

  if (fallback) {
    return <div className={`rounded-xl border border-cyber-cyan/20 bg-navy-900/60 ${className}`} />;
  }
  return <div ref={ref} className={`h-full w-full ${className}`} aria-label="Animated 3D Cloud Infrastructure Topology" />;
};
