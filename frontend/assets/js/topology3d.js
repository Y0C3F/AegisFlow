/**
 * AegisFlow 3D Network Topology Renderer (Three.js r128) with animated flow particles
 */
const AegisTopology3D = (() => {
  let animId = null;
  let renderer = null;

  function render(containerId, topoData) {
    const container = document.getElementById(containerId);
    if (!container) return;

    if (animId) {
      cancelAnimationFrame(animId);
      animId = null;
    }
    if (renderer) {
      renderer.dispose();
      renderer = null;
    }
    container.innerHTML = "";

    if (typeof THREE === "undefined") {
      container.innerHTML = '<div class="p-6 text-xs text-slate-400">3D WebGL library unavailable; use 2D Cytoscape view.</div>';
      return;
    }

    const width = container.clientWidth || 720;
    const height = container.clientHeight || 420;

    try {
      renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true });
    } catch {
      container.innerHTML = '<div class="p-6 text-xs text-amber-400">WebGL context unavailable in this browser; switch to 2D Topology.</div>';
      return;
    }

    renderer.setSize(width, height);
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    container.appendChild(renderer.domElement);

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(52, width / height, 0.1, 1000);
    camera.position.set(0, 35, 130);

    const group = new THREE.Group();
    scene.add(group);

    const ambient = new THREE.AmbientLight(0xffffff, 0.75);
    scene.add(ambient);
    const point = new THREE.PointLight(0x38bdf8, 1.2);
    point.position.set(50, 80, 90);
    scene.add(point);

    const nodePos = {};
    const sphereGeo = new THREE.SphereGeometry(2.2, 16, 16);
    for (const n of topoData.nodes || []) {
      const mat = new THREE.MeshStandardMaterial({
        color: n.color || "#38bdf8",
        emissive: n.is_risky ? "#7f1d1d" : "#082f49",
        roughness: 0.35,
      });
      const mesh = new THREE.Mesh(sphereGeo, mat);
      const x = n.x3d || 0;
      const y = n.y3d || 0;
      const z = n.z3d || 0;
      mesh.position.set(x, y, z);
      group.add(mesh);
      nodePos[n.id] = new THREE.Vector3(x, y, z);
    }

    const particles = [];
    const particleGeo = new THREE.SphereGeometry(0.65, 8, 8);
    for (const e of (topoData.edges || []).slice(0, 120)) {
      const p1 = nodePos[e.source];
      const p2 = nodePos[e.target];
      if (!p1 || !p2) continue;
      const lineGeo = new THREE.BufferGeometry().setFromPoints([p1, p2]);
      const lineMat = new THREE.LineBasicMaterial({
        color: e.risky ? 0xef4444 : 0x38bdf8,
        transparent: true,
        opacity: 0.4,
      });
      group.add(new THREE.Line(lineGeo, lineMat));

      const pMat = new THREE.MeshBasicMaterial({ color: e.risky ? 0xf87171 : 0x7dd3fc });
      const pMesh = new THREE.Mesh(particleGeo, pMat);
      group.add(pMesh);
      particles.push({ mesh: pMesh, start: p1, end: p2, t: Math.random(), speed: 0.008 + Math.random() * 0.01 });
    }

    let isDragging = false;
    let prevX = 0;
    let prevY = 0;
    renderer.domElement.addEventListener("mousedown", (ev) => {
      isDragging = true;
      prevX = ev.clientX;
      prevY = ev.clientY;
    });
    window.addEventListener("mouseup", () => {
      isDragging = false;
    });
    renderer.domElement.addEventListener("mousemove", (ev) => {
      if (!isDragging) return;
      group.rotation.y += (ev.clientX - prevX) * 0.008;
      group.rotation.x += (ev.clientY - prevY) * 0.008;
      prevX = ev.clientX;
      prevY = ev.clientY;
    });

    function animate() {
      animId = requestAnimationFrame(animate);
      if (!isDragging) group.rotation.y += 0.0018;
      for (const p of particles) {
        p.t = (p.t + p.speed) % 1;
        p.mesh.position.lerpVectors(p.start, p.end, p.t);
      }
      renderer.render(scene, camera);
    }
    animate();
  }

  return { render };
})();
