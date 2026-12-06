/**
 * Topology view.
 *
 * A technical diagram: flat geometry, thin links, no glow, no particles,
 * no idle motion. Orbit with the pointer, click a node to open the incident
 * on that host. Everything renders on change — there is no animation loop.
 *
 * The camera frames the fleet bounds on build and on resize. Labels are
 * deliberately sparse: the three core nodes, the selected host, and any host
 * currently hit or held. Everything else is geometry and hover feedback.
 */

import * as THREE from "three";
import { CSS2DObject, CSS2DRenderer } from "three/addons/renderers/CSS2DRenderer.js";
import { OrbitControls } from "three/addons/controls/OrbitControls.js";

const SURFACE = 0x151719;

const STATE = {
  clean: { edge: 0x5c6663, body: 0x202426, scale: 1, edgeOpacity: 0.38, bodyOpacity: 0.48 },
  clear: { edge: 0x6f7874, body: 0x202426, scale: 1, edgeOpacity: 0.62, bodyOpacity: 0.65 },
  hit: { edge: 0xb65d55, body: 0x2b1f1e, scale: 1.2, edgeOpacity: 1, bodyOpacity: 1 },
  held: { edge: 0xb88a4a, body: 0x2a2419, scale: 1.12, edgeOpacity: 1, bodyOpacity: 1 },
};

const SELECTED_EDGE = 0xe4e6e1;

export function createScene(canvas, options = {}) {
  const container = canvas.parentElement;
  const onSelectHost = options.onSelectHost ?? (() => {});

  const renderer = new THREE.WebGLRenderer({ canvas, antialias: true });
  renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
  renderer.setClearColor(SURFACE, 1);

  const scene = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(34, 1, 0.1, 400);
  camera.position.set(11.4, 8.4, 13.2);
  camera.lookAt(0, 0.6, 0);

  const labelRenderer = new CSS2DRenderer();
  labelRenderer.domElement.style.position = "absolute";
  labelRenderer.domElement.style.inset = "0";
  labelRenderer.domElement.style.pointerEvents = "none";
  container.appendChild(labelRenderer.domElement);

  const controls = new OrbitControls(camera, canvas);
  controls.target.set(0, 0.6, 0);
  controls.enableDamping = false;
  controls.enablePan = false;
  controls.rotateSpeed = 0.55;
  controls.zoomSpeed = 0.6;
  controls.minDistance = 9;
  controls.maxDistance = 80;
  controls.maxPolarAngle = Math.PI * 0.49;
  controls.minPolarAngle = Math.PI * 0.08;
  controls.addEventListener("change", () => render());
  controls.update();

  const nodes = new Map();
  const pickables = [];
  const last = { states: {}, selected: null };
  let hovered = null;
  let linkLines = null;

  function render() {
    renderer.render(scene, camera);
    labelRenderer.render(scene, camera);
  }

  /** Frame the whole fleet with padding; called on build and on resize. */
  function fitCamera() {
    if (!nodes.size) return;

    const box = new THREE.Box3();
    for (const node of nodes.values()) box.expandByPoint(node.body.position);
    if (box.isEmpty()) return;

    const center = box.getCenter(new THREE.Vector3());
    const radius = Math.max(2.5, box.getBoundingSphere(new THREE.Sphere()).radius);
    const vFov = THREE.MathUtils.degToRad(camera.fov);
    const aspect = Math.max(0.35, camera.aspect);
    const hFov = 2 * Math.atan(Math.tan(vFov / 2) * aspect);

    // Start conservative: the bounding sphere cannot clip from any angle.
    let distance =
      Math.max(radius / Math.sin(vFov / 2), radius / Math.sin(hFov / 2)) * 1.12;

    const direction = camera.position.clone().sub(controls.target);
    if (direction.lengthSq() < 1e-6) direction.set(0.6, 0.45, 0.75);
    direction.normalize();

    // The sphere overestimates a flattened fleet. Project the actual nodes and
    // pull in until they fill the frame, leaving a margin for labels.
    controls.target.copy(center);
    for (let pass = 0; pass < 4; pass += 1) {
      camera.position.copy(center).addScaledVector(direction, distance);
      camera.lookAt(center);
      camera.updateMatrixWorld(true);

      let extent = 0;
      for (const node of nodes.values()) {
        const projected = node.body.position.clone().project(camera);
        extent = Math.max(extent, Math.abs(projected.x), Math.abs(projected.y));
      }
      if (!Number.isFinite(extent) || extent <= 0) break;

      const factor = Math.max(0.55, Math.min(1.5, extent / 0.86));
      distance *= factor;
      if (Math.abs(factor - 1) < 0.02) break;
    }

    camera.position.copy(center).addScaledVector(direction, distance);
    camera.lookAt(center);
    camera.near = Math.max(0.1, distance / 200);
    camera.far = Math.max(200, distance * 12);
    controls.minDistance = Math.max(2, radius * 0.55);
    controls.maxDistance = Math.max(distance * 3, radius * 10);
    camera.updateProjectionMatrix();
    controls.update();
  }

  function resize() {
    const width = Math.max(1, container.clientWidth);
    const height = Math.max(1, container.clientHeight);
    renderer.setSize(width, height, false);
    renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
    labelRenderer.setSize(width, height);
    camera.aspect = width / height;
    camera.updateProjectionMatrix();
    fitCamera();
    render();
  }

  function makeGeometry(tier) {
    if (tier === 0) return new THREE.IcosahedronGeometry(0.95, 0);
    if (tier === 1) return new THREE.OctahedronGeometry(0.5, 0);
    return new THREE.SphereGeometry(0.17, 8, 6);
  }

  function makeNode(host, position) {
    const geometry = makeGeometry(host.tier);

    const body = new THREE.Mesh(
      geometry,
      new THREE.MeshBasicMaterial({ color: STATE.clean.body, transparent: true, opacity: 0.96 })
    );
    body.position.copy(position);
    body.userData.host = host.name;

    const edges = new THREE.LineSegments(
      new THREE.EdgesGeometry(geometry),
      new THREE.LineBasicMaterial({ color: STATE.clean.edge, transparent: true, opacity: 0.55 })
    );
    body.add(edges);
    scene.add(body);

    // Small nodes are hard to hit; give every node an invisible pick volume.
    const pick = new THREE.Mesh(
      new THREE.SphereGeometry(host.tier === 0 ? 1.15 : host.tier === 1 ? 0.72 : 0.55, 6, 4),
      new THREE.MeshBasicMaterial({ visible: false })
    );
    pick.userData.host = host.name;
    body.add(pick);
    pickables.push(pick);

    const node = { host, body, edges, pick, state: "clean", selected: false, hovered: false };

    // Only the core tier carries a permanent label. Every other label is
    // earned: selected, hit, or held. That keeps the default view readable.
    const alwaysLabel = host.tier === 0;
    const div = document.createElement("div");
    div.className = "topo-label";
    div.textContent = host.name;
    const label = new CSS2DObject(div);
    label.position.set(0, host.tier === 0 ? 1.45 : host.tier === 1 ? 0.85 : 0.4, 0);
    label.visible = alwaysLabel;
    body.add(label);

    node.labelEl = div;
    node.labelObj = label;
    node.alwaysLabel = alwaysLabel;

    nodes.set(host.name, node);
    return node;
  }

  function buildGraph(fleet) {
    for (const node of nodes.values()) {
      scene.remove(node.body);
      node.body.geometry.dispose();
      node.body.material.dispose();
      node.edges.geometry.dispose();
      node.edges.material.dispose();
      node.pick.geometry.dispose();
      node.pick.material.dispose();
      node.labelEl?.remove();
    }
    nodes.clear();
    pickables.length = 0;

    const byTier = { 0: [], 1: [], 2: [] };
    for (const host of fleet) byTier[host.tier]?.push(host);

    for (const host of byTier[0]) {
      const angle = (host.index / byTier[0].length) * Math.PI * 2 + 0.4;
      makeNode(
        host,
        new THREE.Vector3(Math.cos(angle) * 3.2, (host.index - 1) * 2.1, Math.sin(angle) * 3.2)
      );
    }

    for (const host of byTier[1]) {
      const angle = (host.index / byTier[1].length) * Math.PI * 2 + 0.22;
      const radius = 7.0;
      makeNode(
        host,
        new THREE.Vector3(
          Math.cos(angle) * radius,
          Math.sin(host.index * 1.63) * 2.0,
          Math.sin(angle) * radius
        )
      );
    }

    for (const host of byTier[2]) {
      const angle = (host.index / byTier[2].length) * Math.PI * 2 + 0.11;
      const radius = 10.4;
      makeNode(
        host,
        new THREE.Vector3(
          Math.cos(angle) * radius,
          Math.sin(host.index * 2.31) * 3.6,
          Math.sin(angle) * radius
        )
      );
    }

    const positions = [];
    for (const host of fleet) {
      if (!host.parent) continue;
      const child = nodes.get(host.name);
      const parent = nodes.get(host.parent);
      if (!child || !parent) continue;
      positions.push(...parent.body.position.toArray(), ...child.body.position.toArray());
    }

    if (linkLines) {
      scene.remove(linkLines);
      linkLines.geometry.dispose();
      linkLines.material.dispose();
    }

    const geometry = new THREE.BufferGeometry();
    geometry.setAttribute("position", new THREE.Float32BufferAttribute(positions, 3));
    linkLines = new THREE.LineSegments(
      geometry,
      new THREE.LineBasicMaterial({ color: 0x343b3d, transparent: true, opacity: 0.8 })
    );
    scene.add(linkLines);

    syncNodes();
    resize();
  }

  function syncNodes() {
    for (const [name, node] of nodes) {
      const next = last.states[name] ?? "clean";
      const preset = STATE[next] ?? STATE.clean;
      const selected = name === last.selected;
      const isHovered = name === hovered;

      node.state = next;
      node.selected = selected;
      node.hovered = isHovered;

      // Endpoints fade harder than servers when nothing is happening to them.
      const quiet = next === "clean" && node.host.tier === 2 ? 0.62 : 1;

      node.body.material.color.setHex(preset.body);
      node.body.material.opacity = preset.bodyOpacity * quiet;
      node.edges.material.color.setHex(selected ? SELECTED_EDGE : preset.edge);
      node.edges.material.opacity = selected
        ? 1
        : isHovered
          ? Math.min(1, preset.edgeOpacity + 0.25)
          : preset.edgeOpacity * quiet;
      node.body.scale.setScalar(selected ? preset.scale * 1.1 : preset.scale);

      node.labelEl.dataset.state = selected ? "selected" : next;
      // Labelled: core nodes, the selected host, and anything currently affected.
      node.labelObj.visible = Boolean(
        node.alwaysLabel || selected || next === "hit" || next === "held"
      );
    }
  }

  /** @param {Record<string,string>} states hostname -> clean|hit|held|clear */
  function applyStates(states, selectedHost) {
    last.states = states;
    last.selected = selectedHost ?? null;
    syncNodes();
    render();
  }

  /* ---------------- pointer: click a node, hover feedback ---------------- */

  const raycaster = new THREE.Raycaster();
  const pointer = new THREE.Vector2();
  let downX = 0;
  let downY = 0;

  function pick(clientX, clientY) {
    const rect = canvas.getBoundingClientRect();
    pointer.x = ((clientX - rect.left) / rect.width) * 2 - 1;
    pointer.y = -((clientY - rect.top) / rect.height) * 2 + 1;
    raycaster.setFromCamera(pointer, camera);
    const hit = raycaster.intersectObjects(pickables, false)[0];
    return hit ? hit.object.userData.host : null;
  }

  canvas.addEventListener("pointerdown", (event) => {
    downX = event.clientX;
    downY = event.clientY;
  });

  canvas.addEventListener("pointerup", (event) => {
    if (Math.abs(event.clientX - downX) > 4 || Math.abs(event.clientY - downY) > 4) return;
    const host = pick(event.clientX, event.clientY);
    if (host) onSelectHost(host);
  });

  canvas.addEventListener("pointermove", (event) => {
    if (event.buttons !== 0) return;
    const host = pick(event.clientX, event.clientY);
    canvas.style.cursor = host ? "pointer" : "";
    if (host === hovered) return;
    hovered = host;
    syncNodes();
    render();
  });

  canvas.addEventListener("pointerleave", () => {
    if (hovered === null) return;
    hovered = null;
    syncNodes();
    render();
  });

  window.addEventListener("resize", resize);
  if (typeof ResizeObserver !== "undefined") new ResizeObserver(resize).observe(container);

  resize();

  return { buildGraph, applyStates };
}
