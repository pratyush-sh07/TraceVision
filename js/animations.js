/**
 * TraceVision — Visual Motion, Interactive Cyber-Galaxy & Telemetry Drone Engine
 * 100% Client-Side • Reduced-Motion & Visibility-Aware 60fps Canvas Loops
 */

/**
 * Initializes scroll reveals, parallax, cyber-canvas, interactive galaxy,
 * HUD box starfields, cursor virus trail, 3D card tilt, and sentinel drone.
 * @param {() => number} getRedactedCount - Callback returning current scrubbed PII count.
 */
export function initAnimations(getRedactedCount) {
  initScrollAndMotion();
  initInteractiveGalaxy();
  initBoxStarfields();
  initVirusCursorTrail();
  init3DHologramTilt();
  initLivingSentinelDrone(getRedactedCount);
}

/**
 * Scroll-driven reveal animations, parallax layers, and background cyber particle mesh.
 */
function initScrollAndMotion() {
  const scrollProgress = document.getElementById('scroll-progress');
  const heroParallax = document.getElementById('hero-bg-parallax');
  const vaultParallax = document.getElementById('vault-bg-parallax');
  const firewallShell = document.getElementById('firewall-shell');
  const firewallScanline = document.getElementById('firewall-scanline');

  let scanlineTriggered = false;

  const revealObserver = new IntersectionObserver(
    (entries) => {
      entries.forEach((entry) => {
        if (entry.isIntersecting) {
          const delay = Number(entry.target.dataset.delay || 0);
          setTimeout(() => {
            entry.target.classList.add('is-visible');
          }, delay);
          revealObserver.unobserve(entry.target);
        }
      });
    },
    { threshold: 0.15 }
  );

  document.querySelectorAll('.scroll-reveal').forEach((el) => revealObserver.observe(el));

  let ticking = false;

  function updateOnScroll() {
    const scrollY = window.scrollY;
    const docHeight = document.documentElement.scrollHeight - window.innerHeight;
    const progress = docHeight > 0 ? Math.min(100, (scrollY / docHeight) * 100) : 0;

    if (scrollProgress) {
      scrollProgress.style.width = `${progress}%`;
    }

    if (heroParallax) {
      heroParallax.style.transform = `translate3d(0, ${scrollY * 0.22}px, 0)`;
    }

    if (vaultParallax) {
      const rect = vaultParallax.parentElement.getBoundingClientRect();
      vaultParallax.style.transform = `translate3d(0, ${rect.top * -0.12}px, 0)`;
    }

    document.querySelectorAll('.scroll-float.is-visible').forEach((box) => {
      const speed = Number(box.dataset.floatSpeed || 0);
      const rect = box.getBoundingClientRect();
      const centerOffset = rect.top + rect.height / 2 - window.innerHeight / 2;
      box.style.setProperty('--float-y', `${(centerOffset * speed).toFixed(1)}px`);
    });

    if (firewallShell) {
      const rect = firewallShell.getBoundingClientRect();
      const vh = window.innerHeight;
      const ratio = Math.max(0, Math.min(1, (vh - rect.top) / (vh * 0.65)));
      const scale = 0.93 + ratio * 0.07;
      const tilt = (1 - ratio) * 3.5;

      firewallShell.style.transform = `perspective(1200px) rotateX(${tilt.toFixed(2)}deg) scale(${scale.toFixed(4)})`;

      if (ratio >= 0.85) {
        firewallShell.classList.add('locked-in');
        if (!scanlineTriggered && firewallScanline) {
          scanlineTriggered = true;
          firewallScanline.classList.add('sweep-active');
        }
      } else {
        firewallShell.classList.remove('locked-in');
      }
    }

    ticking = false;
  }

  window.addEventListener(
    'scroll',
    () => {
      if (!ticking) {
        window.requestAnimationFrame(updateOnScroll);
        ticking = true;
      }
    },
    { passive: true }
  );

  updateOnScroll();

  const canvas = document.getElementById('cyber-canvas');
  if (canvas && !window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
    const ctx = canvas.getContext('2d');
    let width = (canvas.width = window.innerWidth);
    let height = (canvas.height = window.innerHeight);

    const nodeCount = Math.min(38, Math.floor(width / 38));
    const nodes = Array.from({ length: nodeCount }, () => ({
      x: Math.random() * width,
      y: Math.random() * height,
      vx: (Math.random() - 0.5) * 0.35,
      vy: (Math.random() - 0.5) * 0.35,
      r: Math.random() * 1.6 + 0.8
    }));

    window.addEventListener('resize', () => {
      width = canvas.width = window.innerWidth;
      height = canvas.height = window.innerHeight;
    });

    let lastParticleFrame = 0;
    function drawParticles(now) {
      window.requestAnimationFrame(drawParticles);
      if (document.hidden || (now && now - lastParticleFrame < 33)) return;
      lastParticleFrame = now || performance.now();

      ctx.clearRect(0, 0, width, height);

      for (let i = 0; i < nodes.length; i++) {
        const a = nodes[i];
        a.x += a.vx;
        a.y += a.vy;

        if (a.x < 0 || a.x > width) a.vx *= -1;
        if (a.y < 0 || a.y > height) a.vy *= -1;

        ctx.beginPath();
        ctx.arc(a.x, a.y, a.r, 0, Math.PI * 2);
        ctx.fillStyle = i % 4 === 0 ? 'rgba(239, 238, 231, 0.55)' : 'rgba(143, 170, 213, 0.55)';
        ctx.fill();

        for (let j = i + 1; j < nodes.length; j++) {
          const b = nodes[j];
          const dist = Math.hypot(a.x - b.x, a.y - b.y);
          if (dist < 145) {
            ctx.beginPath();
            ctx.moveTo(a.x, a.y);
            ctx.lineTo(b.x, b.y);
            ctx.strokeStyle = `rgba(143, 170, 213, ${(1 - dist / 145) * 0.2})`;
            ctx.lineWidth = 0.8;
            ctx.stroke();
          }
        }
      }
    }

    window.requestAnimationFrame(drawParticles);
  }
}

/**
 * Interactive scroll-assembled & continuous mouse-reactive Cyber-Galaxy engine.
 */
function initInteractiveGalaxy() {
  const stage = document.getElementById('galaxy-stage');
  const canvas = document.getElementById('galaxy-canvas');
  const core = document.getElementById('galaxy-core');
  if (!stage || !canvas || !core) return;

  const ctx = canvas.getContext('2d');
  let w = 0;
  let h = 0;

  function resizeGalaxy() {
    const rect = stage.getBoundingClientRect();
    w = canvas.width = Math.max(300, rect.width);
    h = canvas.height = Math.max(300, rect.height);
  }
  resizeGalaxy();
  window.addEventListener('resize', resizeGalaxy);

  const starCount = 220;
  const stars = Array.from({ length: starCount }, (_, idx) => {
    const arm = idx % 3;
    const baseAngle = (arm * (Math.PI * 2)) / 3 + Math.random() * 1.5;
    const radius = 45 + Math.pow(Math.random(), 0.85) * 290;
    const orbitalSpeed = (0.0018 + (1 / Math.sqrt(Math.max(radius, 30))) * 0.08) * (idx % 2 === 0 ? 1 : 0.9);
    return {
      angle: baseAngle,
      radius,
      speed: orbitalSpeed,
      size: Math.random() * 2.2 + 0.7,
      twinkleSpeed: 0.02 + Math.random() * 0.03,
      twinklePhase: Math.random() * Math.PI * 2,
      scatterX: (Math.random() - 0.5) * 550,
      scatterY: (Math.random() - 0.5) * 350,
      color: idx % 6 === 0 ? '#efeee7' : idx % 3 === 0 ? '#8faad5' : idx % 7 === 0 ? '#fbbf24' : '#42699e'
    };
  });

  const pointer = { x: 0, y: 0, active: false };
  let hoverIntensity = 0;
  let scrollAssembly = 0;
  let rippleRadius = 0;

  stage.addEventListener('mousemove', (e) => {
    const rect = stage.getBoundingClientRect();
    pointer.x = e.clientX - rect.left;
    pointer.y = e.clientY - rect.top;
    pointer.active = true;

    const nx = (pointer.x / rect.width - 0.5) * 18;
    const ny = (pointer.y / rect.height - 0.5) * -18;
    core.style.transform = `perspective(900px) rotateY(${nx.toFixed(1)}deg) rotateX(${ny.toFixed(1)}deg) scale(${(0.92 + scrollAssembly * 0.1).toFixed(3)})`;
  });

  stage.addEventListener('mouseenter', () => {
    pointer.active = true;
    rippleRadius = 10;
  });

  stage.addEventListener('mouseleave', () => {
    pointer.active = false;
    core.style.transform = `perspective(900px) rotateY(0deg) rotateX(0deg) scale(${(0.9 + scrollAssembly * 0.1).toFixed(3)})`;
  });

  let isGalaxyVisible = true;
  const galaxyObserver = new IntersectionObserver(
    (entries) => {
      isGalaxyVisible = entries[0]?.isIntersecting ?? true;
    },
    { threshold: 0.02 }
  );
  galaxyObserver.observe(stage);

  function renderGalaxy(timestamp) {
    window.requestAnimationFrame(renderGalaxy);
    if (document.hidden || !isGalaxyVisible) return;

    const rect = stage.getBoundingClientRect();
    const vh = window.innerHeight;
    const targetAssembly = Math.max(0, Math.min(1, (vh - rect.top) / (vh * 0.65)));
    scrollAssembly += (targetAssembly - scrollAssembly) * 0.08;

    const targetHover = pointer.active ? 1.0 : 0.0;
    hoverIntensity += (targetHover - hoverIntensity) * 0.07;

    if (!pointer.active) {
      core.style.transform = `perspective(900px) scale(${(0.88 + scrollAssembly * 0.12).toFixed(3)})`;
    }

    ctx.clearRect(0, 0, w, h);
    const cx = w / 2;
    const cy = h / 2;
    const renderedCoords = [];

    for (let i = 0; i < stars.length; i++) {
      const s = stars[i];
      const speedBoost = 1.0 + hoverIntensity * 1.5;
      s.angle += s.speed * speedBoost;

      const orbitX = cx + Math.cos(s.angle) * s.radius * 1.38;
      const orbitY = cy + Math.sin(s.angle) * s.radius * 0.76;

      let x = orbitX + s.scatterX * (1 - scrollAssembly);
      let y = orbitY + s.scatterY * (1 - scrollAssembly);

      if (hoverIntensity > 0.01) {
        const dx = pointer.x - x;
        const dy = pointer.y - y;
        const dist = Math.hypot(dx, dy);

        if (dist < 180 && dist > 1) {
          const factor = (1 - dist / 180) * hoverIntensity;
          const pull = factor * 35;
          const swirl = factor * 22;
          const angle = Math.atan2(dy, dx);
          x += Math.cos(angle) * pull - Math.sin(angle) * swirl;
          y += Math.sin(angle) * pull + Math.cos(angle) * swirl;
        }
      }

      renderedCoords.push({ x, y });

      const twinkle = Math.sin((timestamp || 0) * s.twinkleSpeed + s.twinklePhase) * 0.35 + 0.65;
      const alpha = (0.3 + scrollAssembly * 0.55 + hoverIntensity * 0.25) * twinkle;

      ctx.beginPath();
      ctx.arc(x, y, s.size * (0.7 + scrollAssembly * 0.4), 0, Math.PI * 2);
      ctx.fillStyle = s.color;
      ctx.globalAlpha = Math.min(1.0, alpha);
      ctx.fill();
    }

    if (hoverIntensity > 0.05) {
      ctx.lineWidth = 0.8;
      for (let i = 0; i < renderedCoords.length; i += 2) {
        const p1 = renderedCoords[i];
        const distToMouse = Math.hypot(p1.x - pointer.x, p1.y - pointer.y);
        if (distToMouse > 160) continue;

        ctx.beginPath();
        ctx.moveTo(p1.x, p1.y);
        ctx.lineTo(pointer.x, pointer.y);
        ctx.strokeStyle = `rgba(143, 170, 213, ${(0.32 * (1 - distToMouse / 160) * hoverIntensity).toFixed(3)})`;
        ctx.stroke();

        for (let j = i + 1; j < Math.min(i + 8, renderedCoords.length); j++) {
          const p2 = renderedCoords[j];
          const distBetween = Math.hypot(p1.x - p2.x, p1.y - p2.y);
          if (distBetween < 58) {
            ctx.beginPath();
            ctx.moveTo(p1.x, p1.y);
            ctx.lineTo(p2.x, p2.y);
            ctx.strokeStyle = `rgba(239, 238, 231, ${(0.22 * (1 - distBetween / 58) * hoverIntensity).toFixed(3)})`;
            ctx.stroke();
          }
        }
      }

      rippleRadius = (rippleRadius + 1.2) % 110;
      const rippleAlpha = (1 - rippleRadius / 110) * 0.45 * hoverIntensity;
      ctx.beginPath();
      ctx.arc(pointer.x, pointer.y, rippleRadius, 0, Math.PI * 2);
      ctx.strokeStyle = `rgba(143, 170, 213, ${rippleAlpha.toFixed(3)})`;
      ctx.lineWidth = 1.2;
      ctx.stroke();

      const auraGrad = ctx.createRadialGradient(pointer.x, pointer.y, 0, pointer.x, pointer.y, 140);
      auraGrad.addColorStop(0, `rgba(143, 170, 213, ${(0.18 * hoverIntensity).toFixed(3)})`);
      auraGrad.addColorStop(0.5, `rgba(66, 105, 158, ${(0.08 * hoverIntensity).toFixed(3)})`);
      auraGrad.addColorStop(1, 'rgba(0, 0, 0, 0)');
      ctx.fillStyle = auraGrad;
      ctx.beginPath();
      ctx.arc(pointer.x, pointer.y, 140, 0, Math.PI * 2);
      ctx.fill();
    }

    ctx.globalAlpha = 1;
  }

  if (!window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
    window.requestAnimationFrame(renderGalaxy);
  }
}

/**
 * Throttled ambient starfields inside visible HUD cards.
 */
function initBoxStarfields() {
  if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;

  const cards = Array.from(document.querySelectorAll('.hud-card')).filter(
    (card) => !card.closest('#test-modal') && card.id !== 'galaxy-stage'
  );

  const activeCards = new Set();
  const cardObserver = new IntersectionObserver(
    (entries) => {
      entries.forEach((entry) => {
        if (entry.isIntersecting) {
          activeCards.add(entry.target);
        } else {
          activeCards.delete(entry.target);
        }
      });
    },
    { threshold: 0.05 }
  );

  const states = cards.map((card) => {
    const canvas = document.createElement('canvas');
    canvas.className = 'box-stars-canvas';
    canvas.setAttribute('aria-hidden', 'true');
    card.prepend(canvas);

    const ctx = canvas.getContext('2d');
    const isLarge = card.id === 'firewall-shell';
    const starCount = isLarge ? 36 : 14;

    const stateObj = {
      card,
      canvas,
      ctx,
      hovered: false,
      w: 300,
      h: 160,
      stars: Array.from({ length: starCount }, (_, i) => ({
        x: Math.random(),
        y: Math.random(),
        vx: (Math.random() - 0.5) * 0.0014,
        vy: (Math.random() - 0.5) * 0.0014,
        r: Math.random() * 1.4 + 0.6,
        alpha: 0.25 + Math.random() * 0.55,
        color: i % 3 === 0 ? '#efeee7' : '#8faad5'
      }))
    };

    function syncSize() {
      const rect = card.getBoundingClientRect();
      if (rect.width > 0 && rect.height > 0) {
        stateObj.w = canvas.width = Math.floor(rect.width);
        stateObj.h = canvas.height = Math.floor(rect.height);
      }
    }

    syncSize();
    window.addEventListener('resize', syncSize);
    card.addEventListener('mouseenter', () => {
      stateObj.hovered = true;
    });
    card.addEventListener('mouseleave', () => {
      stateObj.hovered = false;
    });
    cardObserver.observe(card);

    return stateObj;
  });

  let lastBoxFrame = 0;
  function animateBoxes(now) {
    window.requestAnimationFrame(animateBoxes);
    if (document.hidden || (now && now - lastBoxFrame < 42)) return;
    lastBoxFrame = now || performance.now();

    for (const s of states) {
      if (!activeCards.has(s.card)) continue;

      const { ctx, w, h, stars, hovered } = s;
      const speedMult = hovered ? 2.0 : 1;
      ctx.clearRect(0, 0, w, h);

      for (const st of stars) {
        st.x += st.vx * speedMult;
        st.y += st.vy * speedMult;
        if (st.x < 0) st.x = 1;
        if (st.x > 1) st.x = 0;
        if (st.y < 0) st.y = 1;
        if (st.y > 1) st.y = 0;

        ctx.beginPath();
        ctx.arc(st.x * w, st.y * h, st.r, 0, Math.PI * 2);
        ctx.fillStyle = st.color;
        ctx.globalAlpha = hovered ? Math.min(1, st.alpha + 0.25) : st.alpha;
        ctx.fill();
      }
      ctx.globalAlpha = 1;
    }
  }

  window.requestAnimationFrame(animateBoxes);
}

/**
 * Lightweight virus particle trail following pointer movement.
 */
function initVirusCursorTrail() {
  if (!window.matchMedia('(pointer: fine)').matches) return;
  if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;

  let lastSpawn = 0;
  let activeParticles = 0;
  const VIRUS_SVG = `<svg viewBox="0 0 36 36" width="16" height="16" fill="none">
    <path stroke="#8faad5" stroke-width="2" stroke-linecap="round" d="M18 3v4M18 29v4M3 18h4M29 18h4M7.5 7.5l3 3M25.5 25.5l3 3M28.5 7.5l-3 3M10.5 25.5l-3 3"/>
    <circle cx="18" cy="18" r="7.5" fill="#0a0f18" stroke="#efeee7" stroke-width="1.8"/>
    <circle cx="15.5" cy="16.8" r="1.3" fill="#f43f5e"/>
    <circle cx="20.5" cy="16.8" r="1.3" fill="#f43f5e"/>
  </svg>`;

  document.addEventListener(
    'mousemove',
    (e) => {
      const now = performance.now();
      if (now - lastSpawn < 95 || activeParticles >= 8) return;
      lastSpawn = now;
      activeParticles++;

      const virus = document.createElement('span');
      virus.className = 'virus-burst';
      virus.setAttribute('aria-hidden', 'true');
      virus.style.left = `${e.clientX}px`;
      virus.style.top = `${e.clientY}px`;
      virus.style.setProperty('--vx', `${((Math.random() - 0.5) * 52).toFixed(1)}px`);
      virus.style.setProperty('--vy', `${((Math.random() - 0.5) * 52).toFixed(1)}px`);
      virus.style.setProperty('--rot', `${((Math.random() - 0.5) * 200).toFixed(0)}deg`);
      virus.innerHTML = VIRUS_SVG;

      document.body.appendChild(virus);
      setTimeout(() => {
        virus.remove();
        activeParticles = Math.max(0, activeParticles - 1);
      }, 700);
    },
    { passive: true }
  );
}

/**
 * 3D holographic gyro tilt on compact Bento feature cards.
 */
function init3DHologramTilt() {
  if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  if (!window.matchMedia('(pointer: fine)').matches) return;

  const tiltElements = document.querySelectorAll('.tilt-card');

  tiltElements.forEach((el) => {
    let bounds = null;
    let isHovered = false;

    el.addEventListener('mouseenter', () => {
      isHovered = true;
      bounds = el.getBoundingClientRect();
    });

    el.addEventListener('mousemove', (e) => {
      if (!isHovered || !bounds) return;
      const x = e.clientX - bounds.left;
      const y = e.clientY - bounds.top;
      const centerX = bounds.width / 2;
      const centerY = bounds.height / 2;

      const maxAngle = 7.5;
      const rotateX = (((y - centerY) / centerY) * -maxAngle).toFixed(2);
      const rotateY = (((x - centerX) / centerX) * maxAngle).toFixed(2);

      el.style.transform = `perspective(1200px) rotateX(${rotateX}deg) rotateY(${rotateY}deg) scale3d(1.015, 1.015, 1.015)`;
    });

    el.addEventListener('mouseleave', () => {
      isHovered = false;
      el.style.transform = 'perspective(1200px) rotateX(0deg) rotateY(0deg) scale3d(1, 1, 1)';
    });
  });
}

/**
 * Persistent floating sentinel drone displaying scroll % and scrubbed PII telemetry.
 */
function initLivingSentinelDrone(getRedactedCount) {
  if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;

  const miniCanvas = document.getElementById('sentinel-fiber-canvas');
  const droneEl = document.getElementById('living-sentinel-drone');
  const scrollBadge = document.getElementById('drone-scroll-badge');
  const scrubBadge = document.getElementById('drone-scrub-count');

  droneEl?.addEventListener('click', () => {
    document.getElementById('firewall')?.scrollIntoView({ behavior: 'smooth' });
  });

  window.addEventListener(
    'scroll',
    () => {
      const scrollY = window.scrollY;
      const docHeight = document.documentElement.scrollHeight - window.innerHeight;
      const pct = docHeight > 0 ? Math.min(100, Math.round((scrollY / docHeight) * 100)) : 0;
      if (scrollBadge) scrollBadge.textContent = `${pct}%`;
      if (scrubBadge) scrubBadge.textContent = `${getRedactedCount()} PII SCRUBBED`;
    },
    { passive: true }
  );

  if (miniCanvas) {
    const mctx = miniCanvas.getContext('2d');
    const mw = miniCanvas.width;
    const mh = miniCanvas.height;

    let lastMiniFrame = 0;
    function renderMiniDrone(now) {
      requestAnimationFrame(renderMiniDrone);
      if (document.hidden || (now && now - lastMiniFrame < 42)) return;
      lastMiniFrame = now || performance.now();

      mctx.clearRect(0, 0, mw, mh);
      const cx = mw / 2;
      const cy = mh * 0.45;

      for (let i = 0; i < 9; i++) {
        const spread = ((i - 4) / 4) * 0.8;
        const wave = Math.sin(now * 0.003 + i * 0.4) * 4;
        const len = 14 + Math.sin(now * 0.002 + i) * 3;

        const tipX = cx + spread * 12 + wave;
        const tipY = cy + len;

        mctx.beginPath();
        mctx.moveTo(cx, cy);
        mctx.quadraticCurveTo(cx + spread * 6, cy + len * 0.5, tipX, tipY);
        mctx.strokeStyle = i % 2 === 0 ? 'rgba(245, 158, 11, 0.75)' : 'rgba(143, 170, 213, 0.75)';
        mctx.lineWidth = 1.2;
        mctx.stroke();

        mctx.beginPath();
        mctx.arc(tipX, tipY, 1.8, 0, Math.PI * 2);
        mctx.fillStyle = i % 2 === 0 ? '#fbbf24' : '#efeee7';
        mctx.fill();
      }
    }

    requestAnimationFrame(renderMiniDrone);
  }
}
