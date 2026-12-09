// logAi landing: raw log streams drift left across the scanner; each one dissolves into orange
// particles and leaves behind the single alert logAi sends. Hover slows the belt; drag scrubs it.
(() => {
  "use strict";
  const belt = document.querySelector(".belt");
  if (!belt) return;
  const cards = [...belt.querySelectorAll(".card")];
  const codes = [...belt.querySelectorAll(".code")];
  const cv = belt.querySelector("canvas.fx");
  const ctx = cv.getContext("2d");
  const numEl = document.querySelector(".badge .num");
  const pctEl = document.querySelector(".badge .pct");
  const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const PAL = ["#FF4A12", "#FF5A1F", "#FF6B2C", "#FF8A3D", "#FFB06A", "#FFD9B5", "#FFF3E6"];
  const DATA = cards.map((c) => ({ lines: +c.dataset.lines, alerts: +c.dataset.alerts }));
  const TOP = 70;
  const N = cards.length;
  const fmt = new Intl.NumberFormat("en-US");

  let W = 0, cw = 0, ch = 0, gap = 0, Lx = 0, dpr = 1, span = 0, period = 0, rad = 0, auto = 0;
  let off = 0, vel = 0, hover = 0, hovering = false, dragging = false;
  let lastX = 0, lastT = 0, dragV = 0, t = 0, last = performance.now();
  let shown = 0, crossing = -1;
  const sparks = [];

  function cssLen(name) {
    const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    const n = parseFloat(v) || 0;
    if (v.endsWith("vw")) return (n * innerWidth) / 100;
    if (v.endsWith("vh") || v.endsWith("svh")) return (n * innerHeight) / 100;
    return n;
  }

  function measure() {
    W = innerWidth;
    const r = cards[0].getBoundingClientRect();
    cw = r.width;
    ch = r.height;
    gap = cssLen("--gap");
    rad = (1.6 * W) / 100;
    Lx = W / 2;
    span = cw + gap;
    period = span * N;
    dpr = Math.min(2, devicePixelRatio || 1);
    cv.width = Math.round(belt.clientWidth * dpr);
    cv.height = Math.round(belt.clientHeight * dpr);
    auto = reduce ? 0 : -0.075 * W;
  }

  const mod = (a, n) => ((a % n) + n) % n;
  const clamp = (v, a, b) => Math.max(a, Math.min(b, v));

  function hash(a, b, c) {
    let h = (Math.imul(a, 374761393) + Math.imul(b, 668265263) + Math.imul(c, 2147483647)) | 0;
    h = Math.imul(h ^ (h >>> 13), 1274126177);
    return ((h ^ (h >>> 16)) >>> 0) / 4294967296;
  }

  function layout() {
    let best = -1, bestCut = 0;
    const pos = [];
    for (let i = 0; i < N; i++) {
      const x = mod(off + i * span + span, period) - span;
      const cut = clamp(Lx - x, 0, cw);
      pos.push([x, cut]);
      const card = cards[i], code = codes[i];
      const tr = `translate3d(${x.toFixed(2)}px,0,0)`;
      card.style.transform = tr;
      code.style.transform = tr;
      if (cut > 0) {
        card.style.clipPath = `inset(0 0 0 ${cut.toFixed(1)}px round 0 ${rad}px ${rad}px 0)`;
        const m = `linear-gradient(90deg, transparent ${cut.toFixed(1)}px, #000 ${(cut + 26).toFixed(1)}px)`;
        card.style.maskImage = m;
        card.style.webkitMaskImage = m;
        code.style.clipPath = `inset(0 ${(cw - cut).toFixed(1)}px 0 0)`;
        code.style.visibility = "visible";
      } else {
        card.style.clipPath = "";
        card.style.maskImage = "";
        card.style.webkitMaskImage = "";
        code.style.visibility = "hidden";
      }
      if (cut > 0 && cut < cw && (best < 0 || cut < bestCut)) {
        best = i;
        bestCut = cut;
      }
    }
    return { pos, best, bestCut };
  }

  function counter(best, cut, dt) {
    if (best < 0) return;
    const d = DATA[best];
    const target = Math.round((d.lines - d.alerts) * (cut / cw));
    if (best !== crossing) {
      crossing = best;
      shown = target;
      pctEl.textContent = `${d.alerts} alert${d.alerts === 1 ? "" : "s"}`;
    } else {
      shown += (target - shown) * Math.min(1, dt * 14);
    }
    numEl.textContent = `−${fmt.format(Math.round(shown))} lines`;
  }

  function drawFx(pos, dt) {
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, cv.width, cv.height);
    const tick = Math.floor(t * 9);
    const rows = Math.ceil(ch / 3);
    let anyCrossing = false;
    for (let i = 0; i < N; i++) {
      const [x, cut] = pos[i];
      if (cut <= 0 || x + cw <= Lx) continue;
      anyCrossing = true;
      // 1. haze
      const hw = Math.min(150, x + cw - Lx);
      const g = ctx.createLinearGradient(Lx, 0, Lx + 150, 0);
      g.addColorStop(0, "rgba(255,96,40,.42)");
      g.addColorStop(1, "rgba(255,96,40,0)");
      ctx.fillStyle = g;
      ctx.fillRect(Lx, TOP, hw, ch);
      // 2. particles fixed to the card surface
      const R = 0.3 * cw;
      const g0 = Math.floor(cut / 3), g1 = Math.ceil((cut + R) / 3);
      for (let gx = g0; gx <= g1; gx++) {
        const sx = x + gx * 3;
        const d = sx - Lx;
        if (d < 0) continue;
        if (d > R) break;
        const p = Math.pow(1 - d / R, 1.7);
        for (let row = -5; row < rows + 5; row++) {
          const inside = row >= 0 && row < rows;
          const fade = inside ? 1 : 1 - (row < 0 ? -row : row - rows + 1) / 5;
          const thr = inside ? p * 0.92 : p * 0.16 * fade;
          if (hash(gx, row, i) >= thr) continue;
          if (!reduce && hash(gx, row, tick + 97) < 0.22) continue;
          const h2 = hash(row, gx, i + 31);
          ctx.fillStyle = d < 10 ? PAL[4 + Math.floor(h2 * 3)] : PAL[Math.min(6, Math.floor(h2 * h2 * 7))];
          const s = 1.1 + h2 * 1.7;
          const jx = reduce ? 0 : (hash(gx, row, tick + 11) - 0.5) * 1.6;
          const jy = reduce ? 0 : (hash(row, gx, tick + 13) - 0.5) * 1.6;
          ctx.fillRect(sx + jx, TOP + row * 3 + jy, s, s);
        }
      }
    }
    // 3. free sparks
    if (!reduce && anyCrossing) {
      for (let k = 0; k < 3; k++) {
        if (Math.random() < 0.7) {
          sparks.push({
            x: Lx + Math.random() * 30, y: TOP - 10 + Math.random() * (ch + 20),
            vx: -30 + Math.random() * 70 + vel * 0.6, vy: (Math.random() - 0.5) * 50,
            s: 0.8 + Math.random() * 1.8, c: PAL[(Math.random() * 7) | 0], life: 0.3 + Math.random() * 0.8,
          });
        }
      }
    }
    for (let k = sparks.length - 1; k >= 0; k--) {
      const sp = sparks[k];
      sp.life -= dt;
      if (sp.life <= 0) { sparks.splice(k, 1); continue; }
      sp.x += sp.vx * dt;
      sp.y += sp.vy * dt;
      ctx.globalAlpha = Math.min(1, sp.life * 2.2);
      ctx.fillStyle = sp.c;
      ctx.fillRect(sp.x, sp.y, sp.s, sp.s);
    }
    ctx.globalAlpha = 1;
  }

  function frame(now) {
    const dt = Math.min(0.05, (now - last) / 1000);
    last = now;
    t += dt;
    hover += ((hovering ? 1 : 0) - hover) * Math.min(1, 4 * dt);
    if (!dragging) {
      const target = auto * (1 - 0.65 * hover);
      vel += (target - vel) * (1 - Math.exp(-2.2 * dt));
      off += vel * dt;
    }
    off = mod(off, period);
    const { pos, best, bestCut } = layout();
    counter(best, bestCut, dt);
    drawFx(pos, dt);
    requestAnimationFrame(frame);
  }

  belt.addEventListener("pointerenter", () => { hovering = true; });
  belt.addEventListener("pointerleave", () => { hovering = false; });
  belt.addEventListener("pointerdown", (e) => {
    dragging = true;
    belt.setPointerCapture(e.pointerId);
    belt.classList.add("drag");
    lastX = e.clientX;
    lastT = performance.now();
    dragV = 0;
  });
  belt.addEventListener("pointermove", (e) => {
    if (!dragging) return;
    const now = performance.now();
    const dx = e.clientX - lastX;
    off += dx;
    dragV = (dx / Math.max(8, now - lastT)) * 1000 * 0.8 + dragV * 0.2;
    lastX = e.clientX;
    lastT = now;
  });
  const release = () => {
    if (!dragging) return;
    dragging = false;
    belt.classList.remove("drag");
    vel = dragV;
  };
  belt.addEventListener("pointerup", release);
  belt.addEventListener("pointercancel", release);
  belt.addEventListener("wheel", (e) => {
    if (Math.abs(e.deltaX) > Math.abs(e.deltaY)) {
      e.preventDefault();
      vel += -e.deltaX * 6;
    }
  }, { passive: false });
  addEventListener("resize", () => {
    const frac = period ? off / period : 0;
    measure();
    off = frac * period;
  });

  measure();
  off = W / 2 - 0.62 * cw;
  requestAnimationFrame(frame);
})();
