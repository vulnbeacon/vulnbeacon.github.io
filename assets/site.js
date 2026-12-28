/* Shared site behaviour: mobile nav, footer year, subtle neon background. */
(function () {
  "use strict";

  // Mobile navigation
  var toggle = document.querySelector(".nav-toggle");
  var nav = document.getElementById("siteNav");
  if (toggle && nav) {
    toggle.addEventListener("click", function () {
      var open = nav.classList.toggle("open");
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
    });
    nav.addEventListener("click", function (e) {
      if (e.target.closest("a")) {
        nav.classList.remove("open");
        toggle.setAttribute("aria-expanded", "false");
      }
    });
    document.addEventListener("click", function (e) {
      if (!e.target.closest(".site-header")) {
        nav.classList.remove("open");
        toggle.setAttribute("aria-expanded", "false");
      }
    });
  }

  // Footer year
  var yearEls = document.querySelectorAll("[data-year]");
  var y = new Date().getFullYear();
  for (var i = 0; i < yearEls.length; i++) yearEls[i].textContent = String(y);

  // Subtle neon background: slow, transparent, never over content
  var canvas = document.getElementById("neonBg");
  if (!canvas || !canvas.getContext) return;
  if (window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;

  var ctx = canvas.getContext("2d");
  var colors = ["56,189,248", "168,85,247", "236,72,153", "46,230,168", "99,102,241"];
  var blobs = [];
  var w = 0, h = 0;

  function resize() {
    var dpr = Math.min(window.devicePixelRatio || 1, 2);
    w = window.innerWidth;
    h = window.innerHeight;
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }
  function seed() {
    blobs.length = 0;
    var count = Math.max(3, Math.min(6, Math.round(w / 260)));
    for (var i = 0; i < count; i++) {
      blobs.push({
        x: Math.random() * w,
        y: Math.random() * h,
        r: 150 + Math.random() * 200,
        vx: (Math.random() - 0.5) * 0.22,
        vy: (Math.random() - 0.5) * 0.22,
        c: colors[i % colors.length],
        p: Math.random() * Math.PI * 2
      });
    }
  }
  function draw(t) {
    ctx.clearRect(0, 0, w, h);
    ctx.globalCompositeOperation = "lighter";
    for (var i = 0; i < blobs.length; i++) {
      var b = blobs[i];
      b.x += b.vx;
      b.y += b.vy;
      if (b.x < -b.r) b.x = w + b.r; else if (b.x > w + b.r) b.x = -b.r;
      if (b.y < -b.r) b.y = h + b.r; else if (b.y > h + b.r) b.y = -b.r;
      var pulse = 0.8 + 0.2 * Math.sin(t / 5200 + b.p);
      var g = ctx.createRadialGradient(b.x, b.y, 0, b.x, b.y, b.r);
      g.addColorStop(0, "rgba(" + b.c + ",0.11)");
      g.addColorStop(0.5, "rgba(" + b.c + ",0.04)");
      g.addColorStop(1, "rgba(" + b.c + ",0)");
      ctx.fillStyle = g;
      ctx.beginPath();
      ctx.arc(b.x, b.y, b.r * pulse, 0, Math.PI * 2);
      ctx.fill();
    }
    ctx.lineWidth = 1;
    for (var a = 0; a < blobs.length; a++) {
      for (var c = a + 1; c < blobs.length; c++) {
        var b1 = blobs[a], b2 = blobs[c];
        var d = Math.hypot(b1.x - b2.x, b1.y - b2.y);
        if (d < 380) {
          ctx.strokeStyle = "rgba(56,189,248," + (0.045 * (1 - d / 380)).toFixed(3) + ")";
          ctx.beginPath();
          ctx.moveTo(b1.x, b1.y);
          ctx.lineTo(b2.x, b2.y);
          ctx.stroke();
        }
      }
    }
    ctx.globalCompositeOperation = "source-over";
  }

  resize();
  seed();
  var last = 0;
  function loop(t) {
    if (!document.hidden && t - last > 32) {
      draw(t);
      last = t;
    }
    requestAnimationFrame(loop);
  }
  requestAnimationFrame(loop);
  var resizeTimer;
  window.addEventListener("resize", function () {
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(function () { resize(); seed(); }, 150);
  });
})();
