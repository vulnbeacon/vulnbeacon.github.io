/* Shared site behaviour: mobile nav, footer year, animated signal background. */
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

  // Report form on the contact page: sends the report by email through Web3Forms.
  var reportForm = document.getElementById("reportForm");
  if (reportForm) {
    var reportStatus = document.getElementById("reportStatus");
    var reportBtn = reportForm.querySelector('button[type="submit"]');
    reportForm.addEventListener("submit", function (e) {
      e.preventDefault();
      if (!reportForm.checkValidity()) {
        reportForm.reportValidity();
        return;
      }
      var keyInput = reportForm.querySelector('input[name="access_key"]');
      if (!keyInput || !keyInput.value || keyInput.value.indexOf("YOUR_") === 0) {
        reportStatus.className = "report-status small err";
        reportStatus.textContent = "The report form is not switched on yet. Please try again later.";
        return;
      }
      var data = {};
      new FormData(reportForm).forEach(function (v, k) { data[k] = v; });
      var label = reportBtn.textContent;
      reportBtn.disabled = true;
      reportBtn.textContent = "Sending…";
      reportStatus.className = "report-status small";
      reportStatus.textContent = "";
      fetch("https://api.web3forms.com/submit", {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify(data)
      })
        .then(function (r) {
          return r.json().then(function (j) { return { ok: r.ok, json: j }; });
        })
        .then(function (res) {
          if (!res.ok || res.json.success !== true) {
            throw new Error(res.json.message || "Send failed");
          }
          reportForm.reset();
          reportStatus.className = "report-status small ok";
          reportStatus.textContent = "Thanks. Your report was sent.";
        })
        .catch(function () {
          reportStatus.className = "report-status small err";
          reportStatus.textContent = "The report could not be sent. Please try again later.";
        })
        .then(function () {
          reportBtn.disabled = false;
          reportBtn.textContent = label;
        });
    });
  }

  // Footer year
  var yearEls = document.querySelectorAll("[data-year]");
  var y = new Date().getFullYear();
  for (var i = 0; i < yearEls.length; i++) yearEls[i].textContent = String(y);

  // Animated background: glowing light streams and a dotted wave field.
  var canvas = document.getElementById("neonBg");
  if (!canvas || !canvas.getContext) return;

  var ctx = canvas.getContext("2d");
  var reduceMotion = !!(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
  var RAY_COLORS = ["56,189,248", "56,189,248", "59,130,246", "99,102,241", "56,189,248", "168,85,247", "236,72,153"];
  var w = 0, h = 0, cx = 0, cy = 0;
  var rays = [], sparks = [];

  function rand(a, b) { return a + Math.random() * (b - a); }

  function seed() {
    var count = Math.round(Math.min(38, Math.max(16, w / 36)));
    rays = [];
    for (var i = 0; i < count; i++) {
      rays.push({
        a: (i / count) * Math.PI * 2 + rand(-0.09, 0.09),
        len: Math.hypot(w, h) * rand(0.6, 0.95),
        bend: Math.min(w, h) * rand(0.05, 0.2) * (Math.random() < 0.5 ? 1 : -1),
        phase: rand(0, Math.PI * 2),
        speed: rand(0.00018, 0.0004),
        width: rand(0.7, 1.5),
        c: RAY_COLORS[i % RAY_COLORS.length],
        pPhase: rand(0, 1),
        pSpeed: rand(0.035, 0.08),
        pSize: rand(1, 2.2)
      });
    }
    sparks = [];
    var sparkCount = Math.round(Math.min(64, Math.max(22, w / 24)));
    for (var s = 0; s < sparkCount; s++) {
      sparks.push({
        a: rand(0, Math.PI * 2),
        d: rand(0, 1),
        speed: rand(0.01, 0.04),
        size: rand(0.7, 1.8),
        tw: rand(0, Math.PI * 2),
        c: s % 3 === 0 ? "125,211,252" : s % 3 === 1 ? "99,102,241" : "56,189,248"
      });
    }
  }

  function resize() {
    var dpr = Math.min(window.devicePixelRatio || 1, 2);
    w = window.innerWidth;
    h = window.innerHeight;
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    cx = w * 0.5;
    cy = h * (w < 700 ? 0.38 : 0.42);
    seed();
  }

  function quad(px, py, ctlx, ctly, ex, ey, tt) {
    var u = 1 - tt;
    return [
      u * u * px + 2 * u * tt * ctlx + tt * tt * ex,
      u * u * py + 2 * u * tt * ctly + tt * tt * ey
    ];
  }

  // Dotted wave field below the horizon. The hills rise toward the glow.
  function drawMesh(t) {
    var cols = w < 600 ? 34 : 46;
    var rows = w < 600 ? 12 : 15;
    var focal = Math.min(w, h) * 1.1;
    var worldHalf = (w * 0.62) / (0.55 * focal);
    ctx.fillStyle = "rgb(125, 211, 252)";
    for (var r = 0; r < rows; r++) {
      var fr = r / (rows - 1);
      var z = 1 + Math.pow(fr, 1.35) * 2.4;
      var scale = focal / z;
      var depthFade = Math.max(0.12, 1 - (z - 1) / 2.6);
      var dotR = Math.max(0.6, Math.min(1.9, 2.6 / z));
      for (var c = 0; c < cols; c++) {
        var fc = c / (cols - 1);
        var fx = fc * 2 - 1;
        var X = fx * worldHalf;
        var hill =
          (Math.sin(X * 1.5 + z * 0.9 + t * 0.0007) * 0.5 +
           Math.sin(X * 2.6 - z * 1.1 - t * 0.00045) * 0.28 + 0.85) *
          Math.exp(-X * X * 0.22);
        var sx = cx + X * scale * 0.55;
        var sy = cy + (1.25 - hill) * scale * 0.78;
        if (sx < -10 || sx > w + 10 || sy < -10 || sy > h + 10) continue;
        var edgeFade = 1 - fx * fx * 0.7;
        var twinkle = 0.75 + 0.25 * Math.sin(t * 0.0012 + c * 0.4 + r * 0.3);
        var alpha = (0.14 + 0.5 * depthFade * edgeFade) * twinkle;
        ctx.globalAlpha = alpha > 1 ? 1 : alpha;
        ctx.beginPath();
        ctx.arc(sx, sy, dotR, 0, Math.PI * 2);
        ctx.fill();
      }
    }
    ctx.globalAlpha = 1;
  }

  function drawGlow(t) {
    var pulse = 0.85 + 0.15 * Math.sin(t * 0.0011);
    var R = Math.min(w, h) * 0.62;
    var g = ctx.createRadialGradient(cx, cy, 0, cx, cy, R);
    g.addColorStop(0, "rgba(125, 211, 252," + (0.34 * pulse).toFixed(3) + ")");
    g.addColorStop(0.16, "rgba(56, 189, 248," + (0.34 * pulse * 0.588).toFixed(3) + ")");
    g.addColorStop(0.45, "rgba(37, 99, 235," + (0.1 * pulse).toFixed(3) + ")");
    g.addColorStop(1, "rgba(37, 99, 235, 0)");
    ctx.fillStyle = g;
    ctx.fillRect(cx - R, cy - R, R * 2, R * 2);
    var cr = Math.min(w, h) * 0.06;
    var c2 = ctx.createRadialGradient(cx, cy, 0, cx, cy, cr);
    c2.addColorStop(0, "rgba(224, 242, 254," + (0.55 * pulse).toFixed(3) + ")");
    c2.addColorStop(1, "rgba(56, 189, 248, 0)");
    ctx.fillStyle = c2;
    ctx.beginPath();
    ctx.arc(cx, cy, cr, 0, Math.PI * 2);
    ctx.fill();
  }

  function drawRays(t) {
    for (var i = 0; i < rays.length; i++) {
      var r = rays[i];
      var ux = Math.cos(r.a), uy = Math.sin(r.a);
      var ex = cx + ux * r.len, ey = cy + uy * r.len;
      var bend = r.bend * Math.sin(t * r.speed + r.phase);
      var ctlx = cx + ux * r.len * 0.46 - uy * bend;
      var ctly = cy + uy * r.len * 0.46 + ux * bend;
      var grad = ctx.createLinearGradient(cx, cy, ex, ey);
      grad.addColorStop(0, "rgba(" + r.c + ",0.34)");
      grad.addColorStop(0.2, "rgba(" + r.c + ",0.26)");
      grad.addColorStop(0.62, "rgba(" + r.c + ",0.1)");
      grad.addColorStop(1, "rgba(" + r.c + ",0)");
      ctx.strokeStyle = grad;
      ctx.lineWidth = r.width;
      ctx.beginPath();
      ctx.moveTo(cx, cy);
      ctx.quadraticCurveTo(ctlx, ctly, ex, ey);
      ctx.stroke();

      // Moving pulse of light along the stream.
      var tt = ((t * 0.001 * r.pSpeed + r.pPhase) % 1 + 1) % 1;
      var pt = quad(cx, cy, ctlx, ctly, ex, ey, tt);
      var fade = Math.sin(tt * Math.PI);
      var size = r.pSize * (0.7 + 0.6 * fade);
      ctx.fillStyle = "rgba(" + r.c + "," + (0.22 * fade).toFixed(3) + ")";
      ctx.beginPath();
      ctx.arc(pt[0], pt[1], size * 3.4, 0, Math.PI * 2);
      ctx.fill();
      ctx.fillStyle = "rgba(240, 249, 255," + (0.85 * fade).toFixed(3) + ")";
      ctx.beginPath();
      ctx.arc(pt[0], pt[1], size, 0, Math.PI * 2);
      ctx.fill();
    }
  }

  function drawSparks(t) {
    var maxD = Math.hypot(w, h) * 0.62;
    for (var i = 0; i < sparks.length; i++) {
      var s = sparks[i];
      var d = ((s.d + t * 0.001 * s.speed) % 1 + 1) % 1;
      var x = cx + Math.cos(s.a) * d * maxD;
      var y = cy + Math.sin(s.a) * d * maxD * 0.72;
      var fade = Math.pow(Math.sin(d * Math.PI), 0.7);
      var a = fade * (0.35 + 0.35 * Math.sin(t * 0.002 + s.tw));
      if (a <= 0.01) continue;
      ctx.fillStyle = "rgba(" + s.c + "," + a.toFixed(3) + ")";
      ctx.beginPath();
      ctx.arc(x, y, s.size, 0, Math.PI * 2);
      ctx.fill();
    }
  }

  function draw(t) {
    ctx.clearRect(0, 0, w, h);
    ctx.globalCompositeOperation = "lighter";
    drawMesh(t);
    drawGlow(t);
    drawRays(t);
    drawSparks(t);
    ctx.globalCompositeOperation = "source-over";
  }

  resize();
  if (reduceMotion) {
    draw(0);
  } else {
    var last = 0;
    var loop = function (t) {
      if (!document.hidden && t - last > 32) {
        draw(t);
        last = t;
      }
      requestAnimationFrame(loop);
    };
    requestAnimationFrame(loop);
  }
  var resizeTimer;
  window.addEventListener("resize", function () {
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(function () {
      resize();
      if (reduceMotion) draw(0);
    }, 150);
  });
})();
