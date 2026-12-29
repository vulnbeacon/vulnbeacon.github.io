/* Shared site behaviour: mobile nav, footer year, animated dot background. */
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
      reportBtn.textContent = "Sending\u2026";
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

  // Animated background: only the moving dotted wave field.
  var canvas = document.getElementById("neonBg");
  if (!canvas || !canvas.getContext) return;

  var ctx = canvas.getContext("2d");
  var reduceMotion = !!(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
  var w = 0, h = 0, cx = 0, cy = 0;

  function resize() {
    var dpr = Math.min(window.devicePixelRatio || 1, 2);
    w = window.innerWidth;
    h = window.innerHeight;
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    cx = w * 0.5;
    cy = h * (w < 700 ? 0.38 : 0.42);
  }

  // Dotted wave field. The hills rise toward the center.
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

  function draw(t) {
    ctx.clearRect(0, 0, w, h);
    ctx.globalCompositeOperation = "lighter";
    drawMesh(t);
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
