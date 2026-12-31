(function () {
  "use strict";

  var canvas = document.getElementById("link-graph-canvas");
  var ctx = canvas.getContext("2d");
  var summary = document.getElementById("graph-summary");
  var emptyBox = document.getElementById("graph-empty");
  var tooltip = document.getElementById("graph-tooltip");
  var reheatBtn = document.getElementById("reheat-btn");

  var raw = null;
  try {
    raw = JSON.parse(sessionStorage.getItem("spiderx_oss_graph") || "null");
  } catch (_err) {
    raw = null;
  }

  var nodes = (raw && raw.graph && raw.graph.nodes) || [];
  var edges = (raw && raw.graph && raw.graph.edges) || [];

  if (!nodes.length) {
    summary.textContent = "No graph loaded";
    emptyBox.hidden = false;
    return;
  }

  summary.textContent = (raw.domain || "Site") + " · " + nodes.length + " nodes · " + edges.length + " links";

  var width = 800;
  var height = 520;
  var nodeMap = {};
  var simNodes = nodes.map(function (n, idx) {
    var angle = (idx / Math.max(nodes.length, 1)) * Math.PI * 2;
    var r = 120 + (n.depth || 0) * 35;
    var obj = {
      id: n.id,
      label: n.label || "/",
      status_code: n.status_code || 0,
      issues_count: n.issues_count || 0,
      inlinks: n.inlinks || 0,
      x: width / 2 + Math.cos(angle) * r,
      y: height / 2 + Math.sin(angle) * r,
      vx: 0,
      vy: 0,
    };
    nodeMap[obj.id] = obj;
    return obj;
  });

  var simEdges = edges
    .map(function (e) { return { a: nodeMap[e.source], b: nodeMap[e.target] }; })
    .filter(function (e) { return e.a && e.b; });

  function resize() {
    var rect = canvas.parentElement.getBoundingClientRect();
    var dpr = Math.min(window.devicePixelRatio || 1, 2);
    width = Math.max(300, Math.floor(rect.width));
    height = Math.max(300, Math.floor(rect.height));
    canvas.width = Math.floor(width * dpr);
    canvas.height = Math.floor(height * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }

  function step() {
    var i, j, a, b, dx, dy, dist, force;
    for (i = 0; i < simNodes.length; i++) {
      a = simNodes[i];
      a.vx += (width / 2 - a.x) * 0.0028;
      a.vy += (height / 2 - a.y) * 0.0028;
      for (j = i + 1; j < simNodes.length; j++) {
        b = simNodes[j];
        dx = b.x - a.x;
        dy = b.y - a.y;
        dist = Math.sqrt(dx * dx + dy * dy) || 1;
        if (dist < 180) {
          force = 480 / (dist * dist + 18);
          var fx = (dx / dist) * force;
          var fy = (dy / dist) * force;
          a.vx -= fx;
          a.vy -= fy;
          b.vx += fx;
          b.vy += fy;
        }
      }
    }
    for (i = 0; i < simEdges.length; i++) {
      a = simEdges[i].a;
      b = simEdges[i].b;
      dx = b.x - a.x;
      dy = b.y - a.y;
      dist = Math.sqrt(dx * dx + dy * dy) || 1;
      force = (dist - 88) * 0.012;
      a.vx += (dx / dist) * force;
      a.vy += (dy / dist) * force;
      b.vx -= (dx / dist) * force;
      b.vy -= (dy / dist) * force;
    }
    for (i = 0; i < simNodes.length; i++) {
      a = simNodes[i];
      a.vx *= 0.82;
      a.vy *= 0.82;
      a.x = Math.max(24, Math.min(width - 24, a.x + a.vx));
      a.y = Math.max(24, Math.min(height - 24, a.y + a.vy));
    }
  }

  function colorFor(n) {
    if (n.status_code >= 400 || n.status_code === 0) return "#dc2626";
    if (n.issues_count > 0) return "#d97706";
    return "#10b981";
  }

  function draw() {
    ctx.clearRect(0, 0, width, height);
    ctx.strokeStyle = "rgba(148, 163, 184, 0.22)";
    ctx.lineWidth = 1;
    ctx.beginPath();
    simEdges.forEach(function (e) {
      ctx.moveTo(e.a.x, e.a.y);
      ctx.lineTo(e.b.x, e.b.y);
    });
    ctx.stroke();

    simNodes.forEach(function (n) {
      var radius = Math.min(14, 6 + Math.sqrt(n.inlinks + 1) * 1.6);
      ctx.beginPath();
      ctx.arc(n.x, n.y, radius, 0, Math.PI * 2);
      ctx.fillStyle = colorFor(n);
      ctx.fill();
      ctx.strokeStyle = "#090d11";
      ctx.lineWidth = 1.5;
      ctx.stroke();
    });
  }

  var ticks = 0;
  var rafId = null;
  function animate() {
    step();
    draw();
    ticks += 1;
    if (ticks < 160) rafId = requestAnimationFrame(animate);
  }

  resize();
  window.addEventListener("resize", function () { resize(); draw(); });
  reheatBtn.addEventListener("click", function () {
    ticks = 0;
    if (rafId) cancelAnimationFrame(rafId);
    animate();
  });

  canvas.addEventListener("mousemove", function (evt) {
    var rect = canvas.getBoundingClientRect();
    var mx = evt.clientX - rect.left;
    var my = evt.clientY - rect.top;
    var hit = null;
    for (var i = 0; i < simNodes.length; i++) {
      var n = simNodes[i];
      if (Math.hypot(mx - n.x, my - n.y) < 13) {
        hit = n;
        break;
      }
    }
    if (!hit) {
      tooltip.hidden = true;
      return;
    }
    tooltip.hidden = false;
    tooltip.style.left = Math.min(width - 260, mx + 12) + "px";
    tooltip.style.top = Math.max(8, my - 10) + "px";
    tooltip.textContent = hit.id + " · HTTP " + hit.status_code + " · " + hit.issues_count + " issues";
  });

  canvas.addEventListener("mouseleave", function () {
    tooltip.hidden = true;
  });

  animate();
})();
