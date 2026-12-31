(function () {
  "use strict";

  var state = {
    mode: "crawl",
    currentCrawl: null,
    selectedUrl: null,
    activeTab: "pages",
    severity: "all",
    search: "",
  };

  var $ = function (id) { return document.getElementById(id); };

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function showAlert(msg) {
    var box = $("alert-box");
    if (!msg) {
      box.hidden = true;
      box.textContent = "";
      return;
    }
    box.textContent = msg;
    box.hidden = false;
  }

  function setStatus(msg, busy) {
    $("status-text").textContent = msg;
    $("progress-rail").hidden = !busy;
    $("run-btn").disabled = !!busy;
    var label = $("run-btn").querySelector(".btn-label");
    if (label) {
      if (busy) {
        label.textContent = state.mode === "crawl" ? "Crawling…" : "Checking…";
      } else {
        label.textContent = state.mode === "crawl" ? "Run Crawl" : "Check Page";
      }
    }
  }

  function switchView(name) {
    document.querySelectorAll(".view-panel").forEach(function (panel) {
      panel.hidden = panel.id !== "view-" + name;
    });
    document.querySelectorAll(".nav-btn").forEach(function (btn) {
      var active = btn.getAttribute("data-view") === name;
      btn.classList.toggle("is-active", active);
      if (active) btn.setAttribute("aria-current", "page");
      else btn.removeAttribute("aria-current");
    });
    if (name === "diff") loadSavedCrawls();
  }

  function setMode(mode) {
    state.mode = mode;
    document.querySelectorAll(".mode-btn").forEach(function (btn) {
      var active = btn.getAttribute("data-mode") === mode;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-pressed", active ? "true" : "false");
    });
    $("limit-wrap").hidden = mode !== "crawl";
    var label = $("run-btn").querySelector(".btn-label");
    if (label && !$("run-btn").disabled) {
      label.textContent = mode === "crawl" ? "Run Crawl" : "Check Page";
    }
  }

  function switchTab(name) {
    state.activeTab = name;
    document.querySelectorAll(".tab-btn").forEach(function (btn) {
      var active = btn.getAttribute("data-tab") === name;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
    ["pages", "issues", "checks"].forEach(function (t) {
      $("tab-" + t).hidden = t !== name;
    });
    var filterBar = document.querySelector(".filter-bar");
    if (filterBar) filterBar.hidden = name === "checks";
  }

  function getIssueItems(page) {
    if (Array.isArray(page.issue_items) && page.issue_items.length) return page.issue_items;
    return (page.issues || []).map(function (item) {
      var msg = typeof item === "string" ? item : ((item && (item.message || item.issue)) || String(item));
      return { severity: "medium", message: msg };
    });
  }

  function severityBadge(sev) {
    var s = (sev || "medium").toLowerCase();
    var cls = s === "high" ? "badge-high" : (s === "low" ? "badge-low" : "badge-medium");
    return el("span", "badge " + cls, s.toUpperCase());
  }

  function statusBadge(code) {
    var c = Number(code || 0);
    var cls = c >= 200 && c < 300 ? "badge-pass" : (c >= 300 && c < 400 ? "badge-medium" : "badge-high");
    return el("span", "badge " + cls, c ? String(c) : "ERR");
  }

  function renderKPIs(crawl) {
    var s = crawl.summary || {};
    $("kpi-pages").textContent = String(s.pages_crawled ?? 0);
    $("kpi-ok").textContent = String(s.ok_200 ?? 0);
    $("kpi-errors").textContent = String(s.errors ?? 0);
    $("kpi-issues").textContent = String(s.total_issues ?? 0);
    $("kpi-ms").textContent = String(s.avg_response_ms ?? 0) + " ms";
  }

  function filteredPages() {
    var pages = (state.currentCrawl && state.currentCrawl.pages) || [];
    var q = state.search.trim().toLowerCase();
    return pages.filter(function (p) {
      if (state.severity !== "all") {
        var hasMatch = getIssueItems(p).some(function (it) {
          return (it.severity || "").toLowerCase() === state.severity;
        });
        if (!hasMatch) return false;
      }
      if (!q) return true;
      var hay = [p.url, p.title, (p.issues || []).join(" ")].join(" ").toLowerCase();
      return hay.indexOf(q) !== -1;
    });
  }

  function renderPagesTable() {
    var tbody = $("pages-tbody");
    tbody.replaceChildren();
    var rows = filteredPages();
    if (!rows.length) {
      var tr = el("tr");
      var td = el("td", "muted", "No pages match the current filter.");
      td.colSpan = 5;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    rows.forEach(function (p) {
      var tr = el("tr");
      tr.tabIndex = 0;
      tr.setAttribute("aria-selected", state.selectedUrl === p.url ? "true" : "false");
      if (state.selectedUrl === p.url) tr.classList.add("is-selected");
      var urlTd = el("td", "url-cell", p.url);
      urlTd.title = p.url;
      var statusTd = el("td");
      statusTd.appendChild(statusBadge(p.status_code));
      tr.appendChild(urlTd);
      tr.appendChild(statusTd);
      tr.appendChild(el("td", "", String(p.word_count ?? 0)));
      tr.appendChild(el("td", "", String(p.response_ms ?? 0) + " ms"));
      tr.appendChild(el("td", "", String((p.issues || []).length)));
      function selectRow() {
        state.selectedUrl = p.url;
        renderPagesTable();
        renderInspector(p);
      }
      tr.addEventListener("click", selectRow);
      tr.addEventListener("keydown", function (evt) {
        if (evt.key === "Enter" || evt.key === " ") {
          evt.preventDefault();
          selectRow();
        }
      });
      tbody.appendChild(tr);
    });
  }

  function renderIssuesTable() {
    var tbody = $("issues-tbody");
    tbody.replaceChildren();
    var pages = (state.currentCrawl && state.currentCrawl.pages) || [];
    var q = state.search.trim().toLowerCase();
    var items = [];
    pages.forEach(function (p) {
      getIssueItems(p).forEach(function (it) {
        if (state.severity !== "all" && it.severity !== state.severity) return;
        if (q && (it.message + " " + p.url).toLowerCase().indexOf(q) === -1) return;
        items.push({ severity: it.severity, message: it.message, url: p.url });
      });
    });
    var rank = { high: 0, medium: 1, low: 2 };
    items.sort(function (a, b) {
      return (rank[a.severity] ?? 9) - (rank[b.severity] ?? 9);
    });
    if (!items.length) {
      var emptyTr = el("tr");
      var emptyTd = el("td", "muted", "No issues found for this filter.");
      emptyTd.colSpan = 3;
      emptyTr.appendChild(emptyTd);
      tbody.appendChild(emptyTr);
      return;
    }
    items.slice(0, 400).forEach(function (it) {
      var tr = el("tr");
      var sTd = el("td");
      sTd.appendChild(severityBadge(it.severity));
      tr.appendChild(sTd);
      tr.appendChild(el("td", "", it.message));
      var uTd = el("td", "url-cell", it.url);
      uTd.title = it.url;
      tr.appendChild(uTd);
      tbody.appendChild(tr);
    });
  }

  function renderDeepChecks(crawl) {
    var wrap = $("deep-checks-container");
    wrap.replaceChildren();
    var hc = crawl.homepage_checks || {};
    var llms = crawl.llms || null;
    var cards = [];

    if (llms) {
      var exists = llms.llms_txt && llms.llms_txt.exists;
      cards.push({
        title: "/llms.txt Readiness",
        badge: exists ? "PASS" : "MISSING",
        badgeCls: exists ? "badge-pass" : "badge-medium",
        body: exists
          ? "Found valid text/plain /llms.txt (" + (llms.llms_txt.word_count || 0) + " words)."
          : "No valid /llms.txt found. Return HTTP 200 text/plain rather than an HTML fallback.",
      });
    }
    if (hc.schema) {
      var entCount = hc.schema.entities_count !== undefined
        ? hc.schema.entities_count
        : (hc.schema.entities || []).length;
      var parseErrs = (hc.schema.parse_errors || []).length;
      var critErrs = hc.schema.critical_errors || 0;
      var warnCnt = hc.schema.warnings || 0;
      var schemaBadge = (critErrs > 0 || parseErrs > 0)
        ? "ERRORS"
        : (warnCnt > 0 ? warnCnt + " WARN" : (entCount > 0 ? entCount + " VALID" : "NONE"));
      var schemaCls = (critErrs > 0 || parseErrs > 0)
        ? "badge-high"
        : (warnCnt > 0 ? "badge-medium" : (entCount > 0 ? "badge-pass" : "badge-low"));
      var schemaTypes = (hc.schema.types_found || []).join(", ");
      cards.push({
        title: "Structured Data (JSON-LD)",
        badge: schemaBadge,
        badgeCls: schemaCls,
        body: (hc.schema.overall_status || "Checked")
          + (schemaTypes ? " · Types: " + schemaTypes : "")
          + (parseErrs ? " · " + parseErrs + " parse error(s)" : ""),
      });
    }
    if (hc.social) {
      var sScore = hc.social.score;
      cards.push({
        title: "Social Cards (OG / X)",
        badge: sScore !== undefined ? String(sScore) + "/100" : "CHECKED",
        badgeCls: sScore >= 70 ? "badge-pass" : (sScore >= 40 ? "badge-medium" : "badge-high"),
        body: (hc.social.issues && hc.social.issues.length)
          ? hc.social.issues.slice(0, 2).map(function (i) { return typeof i === "string" ? i : (i.message || ""); }).join(" · ")
          : "Core Open Graph and X/Twitter card tags look healthy.",
      });
    }
    if (hc.ssr) {
      var ssrScore = hc.ssr.ssr_score;
      var ssrBadge = ssrScore !== undefined ? String(ssrScore) + "/100" : (hc.ssr.has_empty_shell ? "RISK" : "CHECKED");
      var ssrCls = ssrScore >= 85 ? "badge-pass" : (ssrScore >= 55 ? "badge-medium" : "badge-high");
      var fw = (hc.ssr.detected_ssr_frameworks || []).join(", ");
      var ssrIssue = (hc.ssr.issues && hc.ssr.issues[0] && hc.ssr.issues[0].message) || "";
      cards.push({
        title: "SSR vs CSR Rendering",
        badge: ssrBadge,
        badgeCls: ssrCls,
        body: (hc.ssr.verdict || "Checked raw HTML visibility")
          + (hc.ssr.raw_word_count !== undefined ? " · " + hc.ssr.raw_word_count + " SSR words" : "")
          + (fw ? " · " + fw : "")
          + (ssrIssue ? " · " + ssrIssue : ""),
      });
    }
    if (hc.mobile) {
      var mScore = hc.mobile.score;
      var mIssue = (hc.mobile.issues && hc.mobile.issues[0] && hc.mobile.issues[0].message) || "";
      cards.push({
        title: "Mobile Viewport Audit",
        badge: mScore !== undefined ? String(mScore) + "/100" : "CHECKED",
        badgeCls: mScore >= 75 ? "badge-pass" : (mScore >= 55 ? "badge-medium" : "badge-high"),
        body: (hc.mobile.mobile_grade ? "Grade " + hc.mobile.mobile_grade + " · " : "")
          + (mIssue || ((hc.mobile.issues || []).length + " mobile issue(s).")),
      });
    }
    if (hc.soft404) {
      var isSoft = !!hc.soft404.is_soft_404;
      var signals = (hc.soft404.signals_triggered || []).join(" · ");
      cards.push({
        title: "Soft-404 Check",
        badge: isSoft ? "FLAGGED" : "CLEAN",
        badgeCls: isSoft ? "badge-high" : "badge-pass",
        body: isSoft
          ? (signals || hc.soft404.recommendation || "Entry page looks like an error or empty page returning HTTP 200.")
          : "Entry page does not look like a disguised 404 or empty state.",
      });
    }
    if (hc.assets) {
      var aScore = hc.assets.score;
      var aIssues = (hc.assets.issues || []).length;
      cards.push({
        title: "Assets & Render Blockers",
        badge: aScore !== undefined ? String(aScore) + "/100" : "CHECKED",
        badgeCls: aScore >= 75 ? "badge-pass" : (aScore >= 50 ? "badge-medium" : "badge-high"),
        body: aIssues
          ? aIssues + " asset or render-blocking finding(s) on entry page."
          : "No critical asset or render-blocking warnings detected.",
      });
    }
    if (hc.redirects && typeof hc.redirects.hop_count === "number") {
      cards.push({
        title: "Entry Redirects",
        badge: hc.redirects.loop_detected ? "LOOP" : (hc.redirects.hop_count + " HOPS"),
        badgeCls: hc.redirects.loop_detected ? "badge-high" : (hc.redirects.hop_count > 1 ? "badge-medium" : "badge-pass"),
        body: "Final status HTTP " + (hc.redirects.final_status || 0) + " → " + (hc.redirects.final_url || ""),
      });
    }
    if (crawl.robots) {
      var botEntries = Object.entries(crawl.robots.ai_bots || {});
      var blockedBots = botEntries.filter(function (pair) { return pair[1] && pair[1].allowed === false; }).map(function (pair) { return pair[0]; });
      cards.push({
        title: "robots.txt & AI Bots",
        badge: crawl.robots.found ? "FOUND" : "MISSING",
        badgeCls: crawl.robots.found ? "badge-pass" : "badge-low",
        body: crawl.robots.found
          ? ("Sitemaps: " + (crawl.robots.sitemaps || []).length
            + (botEntries.length ? (" · Blocked bots: " + (blockedBots.length ? blockedBots.join(", ") : "none")) : ""))
          : "No robots.txt returned at site root.",
      });
    }

    if (!cards.length) {
      wrap.appendChild(el("p", "muted", "Deep checks populate after crawling or checking a public URL."));
      return;
    }

    cards.forEach(function (c) {
      var card = el("div", "check-card");
      var h = el("h3");
      h.appendChild(el("span", "", c.title));
      h.appendChild(el("span", "badge " + c.badgeCls, c.badge));
      card.appendChild(h);
      card.appendChild(el("p", "", c.body));
      wrap.appendChild(card);
    });
  }

  function renderInspector(page) {
    var body = $("inspector-body");
    body.replaceChildren();
    if (!page) {
      $("inspector-status").textContent = "Select a row";
      body.appendChild(el("p", "muted", "Click any crawled page to inspect details."));
      return;
    }
    $("inspector-status").textContent = "HTTP " + (page.status_code || 0);
    body.appendChild(el("div", "insp-url", page.url));

    var dl = el("dl", "meta-list");
    var fields = [
      ["Title", (page.title || "(missing)") + " (" + (page.title_length || 0) + " ch" + (page.title_px ? " · " + page.title_px + "px" : "") + ")"],
      ["H1", page.h1 || "(missing)"],
      ["Meta Desc", (page.meta_description ? page.meta_description.slice(0, 90) : "(missing)") + " (" + (page.meta_description_length || 0) + " ch" + (page.meta_description_px ? " · " + page.meta_description_px + "px" : "") + ")"],
      ["Canonical", page.canonical || "(none)"],
      ["Words / Depth", String(page.word_count || 0) + " words · d=" + String(page.depth || 0)],
      ["Images", String(page.images_count || 0) + " total · " + String(page.images_missing_alt || 0) + " missing alt"],
    ];
    fields.forEach(function (pair) {
      var box = el("div", "meta-item");
      box.appendChild(el("dt", "", pair[0]));
      box.appendChild(el("dd", "", pair[1]));
      dl.appendChild(box);
    });
    body.appendChild(dl);

    var inspIssues = getIssueItems(page);
    var head = el("strong", "", "Issues (" + inspIssues.length + ")");
    body.appendChild(head);
    var ul = el("ul", "issue-list");
    if (!inspIssues.length) {
      var okLi = el("li");
      okLi.appendChild(el("span", "badge badge-pass", "CLEAN"));
      okLi.appendChild(el("span", "", "No deterministic issues flagged on this page."));
      ul.appendChild(okLi);
    } else {
      inspIssues.forEach(function (it) {
        var li = el("li");
        li.appendChild(severityBadge(it.severity));
        li.appendChild(el("span", "", it.message));
        ul.appendChild(li);
      });
    }
    body.appendChild(ul);
  }

  function applyCrawlData(crawl) {
    state.currentCrawl = crawl;
    state.selectedUrl = crawl.pages && crawl.pages[0] ? crawl.pages[0].url : null;
    try {
      sessionStorage.setItem("spiderx_oss_graph", JSON.stringify({
        domain: crawl.domain || "",
        graph: crawl.graph || { nodes: [], edges: [] },
      }));
    } catch (_err) {
      // sessionStorage quota ignored safely
    }
    $("empty-state").hidden = true;
    $("results-grid").hidden = false;
    renderKPIs(crawl);
    renderPagesTable();
    renderIssuesTable();
    renderDeepChecks(crawl);
    renderInspector(crawl.pages && crawl.pages[0]);
    if (crawl.domain) {
      $("orphan-url").value = crawl.start_url || ("https://" + crawl.domain);
      $("indexnow-host").value = crawl.domain;
    }
  }

  async function postJson(endpoint, payload) {
    var resp = await fetch(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload || {}),
    });
    var data = await resp.json().catch(function () { return {}; });
    if (!resp.ok || data.ok === false) {
      throw new Error(data.error || ("Request failed (HTTP " + resp.status + ")"));
    }
    return data;
  }

  async function downloadExport(endpoint, filenameFallback) {
    if (!state.currentCrawl || !state.currentCrawl.pages) {
      showAlert("Run a crawl first before exporting.");
      return;
    }
    showAlert("");
    try {
      var resp = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          domain: state.currentCrawl.domain || "site",
          pages: state.currentCrawl.pages,
        }),
      });
      if (!resp.ok) {
        var err = await resp.json().catch(function () { return {}; });
        throw new Error(err.error || "Export failed.");
      }
      var blob = await resp.blob();
      var url = URL.createObjectURL(blob);
      var a = document.createElement("a");
      a.href = url;
      a.download = filenameFallback;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      setStatus("Exported " + filenameFallback, false);
    } catch (e) {
      showAlert(e.message);
    }
  }

  async function handleRun(evt) {
    evt.preventDefault();
    showAlert("");
    var rawUrl = $("target-url").value.trim();
    if (!rawUrl) {
      showAlert("Enter a public website URL like https://example.com.");
      return;
    }
    if (!/^https?:\/\//i.test(rawUrl)) {
      rawUrl = "https://" + rawUrl;
      $("target-url").value = rawUrl;
    }

    if (state.mode === "crawl") {
      setStatus("Crawling " + rawUrl + "…", true);
      try {
        var data = await postJson("/api/crawl", {
          url: rawUrl,
          max_pages: Number($("max-pages").value || 40),
          respect_robots: $("opt-robots").checked,
          use_sitemap: $("opt-sitemap").checked,
        });
        applyCrawlData(data);
        setStatus(
          "Done · " + data.summary.pages_crawled + " pages · " + data.summary.total_issues + " issues",
          false
        );
      } catch (e) {
        showAlert(e.message);
        setStatus("Crawl stopped", false);
      }
    } else {
      setStatus("Running deep page checks on " + rawUrl + "…", true);
      try {
        var res = await postJson("/api/check-url", { url: rawUrl });
        var p = res.page;
        var singleLabel = "/";
        try {
          singleLabel = new URL(p.url).pathname || "/";
        } catch (_uerr) {}
        var wrapped = {
          domain: new URL(res.final_url || rawUrl).hostname,
          start_url: res.final_url || rawUrl,
          summary: {
            pages_crawled: 1,
            ok_200: p.status_code === 200 ? 1 : 0,
            errors: p.status_code >= 400 || p.status_code === 0 ? 1 : 0,
            total_issues: (p.issues || []).length,
            avg_response_ms: p.response_ms || 0,
          },
          homepage_checks: res.checks,
          llms: res.checks.llms,
          pages: [p],
          graph: {
            nodes: [{ id: p.url, label: singleLabel, status_code: p.status_code, issues_count: (p.issues || []).length, inlinks: 0, depth: 0 }],
            edges: [],
          },
        };
        applyCrawlData(wrapped);
        switchTab("checks");
        setStatus("Page check complete · " + (p.issues || []).length + " issues", false);
      } catch (e) {
        showAlert(e.message);
        setStatus("Check failed", false);
      }
    }
  }

  async function loadSavedCrawls() {
    var list = $("saved-list");
    var sBase = $("diff-base");
    var sCmp = $("diff-compare");
    list.replaceChildren();
    sBase.replaceChildren();
    sCmp.replaceChildren();
    try {
      var resp = await fetch("/api/crawls");
      var data = await resp.json();
      var crawls = data.crawls || [];
      if (!crawls.length) {
        list.appendChild(el("p", "muted", "No saved crawls yet. Run a crawl and click Save."));
        return;
      }
      crawls.forEach(function (c) {
        var opt1 = el("option", "", c.name + " (" + c.pages_crawled + "p)");
        opt1.value = c.id;
        var opt2 = opt1.cloneNode(true);
        sBase.appendChild(opt1);
        sCmp.appendChild(opt2);

        var row = el("div", "saved-row");
        var meta = el("div", "saved-meta");
        meta.appendChild(el("strong", "", c.name));
        meta.appendChild(el("span", "", c.pages_crawled + " pages · " + c.total_issues + " issues"));
        row.appendChild(meta);

        var acts = el("div", "export-bar");
        var loadBtn = el("button", "btn-sm", "Load");
        loadBtn.type = "button";
        loadBtn.addEventListener("click", async function () {
          try {
            var r = await fetch("/api/crawls/load?id=" + encodeURIComponent(c.id));
            var d = await r.json();
            if (!r.ok || !d.ok || !d.crawl) {
              throw new Error(d.error || "Could not load saved crawl.");
            }
            applyCrawlData(d.crawl);
            switchView("workspace");
            setStatus("Loaded " + c.name, false);
          } catch (e) {
            showAlert(e.message);
          }
        });
        var delBtn = el("button", "btn-sm btn-danger", "Delete");
        delBtn.type = "button";
        delBtn.addEventListener("click", async function () {
          try {
            await postJson("/api/crawls/delete", { id: c.id });
            loadSavedCrawls();
          } catch (e) {
            showAlert(e.message);
          }
        });
        acts.appendChild(loadBtn);
        acts.appendChild(delBtn);
        row.appendChild(acts);
        list.appendChild(row);
      });
      if (crawls.length >= 2) sBase.selectedIndex = 1;
    } catch (e) {
      list.appendChild(el("p", "muted", "Could not load saved crawls."));
    }
  }

  // Event wiring
  $("crawl-form").addEventListener("submit", handleRun);
  document.querySelectorAll(".nav-btn").forEach(function (btn) {
    btn.addEventListener("click", function () { switchView(btn.getAttribute("data-view")); });
  });
  document.querySelectorAll(".mode-btn").forEach(function (btn) {
    btn.addEventListener("click", function () { setMode(btn.getAttribute("data-mode")); });
  });
  document.querySelectorAll(".tab-btn").forEach(function (btn) {
    btn.addEventListener("click", function () { switchTab(btn.getAttribute("data-tab")); });
  });
  document.querySelectorAll(".chip").forEach(function (chip) {
    chip.setAttribute("aria-pressed", chip.classList.contains("is-active") ? "true" : "false");
    chip.addEventListener("click", function () {
      state.severity = chip.getAttribute("data-sev");
      document.querySelectorAll(".chip").forEach(function (c) {
        var active = c === chip;
        c.classList.toggle("is-active", active);
        c.setAttribute("aria-pressed", active ? "true" : "false");
      });
      renderPagesTable();
      renderIssuesTable();
    });
  });
  $("search-input").addEventListener("input", function (e) {
    state.search = e.target.value;
    renderPagesTable();
    renderIssuesTable();
  });

  $("fill-example-btn").addEventListener("click", function () {
    $("target-url").value = "https://example.com";
    $("target-url").focus();
  });
  $("open-saved-btn").addEventListener("click", function () { switchView("diff"); });
  $("refresh-crawls-btn").addEventListener("click", loadSavedCrawls);

  $("save-crawl-btn").addEventListener("click", async function () {
    if (!state.currentCrawl) return;
    try {
      var res = await postJson("/api/crawls/save", { crawl: state.currentCrawl });
      setStatus("Saved crawl: " + res.name, false);
    } catch (e) {
      showAlert(e.message);
    }
  });
  $("export-csv-btn").addEventListener("click", function () {
    var d = (state.currentCrawl && state.currentCrawl.domain) || "site";
    downloadExport("/api/export/csv", "spiderx-oss-" + d + ".csv");
  });
  $("export-xlsx-btn").addEventListener("click", function () {
    var d = (state.currentCrawl && state.currentCrawl.domain) || "site";
    downloadExport("/api/export/xlsx", "spiderx-oss-" + d + ".xlsx");
  });
  $("export-xml-btn").addEventListener("click", function () {
    var d = (state.currentCrawl && state.currentCrawl.domain) || "site";
    downloadExport("/api/export/sitemap", "spiderx-oss-" + d + ".xml");
  });

  $("run-diff-btn").addEventListener("click", async function () {
    var out = $("diff-output");
    var baseId = $("diff-base").value;
    var cmpId = $("diff-compare").value;
    if (!baseId || !cmpId) {
      out.textContent = "Save at least two crawls before comparing.";
      return;
    }
    if (baseId === cmpId) {
      out.textContent = "Choose two different crawls to compare.";
      return;
    }
    out.textContent = "Comparing…";
    try {
      var res = await postJson("/api/diff", { base_id: baseId, compare_id: cmpId });
      var diff = res.diff || {};
      var s = diff.summary || {};
      var lines = [
        "Fixed issues: " + (s.fixed_issues_count ?? 0),
        "New regressions: " + (s.new_regressions_count ?? 0),
        "Persistent issues: " + (s.persistent_issues_count ?? 0),
        "Added pages: " + (s.added_pages_count ?? 0),
        "Removed pages: " + (s.removed_pages_count ?? 0),
        "Status shifts: " + (s.status_shifts_count ?? 0),
      ];
      if ((diff.new_regressions || []).length) {
        lines.push("", "New Regressions:");
        diff.new_regressions.slice(0, 15).forEach(function (it) { lines.push("  - " + it.url + ": " + it.issue); });
      }
      if ((diff.fixed_issues || []).length) {
        lines.push("", "Fixed Issues:");
        diff.fixed_issues.slice(0, 15).forEach(function (it) { lines.push("  + " + it.url + ": " + it.issue); });
      }
      if ((diff.status_shifts || []).length) {
        lines.push("", "Status Shifts:");
        diff.status_shifts.slice(0, 15).forEach(function (it) { lines.push("  * " + it.url + ": " + it.old_status + " → " + it.new_status); });
      }
      out.textContent = lines.join("\n");
    } catch (e) {
      out.textContent = "Error: " + e.message;
    }
  });

  $("run-redirect-btn").addEventListener("click", async function () {
    var out = $("redirect-output");
    out.textContent = "Tracing hops…";
    try {
      var res = await postJson("/api/redirects", { url: $("redirect-url").value.trim() });
      out.textContent = JSON.stringify(res, null, 2);
    } catch (e) {
      out.textContent = "Error: " + e.message;
    }
  });

  $("run-orphan-btn").addEventListener("click", async function () {
    var out = $("orphan-output");
    var target = $("orphan-url").value.trim();
    out.textContent = "Scanning sitemap against crawled pages…";
    try {
      var payload = { url: target };
      if (state.currentCrawl && state.currentCrawl.domain && state.currentCrawl.pages) {
        try {
          var targetHost = new URL(/^https?:\/\//i.test(target) ? target : "https://" + target).hostname.replace(/^www\./i, "").toLowerCase();
          var crawlHost = String(state.currentCrawl.domain).replace(/^www\./i, "").toLowerCase();
          if (targetHost === crawlHost) {
            payload.crawled_urls = state.currentCrawl.pages.map(function (p) { return p.url; });
          }
        } catch (_err) {}
      }
      var res = await postJson("/api/orphans", payload);
      out.textContent = JSON.stringify(res, null, 2);
    } catch (e) {
      out.textContent = "Error: " + e.message;
    }
  });

  $("run-indexnow-btn").addEventListener("click", async function () {
    var out = $("indexnow-output");
    out.textContent = "Building dry-run payload…";
    try {
      var urls = $("indexnow-urls").value.split(/\r?\n/).map(function (s) { return s.trim(); }).filter(Boolean);
      var res = await postJson("/api/indexnow", {
        host: $("indexnow-host").value.trim(),
        urls: urls,
        dry_run: true,
      });
      out.textContent = JSON.stringify(res, null, 2);
    } catch (e) {
      out.textContent = "Error: " + e.message;
    }
  });
})();
