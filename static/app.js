(() => {
  "use strict";

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  let toastTimer = null;

  function showToast(message, isError = false) {
    const el = $("#toast");
    el.textContent = message;
    el.classList.toggle("error", isError);
    el.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { el.hidden = true; }, 3200);
  }

  function makeEl(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  async function apiRequest(url, options = {}) {
    const resp = await fetch(url, {
      headers: { "Content-Type": "application/json" },
      ...options,
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.error || `Request failed (${resp.status})`);
    }
    return data;
  }

  /* Tabs */
  function switchTab(name) {
    $$(".tab-btn").forEach((btn) => {
      const active = btn.dataset.tab === name;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", String(active));
    });
    $$(".tab-panel").forEach((panel) => {
      const active = panel.id === `panel-${name}`;
      panel.classList.toggle("active", active);
      panel.hidden = !active;
    });
    if (name === "history") {
      loadHistory();
    }
  }

  /* Stats */
  async function loadStats() {
    try {
      const stats = await apiRequest("/api/stats");
      $("#stat-total").textContent = stats.total_scans;
      $("#stat-safe").textContent = stats.safe_count;
      $("#stat-suspicious").textContent = stats.suspicious_count;
      $("#stat-phishing").textContent = stats.phishing_count;
      $("#stat-avg").textContent = Number(stats.average_risk_score).toFixed(1);
    } catch {
      /* Ignore silent stat refresh failure */
    }
  }

  /* Render single scan report safely without innerHTML */
  function buildReportElement(scan) {
    const wrapper = makeEl("div", "report-view");

    // Verdict header
    const verdict = makeEl("div", `verdict-card ${scan.risk_level}`);
    const ring = makeEl("div", "score-ring", `${scan.risk_score}`);
    const info = makeEl("div", "verdict-info");
    const titleRow = makeEl("h3", "", scan.risk_label);
    const badge = makeEl("span", `badge ${scan.risk_level}`, scan.risk_level);
    badge.style.marginLeft = "10px";
    titleRow.appendChild(badge);
    const target = makeEl("p", "verdict-target", scan.target);
    info.appendChild(titleRow);
    info.appendChild(target);
    verdict.appendChild(ring);
    verdict.appendChild(info);
    wrapper.appendChild(verdict);

    // Findings & recommendations grid
    const grid = makeEl("div", "report-grid");

    const findingsCard = makeEl("div", "sub-card");
    findingsCard.appendChild(makeEl("h4", "", `Findings (${(scan.findings || []).length})`));
    const findingList = makeEl("ul", "finding-list");
    (scan.findings || []).forEach((f) => {
      const li = makeEl("li", "finding-item");
      const head = makeEl("div", "finding-head");
      head.appendChild(makeEl("span", "finding-title", f.title));
      const right = makeEl("span", `badge ${f.severity}`, `${f.severity} (+${f.weight})`);
      head.appendChild(right);
      li.appendChild(head);
      li.appendChild(makeEl("p", "finding-desc", f.description));
      findingList.appendChild(li);
    });
    findingsCard.appendChild(findingList);
    grid.appendChild(findingsCard);

    const recCard = makeEl("div", "sub-card");
    recCard.appendChild(makeEl("h4", "", "Recommended Actions"));
    const recList = makeEl("ul", "rec-list");
    (scan.recommendations || []).forEach((r) => {
      recList.appendChild(makeEl("li", "", r));
    });
    recCard.appendChild(recList);

    if (scan.embedded_urls && scan.embedded_urls.length > 0) {
      recCard.appendChild(makeEl("h4", "", "Embedded URLs Checked"));
      recCard.lastChild.style.marginTop = "16px";
      const urlList = makeEl("ul", "finding-list");
      scan.embedded_urls.forEach((u) => {
        const li = makeEl("li", "finding-item");
        const head = makeEl("div", "finding-head");
        head.appendChild(makeEl("span", "verdict-target", u.url));
        head.appendChild(makeEl("span", `badge ${u.risk_level}`, `${u.risk_score}/100`));
        li.appendChild(head);
        if (u.top_finding) {
          li.appendChild(makeEl("p", "finding-desc", u.top_finding));
        }
        urlList.appendChild(li);
      });
      recCard.appendChild(urlList);
    }

    grid.appendChild(recCard);
    wrapper.appendChild(grid);

    // Metadata strip
    const meta = scan.metadata || {};
    const entries = Object.entries(meta).filter(([, v]) => v !== null && v !== "" && !(Array.isArray(v) && v.length === 0));
    if (entries.length > 0) {
      const metaGrid = makeEl("div", "meta-grid");
      entries.forEach(([key, val]) => {
        const box = makeEl("div", "meta-item");
        box.appendChild(makeEl("span", "", key.replace(/_/g, " ")));
        const formatted = Array.isArray(val) ? val.join(", ") : String(val);
        box.appendChild(makeEl("strong", "", formatted));
        metaGrid.appendChild(box);
      });
      wrapper.appendChild(metaGrid);
    }

    return wrapper;
  }

  function renderInto(containerSelector, scan) {
    const container = $(containerSelector);
    container.innerHTML = "";
    container.appendChild(buildReportElement(scan));
    container.hidden = false;
  }

  /* URL Scan */
  async function handleUrlSubmit(e) {
    e.preventDefault();
    const url = $("#url-input").value.trim();
    if (!url) return;
    const btn = $("#url-submit");
    btn.disabled = true;
    btn.textContent = "Scanning...";
    try {
      const result = await apiRequest("/api/analyze/url", {
        method: "POST",
        body: JSON.stringify({ url }),
      });
      renderInto("#url-result", result);
      loadStats();
    } catch (err) {
      showToast(err.message, true);
    } finally {
      btn.disabled = false;
      btn.textContent = "Analyze URL";
    }
  }

  /* Email Scan */
  async function handleEmailSubmit(e) {
    e.preventDefault();
    const payload = {
      sender: $("#email-sender").value.trim(),
      reply_to: $("#email-reply-to").value.trim(),
      subject: $("#email-subject").value.trim(),
      body: $("#email-body").value.trim(),
    };
    const btn = $("#email-submit");
    btn.disabled = true;
    btn.textContent = "Analyzing...";
    try {
      const result = await apiRequest("/api/analyze/email", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      renderInto("#email-result", result);
      loadStats();
    } catch (err) {
      showToast(err.message, true);
    } finally {
      btn.disabled = false;
      btn.textContent = "Analyze Message";
    }
  }

  /* Batch Scan */
  async function handleBatchSubmit(e) {
    e.preventDefault();
    const urls = $("#batch-input").value.trim();
    if (!urls) {
      showToast("Paste at least one URL to scan.", true);
      return;
    }
    const btn = $("#batch-submit");
    btn.disabled = true;
    btn.textContent = "Scanning...";
    try {
      const data = await apiRequest("/api/analyze/batch", {
        method: "POST",
        body: JSON.stringify({ urls }),
      });
      const container = $("#batch-result");
      container.innerHTML = "";

      const summary = makeEl("div", "batch-summary");
      summary.appendChild(makeEl("span", "badge info", `Total: ${data.summary.total}`));
      summary.appendChild(makeEl("span", "badge safe", `Safe: ${data.summary.safe}`));
      summary.appendChild(makeEl("span", "badge suspicious", `Suspicious: ${data.summary.suspicious}`));
      summary.appendChild(makeEl("span", "badge phishing", `Phishing: ${data.summary.phishing}`));
      if (data.summary.failed > 0) {
        summary.appendChild(makeEl("span", "badge high", `Failed: ${data.summary.failed}`));
      }
      container.appendChild(summary);

      const wrap = makeEl("div", "table-wrap");
      const table = makeEl("table", "data-table");
      const thead = makeEl("thead");
      const headRow = makeEl("tr");
      ["URL", "Score", "Verdict", "Top Finding", "Details"].forEach((h) => {
        headRow.appendChild(makeEl("th", "", h));
      });
      thead.appendChild(headRow);
      table.appendChild(thead);

      const tbody = makeEl("tbody");
      data.results.forEach((r) => {
        const tr = makeEl("tr");
        const urlTd = makeEl("td", "target-cell", r.target);
        urlTd.title = r.target;
        tr.appendChild(urlTd);
        tr.appendChild(makeEl("td", "", `${r.risk_score}/100`));
        const verdictTd = makeEl("td");
        verdictTd.appendChild(makeEl("span", `badge ${r.risk_level}`, r.risk_level));
        tr.appendChild(verdictTd);
        tr.appendChild(makeEl("td", "", r.findings[0] ? r.findings[0].title : "-"));
        const actionTd = makeEl("td");
        const viewBtn = makeEl("button", "btn btn-secondary btn-sm", "View");
        viewBtn.type = "button";
        viewBtn.addEventListener("click", () => openModal(r));
        actionTd.appendChild(viewBtn);
        tr.appendChild(actionTd);
        tbody.appendChild(tr);
      });
      table.appendChild(tbody);
      wrap.appendChild(table);
      container.appendChild(wrap);
      container.hidden = false;

      showToast(`Scanned ${data.summary.scanned} URL(s).`);
      loadStats();
    } catch (err) {
      showToast(err.message, true);
    } finally {
      btn.disabled = false;
      btn.textContent = "Run Bulk Scan";
    }
  }

  /* History */
  async function loadHistory() {
    const type = $("#filter-type").value;
    const risk = $("#filter-risk").value;
    const params = new URLSearchParams({ limit: "100" });
    if (type) params.set("scan_type", type);
    if (risk) params.set("risk_level", risk);

    try {
      const data = await apiRequest(`/api/history?${params.toString()}`);
      const tbody = $("#history-tbody");
      tbody.innerHTML = "";
      $("#history-empty").hidden = data.scans.length > 0;

      data.scans.forEach((scan) => {
        const tr = makeEl("tr");
        const ts = scan.created_at ? scan.created_at.replace("T", " ").slice(0, 19) : "";
        tr.appendChild(makeEl("td", "", ts));
        tr.appendChild(makeEl("td", "", scan.scan_type.toUpperCase()));
        const targetTd = makeEl("td", "target-cell", scan.target);
        targetTd.title = scan.target;
        tr.appendChild(targetTd);
        tr.appendChild(makeEl("td", "", `${scan.risk_score}/100`));
        const verdictTd = makeEl("td");
        verdictTd.appendChild(makeEl("span", `badge ${scan.risk_level}`, scan.risk_level));
        tr.appendChild(verdictTd);
        tr.appendChild(makeEl("td", "", scan.findings[0] ? scan.findings[0].title : "-"));

        const actionsTd = makeEl("td");
        const viewBtn = makeEl("button", "btn btn-secondary btn-sm", "View");
        viewBtn.type = "button";
        viewBtn.style.marginRight = "6px";
        viewBtn.addEventListener("click", () => openModal(scan));
        const delBtn = makeEl("button", "btn btn-danger btn-sm", "Delete");
        delBtn.type = "button";
        delBtn.addEventListener("click", () => deleteScan(scan.id));
        actionsTd.appendChild(viewBtn);
        actionsTd.appendChild(delBtn);
        tr.appendChild(actionsTd);

        tbody.appendChild(tr);
      });
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function deleteScan(id) {
    try {
      await apiRequest(`/api/history/${id}`, { method: "DELETE" });
      showToast("Scan deleted.");
      loadHistory();
      loadStats();
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function clearHistory() {
    if (!window.confirm("Delete all stored scan records?")) return;
    try {
      const data = await apiRequest("/api/history", { method: "DELETE" });
      showToast(`Cleared ${data.deleted} scan record(s).`);
      loadHistory();
      loadStats();
    } catch (err) {
      showToast(err.message, true);
    }
  }

  /* Modal */
  function openModal(scan) {
    $("#modal-title").textContent = `Scan Report #${scan.id || ""} (${scan.scan_type.toUpperCase()})`;
    const body = $("#modal-body");
    body.innerHTML = "";
    body.appendChild(buildReportElement(scan));
    $("#detail-modal").hidden = false;
  }

  function closeModal() {
    $("#detail-modal").hidden = true;
  }

  /* Event Wiring */
  $$(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  $("#url-form").addEventListener("submit", handleUrlSubmit);
  $("#email-form").addEventListener("submit", handleEmailSubmit);
  $("#batch-form").addEventListener("submit", handleBatchSubmit);

  $$("[data-sample-url]").forEach((chip) => {
    chip.addEventListener("click", () => {
      $("#url-input").value = chip.dataset.sampleUrl;
      $("#url-input").focus();
    });
  });

  $("#sample-email-safe").addEventListener("click", () => {
    $("#email-sender").value = "GitHub <noreply@github.com>";
    $("#email-reply-to").value = "noreply@github.com";
    $("#email-subject").value = "Weekly repository digest";
    $("#email-body").value = "Hi there, here is a summary of your pull requests and issues from this week. Visit https://github.com/notifications to review them.";
  });

  $("#sample-email-phish").addEventListener("click", () => {
    $("#email-sender").value = "PayPal Security <support-alert@gmail.com>";
    $("#email-reply-to").value = "verify@paypa1-helpdesk.xyz";
    $("#email-subject").value = "URGENT: Your account has been SUSPENDED!!";
    $("#email-body").value = 'Dear Customer,\n\nWe detected unusual activity on your PayPal account. Failure to comply within 24 hours will result in permanent suspension.\nPlease verify your account and enter your password immediately: <a href="http://paypa1-verify.xyz/login">https://paypal.com/verify</a>\nOr open the attached invoice_details.docm.\n\nThank you.';
  });

  $("#sample-batch-fill").addEventListener("click", () => {
    $("#batch-input").value = [
      "https://github.com",
      "https://www.wikipedia.org/wiki/Phishing",
      "https://bit.ly/demo-short-link",
      "http://micros0ft-verify.tk/login?account=update",
      "https://paypal.com@198.51.100.4/secure/reset.exe",
    ].join("\n");
  });

  $("#filter-type").addEventListener("change", loadHistory);
  $("#filter-risk").addEventListener("change", loadHistory);
  $("#clear-history-btn").addEventListener("click", clearHistory);

  $("#modal-close").addEventListener("click", closeModal);
  $("#detail-modal").addEventListener("click", (e) => {
    if (e.target === $("#detail-modal")) closeModal();
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closeModal();
  });

  loadStats();
})();
