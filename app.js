(function () {
  "use strict";

  const input = document.querySelector("#content-input");
  const count = document.querySelector("#character-count");
  const hint = document.querySelector("#input-hint");
  const error = document.querySelector("#input-error");
  const resultContent = document.querySelector("#result-content");
  const emptyState = document.querySelector("#empty-state");
  const tabs = [...document.querySelectorAll(".tab-button")];
  let kind = "message";

  const STORAGE_KEY = "physhiscan-history-v1";

  function escapeHtml(value) {
    return String(value).replace(/[&<>"']/g, (char) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'" : "&#039;" }[char]));
  }

  function readHistory() {
    try { return JSON.parse(localStorage.getItem(STORAGE_KEY) || "[]"); } catch (_) { return []; }
  }

  function saveHistory(report) {
    const history = readHistory();
    history.unshift({ ...report, storedAt: new Date().toISOString(), kind });
    localStorage.setItem(STORAGE_KEY, JSON.stringify(history.slice(0, 20)));
  }

  function verdictLabel(verdict) {
    return { DANGEROUS: "Dangerous", SUSPICIOUS: "Suspicious", NO_KNOWN_RISK: "No known risk", UNKNOWN: "Unknown" }[verdict];
  }

  function verdictClass(verdict) {
    if (verdict === "DANGEROUS") return "verdict-high";
    if (verdict === "SUSPICIOUS") return "verdict-caution";
    if (verdict === "NO_KNOWN_RISK") return "verdict-low";
    return "verdict-caution";
  }

  function renderReport(report) {
    const score = report.riskScore;
    const evidence = report.findings.map((item) => `
      <li class="evidence-item ${item.severity === "high" || item.severity === "critical" ? "is-high" : item.severity === "low" || item.severity === "info" ? "is-low" : ""}">
        <span class="evidence-marker"></span>
        <div><strong>${escapeHtml(item.title)}</strong><p>${escapeHtml(item.detail)}</p></div>
      </li>`).join("");
    const unchecked = report.checks.filter((item) => item.status !== "completed").map((item) =>
      `<li><strong>${escapeHtml(item.name)}:</strong> ${escapeHtml(item.reason || item.status.replace("_", " "))}</li>`).join("");
    const completed = report.checks.filter((item) => item.status === "completed").map((item) => escapeHtml(item.name)).join(", ");
    const scoreText = score === null ? "No reliable score" : `${score} / 100`;
    const scoreColor = score !== null && score >= 70 ? "is-high" : score !== null && score >= 35 ? "is-caution" : "";

    resultContent.innerHTML = `
      <div class="result-header">
        <div>
          <div class="result-kicker">SCAN RESULT · ${escapeHtml(report.scanId)}</div>
          <h2 class="result-title">${escapeHtml(report.summary)}</h2>
          <div class="score-row">
            <div class="score-track" aria-label="Risk score ${escapeHtml(scoreText)}"><div class="score-fill ${scoreColor}" style="width:${score === null ? 0 : score}%"></div></div>
            <span class="score-caption">${escapeHtml(scoreText)}</span>
          </div>
        </div>
        <span class="verdict-badge ${verdictClass(report.verdict)}">${escapeHtml(verdictLabel(report.verdict))}</span>
      </div>
      <p class="result-summary">${escapeHtml(report.summary)}</p>
      <h3 class="section-title">Evidence <span class="count">${report.findings.length}</span></h3>
      <ul class="evidence-list">${evidence}</ul>
      ${unchecked ? `<h3 class="section-title">Checks not completed</h3><ul class="unchecked-list">${unchecked}</ul>` : ""}
      ${completed ? `<h3 class="section-title">Checks completed</h3><p class="completed-checks">${completed}</p>` : ""}
      <h3 class="section-title">Next steps</h3>
      <ol class="next-steps">${report.recommendations.map((item) => `<li>${escapeHtml(item)}</li>`).join("")}</ol>
      <div class="result-footer">
        <span>Rule set ${escapeHtml(report.ruleVersion)} · ${new Date(report.timestamp).toLocaleString()}</span>
        <div class="result-actions">
          <button class="copy-button" id="copy-button" type="button">Copy report</button>
          <button class="copy-button" id="print-button" type="button">Print / PDF</button>
        </div>
      </div>`;
    emptyState.hidden = true;
    resultContent.hidden = false;

    document.querySelector("#copy-button").addEventListener("click", () => copyReport(report));
    document.querySelector("#print-button").addEventListener("click", () => window.print());
  }

  async function copyReport(report) {
    const text = [
      `PhishyScan result: ${verdictLabel(report.verdict)} (${report.riskScore === null ? "no score" : report.riskScore + "/100"})`,
      report.summary,
      ...report.findings.map((item) => `- ${item.title}: ${item.detail}`),
      "Next steps:",
      ...report.recommendations.map((item) => `- ${item}`)
    ].join("\n");
    try {
      await navigator.clipboard.writeText(text);
      const button = document.querySelector("#copy-button");
      button.textContent = "Copied";
      setTimeout(() => { button.textContent = "Copy report"; }, 1600);
    } catch (_) {
      window.alert("Copying was blocked by the browser. Use Print / PDF to save the report.");
    }
  }

  function setKind(nextKind) {
    kind = nextKind;
    tabs.forEach((tab) => {
      const active = tab.dataset.kind === kind;
      tab.classList.toggle("is-active", active);
      tab.setAttribute("aria-pressed", String(active));
    });
    const hints = {
      message: "Tip: include the full message and any links for a more useful check.",
      url: "Tip: paste the complete address, including http:// or https://.",
      email: "Tip: include raw headers such as From, Reply-To, and Authentication-Results."
    };
    const placeholders = {
      message: "Paste a suspicious text or chat message here…",
      url: "Paste a suspicious link here…",
      email: "Paste the email headers and body here…"
    };
    hint.textContent = hints[kind];
    input.placeholder = placeholders[kind];
    error.hidden = true;
  }

  tabs.forEach((tab) => tab.addEventListener("click", () => setKind(tab.dataset.kind)));

  input.addEventListener("input", () => {
    count.textContent = `${input.value.length.toLocaleString()} / 20,000`;
    error.hidden = true;
  });

  document.querySelector("#sample-button").addEventListener("click", () => {
    const samples = {
      message: "URGENT: Your account will be suspended within 24 hours. Verify your password and one-time code now: http://secure-paypal-login.example/verify",
      url: "http://paypal-security-check.example/verify",
      email: "From: Security Team <support@secure-bank.example>\nReply-To: verify-account@random-mail.example\nAuthentication-Results: mx.example; spf=fail; dkim=fail; dmarc=fail\n\nURGENT: Confirm your password and bank account immediately or your account will be closed."
    };
    input.value = samples[kind];
    input.dispatchEvent(new Event("input"));
  });

  document.querySelector("#clear-button").addEventListener("click", () => {
    input.value = "";
    input.dispatchEvent(new Event("input"));
    emptyState.hidden = false;
    resultContent.hidden = true;
    input.focus();
  });

  document.querySelector("#analyze-button").addEventListener("click", () => {
    const text = input.value.trim();
    if (!text) {
      error.textContent = kind === "url" ? "Paste a link to begin the check." : "Paste some text to begin the check.";
      error.hidden = false;
      input.focus();
      return;
    }
    document.querySelector("#analyze-button").disabled = true;
    setTimeout(() => {
      try {
        const report = window.PhishyEngine.analyze(kind, text);
        renderReport(report);
        saveHistory(report);
        renderHistory();
        document.querySelector("#results").scrollIntoView({ behavior: "smooth", block: "nearest" });
      } catch (scanError) {
        error.textContent = "The check could not be completed. Please verify the input and try again.";
        error.hidden = false;
      } finally {
        document.querySelector("#analyze-button").disabled = false;
      }
    }, 180);
  });

  function renderHistory() {
    const panel = document.querySelector("#history-panel");
    const history = readHistory();
    if (!history.length) {
      panel.innerHTML = `<div class="history-empty"><strong>No saved checks yet</strong><p>Completed checks appear here on this device.</p></div>`;
      return;
    }
    panel.innerHTML = `<div class="history-list">${history.map((item) => `
      <button class="history-row" type="button" data-id="${escapeHtml(item.scanId)}">
        <span class="history-type">${escapeHtml(item.kind || "check")}</span>
        <span class="history-verdict ${verdictClass(item.verdict)}">${escapeHtml(verdictLabel(item.verdict))}</span>
        <span class="history-time">${escapeHtml(new Date(item.storedAt).toLocaleString())}</span>
        <span class="history-arrow">›</span>
      </button>`).join("")}</div>
      <button class="clear-history" id="clear-history" type="button">Clear history</button>`;
    panel.querySelectorAll(".history-row").forEach((row) => {
      row.addEventListener("click", () => {
        const item = history.find((entry) => entry.scanId === row.dataset.id);
        if (item) renderReport(item);
      });
    });
    const clear = panel.querySelector("#clear-history");
    if (clear) clear.addEventListener("click", () => {
      localStorage.removeItem(STORAGE_KEY);
      renderHistory();
    });
  }

  const historyButton = document.querySelector("#history-button");
  historyButton.addEventListener("click", () => {
    const panel = document.querySelector("#history-panel");
    const open = panel.classList.toggle("is-open");
    historyButton.setAttribute("aria-expanded", String(open));
  });

  setKind("message");
  renderHistory();
})();
