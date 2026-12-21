/* PhishGuard Lab — Dashboard live polling, controls, SVG gauge, filters, browser alerts */
(function () {
  "use strict";

  var PG = window.PhishGuard;
  var GAUGE_ARC_LEN = 283;
  var seenAlertIds = new Set();
  var firstLoad = true;
  var searchTimer = null;

  var stateLabel = document.getElementById("protection-state-label");
  var msgLabel = document.getElementById("protection-message");
  var powerInd = document.getElementById("power-indicator");
  var powerText = document.getElementById("power-text");
  var btnStart = document.getElementById("btn-start");
  var btnStop = document.getElementById("btn-stop");
  var btnScanNow = document.getElementById("btn-scan-now");
  var btnAlerts = document.getElementById("btn-enable-alerts");
  var progressLabel = document.getElementById("progress-label");
  var progressCount = document.getElementById("progress-count");
  var progressFill = document.getElementById("progress-fill");
  var progressBar = document.getElementById("progress-bar");
  var lastErrorBox = document.getElementById("last-error-box");

  var gaugeArc = document.getElementById("gauge-arc");
  var gaugeScore = document.getElementById("gauge-score");
  var gaugeLevel = document.getElementById("gauge-level");
  var vtKeyStatus = document.getElementById("vt-key-status");
  var quotaMin = document.getElementById("quota-min");
  var quotaDay = document.getElementById("quota-day");
  var queueStats = document.getElementById("queue-stats");
  var vtWorkerNote = document.getElementById("vt-worker-note");

  var statTotal = document.getElementById("stat-total");
  var statDangerous = document.getElementById("stat-dangerous");
  var statSuspicious = document.getElementById("stat-suspicious");
  var statIncomplete = document.getElementById("stat-incomplete");
  var statClean = document.getElementById("stat-clean");

  var filterVerdict = document.getElementById("filter-verdict");
  var filterSearch = document.getElementById("filter-search");
  var filterSort = document.getElementById("filter-sort");
  var tbody = document.getElementById("emails-tbody");

  function updateGauge(score) {
    var val = Math.max(0, Math.min(100, Number(score) || 0));
    var offset = GAUGE_ARC_LEN - (GAUGE_ARC_LEN * val) / 100;
    if (gaugeArc) {
      gaugeArc.style.strokeDashoffset = String(offset);
      if (val >= 70) {
        gaugeArc.style.stroke = "#ef4444";
      } else if (val >= 35) {
        gaugeArc.style.stroke = "#f59e0b";
      } else {
        gaugeArc.style.stroke = "#22c55e";
      }
    }
    if (gaugeScore) gaugeScore.textContent = String(val);
    if (gaugeLevel) {
      gaugeLevel.textContent = val >= 70 ? "High risk" : val >= 35 ? "Elevated risk" : "Low local risk";
    }
  }

  function maybeShowBrowserAlerts(alerts) {
    if (!Array.isArray(alerts)) return;
    alerts.forEach(function (a) {
      var id = a.email_id;
      if (seenAlertIds.has(id)) return;
      seenAlertIds.add(id);
      if (firstLoad) return;
      if ("Notification" in window && Notification.permission === "granted") {
        try {
          new Notification("PhishGuard Lab: Dangerous Email", {
            body: "Score " + a.score + "/100 - " + a.subject,
          });
        } catch (_e) {
          // Ignore browser notification errors
        }
      }
    });
    firstLoad = false;
  }

  async function refreshStatus() {
    var res = await PG.apiFetch("/api/status");
    if (!res.ok) return;
    var s = res.data.scanner;
    var sum = res.data.summary;

    if (stateLabel) stateLabel.textContent = s.running ? "Protection ON" : "Protection OFF";
    if (msgLabel) msgLabel.textContent = s.message || "";
    if (powerInd) powerInd.className = "power-indicator " + (s.running ? "on" : "off");
    if (powerText) powerText.textContent = s.running ? "ON" : "OFF";

    if (btnStart) btnStart.disabled = !!s.running;
    if (btnStop) btnStop.disabled = !s.running;

    var cur = Number(s.progress_current) || 0;
    var tot = Number(s.progress_total) || 0;
    var pct = tot > 0 ? Math.min(100, Math.round((cur / tot) * 100)) : 0;
    if (progressLabel) progressLabel.textContent = s.state || "idle";
    if (progressCount) progressCount.textContent = cur + " / " + tot;
    if (progressFill) progressFill.style.width = pct + "%";
    if (progressBar) progressBar.setAttribute("aria-valuenow", String(pct));

    if (lastErrorBox) {
      if (s.last_error) {
        lastErrorBox.textContent = s.last_error;
        lastErrorBox.classList.remove("hidden");
      } else {
        lastErrorBox.classList.add("hidden");
      }
    }

    if (statTotal) statTotal.textContent = String(sum.total || 0);
    if (statDangerous) statDangerous.textContent = String(sum.dangerous || 0);
    if (statSuspicious) statSuspicious.textContent = String(sum.suspicious || 0);
    if (statIncomplete) statIncomplete.textContent = String(sum.not_fully_checked || 0);
    if (statClean) statClean.textContent = String(sum.no_threats_found || 0);

    updateGauge(sum.max_score || 0);

    if (vtKeyStatus) vtKeyStatus.textContent = res.data.has_vt_key ? "Configured" : "Not configured";
    if (quotaMin && s.vt_quota) {
      quotaMin.textContent = s.vt_quota.last_minute + " / " + res.data.vt_rate_minute;
    }
    if (quotaDay && s.vt_quota) {
      quotaDay.textContent = s.vt_quota.today + " / " + res.data.vt_rate_day;
    }
    if (queueStats && s.vt_queue) {
      queueStats.textContent = (sum.vt_queue_pending || 0) + " queued \u00B7 " + (s.vt_queue.cache_hits || 0) + " cached";
    }
    if (vtWorkerNote) vtWorkerNote.textContent = s.vt_worker_message || "";

    maybeShowBrowserAlerts(s.recent_dangerous_alerts);
  }

  function renderEmails(emails) {
    if (!tbody) return;
    tbody.textContent = "";
    if (!Array.isArray(emails) || emails.length === 0) {
      var trEmpty = PG.el("tr");
      var tdEmpty = PG.el("td", "empty-cell", "No matching emails found.");
      tdEmpty.colSpan = 6;
      trEmpty.appendChild(tdEmpty);
      tbody.appendChild(trEmpty);
      return;
    }

    emails.forEach(function (em) {
      var tr = PG.el("tr");

      // Verdict badge (color + icon + text label)
      var tdVerdict = PG.el("td");
      var badge = PG.el("span", PG.verdictClass(em.verdict), PG.verdictSymbol(em.verdict) + em.verdict);
      tdVerdict.appendChild(badge);
      tr.appendChild(tdVerdict);

      // Score
      var tdScore = PG.el("td");
      tdScore.appendChild(PG.el("span", "score-pill", String(em.local_score) + "/100"));
      tr.appendChild(tdScore);

      // Subject & sender (safe textContent only)
      var tdSubj = PG.el("td");
      var link = PG.el("a", "", em.subject || "(No subject)");
      link.href = "/email/" + encodeURIComponent(String(em.id));
      tdSubj.appendChild(link);
      tdSubj.appendChild(PG.el("div", "muted small", em.from_raw || "(unknown sender)"));
      tr.appendChild(tdSubj);

      // Plain-English reasons preview
      var tdReason = PG.el("td", "small");
      var firstReason = (em.verdict_reasons && em.verdict_reasons[0]) ? em.verdict_reasons[0] : "No flags recorded.";
      tdReason.textContent = firstReason;
      tr.appendChild(tdReason);

      // VT state
      var tdVt = PG.el("td");
      var vtText = String(em.vt_state || "no_key").replace(/_/g, " ");
      if (em.vt_malicious_max > 0 || em.vt_suspicious_max > 0) {
        vtText = em.vt_malicious_max + " mal / " + em.vt_suspicious_max + " susp";
      }
      tdVt.appendChild(PG.el("span", "tag tag-vt-" + (em.vt_state === "complete" ? "done" : em.vt_state), vtText));
      tr.appendChild(tdVt);

      // Scanned timestamp
      var tdTime = PG.el("td", "mono small muted", (em.scanned_at || "").replace("T", " ").replace("Z", ""));
      tr.appendChild(tdTime);

      tbody.appendChild(tr);
    });
  }

  async function refreshEmails() {
    var params = new URLSearchParams();
    if (filterVerdict) params.set("verdict", filterVerdict.value);
    if (filterSearch && filterSearch.value.trim()) params.set("search", filterSearch.value.trim());
    if (filterSort) params.set("sort", filterSort.value);
    var res = await PG.apiFetch("/api/emails?" + params.toString());
    if (res.ok) {
      renderEmails(res.data.emails);
    }
  }

  if (btnStart) {
    btnStart.addEventListener("click", async function () {
      btnStart.disabled = true;
      var res = await PG.apiFetch("/api/protection/start", { method: "POST" });
      if (!res.ok && lastErrorBox) {
        lastErrorBox.textContent = res.data.message || "Could not start protection.";
        lastErrorBox.classList.remove("hidden");
      }
      await refreshStatus();
    });
  }

  if (btnStop) {
    btnStop.addEventListener("click", async function () {
      btnStop.disabled = true;
      await PG.apiFetch("/api/protection/stop", { method: "POST" });
      await refreshStatus();
      await refreshEmails();
    });
  }

  if (btnScanNow) {
    btnScanNow.addEventListener("click", async function () {
      var res = await PG.apiFetch("/api/protection/scan-now", { method: "POST" });
      if (!res.ok && lastErrorBox) {
        lastErrorBox.textContent = res.data.message || "Could not start scan.";
        lastErrorBox.classList.remove("hidden");
      }
      await refreshStatus();
    });
  }

  if (btnAlerts) {
    btnAlerts.addEventListener("click", async function () {
      if (!("Notification" in window)) {
        btnAlerts.textContent = "Browser alerts unsupported";
        return;
      }
      var perm = await Notification.requestPermission();
      btnAlerts.textContent = perm === "granted" ? "Browser Alerts ON" : "Browser Alerts Blocked";
    });
  }

  if (filterVerdict) filterVerdict.addEventListener("change", refreshEmails);
  if (filterSort) filterSort.addEventListener("change", refreshEmails);
  if (filterSearch) {
    filterSearch.addEventListener("input", function () {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(refreshEmails, 250);
    });
  }

  refreshStatus();
  refreshEmails();
  setInterval(function () {
    refreshStatus();
    refreshEmails();
  }, 3000);
})();
