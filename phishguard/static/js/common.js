/* PhishGuard Lab — Shared frontend utilities (no CDN, safe DOM creation) */
(function () {
  "use strict";

  function getCsrfToken() {
    var meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") || "" : "";
  }

  async function apiFetch(url, options) {
    var opts = Object.assign({ method: "GET", headers: {} }, options || {});
    opts.headers = Object.assign({}, opts.headers);
    if (opts.method && opts.method.toUpperCase() !== "GET") {
      opts.headers["X-CSRF-Token"] = getCsrfToken();
      if (opts.body && typeof opts.body === "object") {
        opts.headers["Content-Type"] = "application/json";
        opts.body = JSON.stringify(opts.body);
      }
    }
    var resp = await fetch(url, opts);
    var data = {};
    try {
      data = await resp.json();
    } catch (_e) {
      data = {};
    }
    return { ok: resp.ok, status: resp.status, data: data };
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function showAlert(node, message, kind) {
    if (!node) return;
    node.className = "alert alert-" + (kind || "warning");
    node.textContent = message;
  }

  function verdictSymbol(verdict) {
    if (verdict === "Dangerous") return "\u26A0 ";
    if (verdict === "Suspicious") return "\u25B2 ";
    if (verdict === "Not fully checked") return "? ";
    return "\u2713 ";
  }

  function verdictClass(verdict) {
    return "badge badge-" + String(verdict || "Not fully checked").toLowerCase().replace(/\s+/g, "-");
  }

  window.PhishGuard = {
    apiFetch: apiFetch,
    el: el,
    showAlert: showAlert,
    verdictSymbol: verdictSymbol,
    verdictClass: verdictClass,
  };
})();
