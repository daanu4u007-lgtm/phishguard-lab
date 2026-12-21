/* PhishGuard Lab — Settings save, IMAP/VT connection tests, live key removal */
(function () {
  "use strict";

  var PG = window.PhishGuard;

  var form = document.getElementById("settings-form");
  var feedback = document.getElementById("settings-feedback");
  var secSelect = document.getElementById("imap_security");
  var portInput = document.getElementById("imap_port");
  var plainWarn = document.getElementById("plain-imap-warning");
  var allowPlain = document.getElementById("imap_allow_plain");

  var btnTestImap = document.getElementById("btn-test-imap");
  var imapResult = document.getElementById("imap-test-result");
  var btnTestVt = document.getElementById("btn-test-vt");
  var vtResult = document.getElementById("vt-test-result");
  var btnRemoveVt = document.getElementById("btn-remove-vt");
  var vtBadge = document.getElementById("vt-saved-badge");
  var vtInput = document.getElementById("vt_api_key");
  var imapPwInput = document.getElementById("imap_password");
  var btnTestNotify = document.getElementById("btn-test-notify");

  var pwForm = document.getElementById("password-form");
  var pwFeedback = document.getElementById("password-feedback");

  function collectSettings() {
    return {
      imap_host: document.getElementById("imap_host").value.trim(),
      imap_port: document.getElementById("imap_port").value.trim(),
      imap_security: document.getElementById("imap_security").value,
      imap_allow_plain: allowPlain ? allowPlain.checked : false,
      imap_ca_cert: document.getElementById("imap_ca_cert").value.trim(),
      imap_username: document.getElementById("imap_username").value.trim(),
      imap_password: imapPwInput ? imapPwInput.value : "",
      imap_folder: document.getElementById("imap_folder").value.trim(),
      imap_poll_interval: document.getElementById("imap_poll_interval").value.trim(),
      trusted_auth_server_id: document.getElementById("trusted_auth_server_id").value.trim(),
      internal_domains: document.getElementById("internal_domains").value.trim(),
      vt_api_key: vtInput ? vtInput.value.trim() : "",
      vt_submit_unknown_urls: document.getElementById("vt_submit_unknown_urls").checked,
      desktop_notifications: document.getElementById("desktop_notifications").checked,
    };
  }

  if (secSelect) {
    secSelect.addEventListener("change", function () {
      var val = secSelect.value;
      if (plainWarn) {
        if (val === "none") {
          plainWarn.classList.remove("hidden");
        } else {
          plainWarn.classList.add("hidden");
          if (allowPlain) allowPlain.checked = false;
        }
      }
      if (portInput) {
        if (val === "ssl" && portInput.value === "143") portInput.value = "993";
        if ((val === "starttls" || val === "none") && portInput.value === "993") portInput.value = "143";
      }
    });
  }

  if (form) {
    form.addEventListener("submit", async function (ev) {
      ev.preventDefault();
      var res = await PG.apiFetch("/api/settings", {
        method: "POST",
        body: collectSettings(),
      });
      if (res.ok) {
        PG.showAlert(feedback, res.data.message || "Settings saved.", "success");
        if (imapPwInput) imapPwInput.value = "";
        if (vtInput) vtInput.value = "";
        if (vtBadge && res.data.settings) {
          vtBadge.textContent = res.data.settings.vt_api_key_set ? "Configured (hidden)" : "Not configured";
        }
      } else {
        PG.showAlert(feedback, res.data.message || "Failed to save settings.", "danger");
      }
    });
  }

  if (btnTestImap) {
    btnTestImap.addEventListener("click", async function () {
      btnTestImap.disabled = true;
      PG.showAlert(imapResult, "Testing IMAP connection...", "warning");
      var res = await PG.apiFetch("/api/settings/test-imap", {
        method: "POST",
        body: collectSettings(),
      });
      PG.showAlert(
        imapResult,
        res.data.message || (res.ok ? "IMAP OK." : "IMAP connection failed."),
        res.ok ? "success" : "danger"
      );
      btnTestImap.disabled = false;
    });
  }

  if (btnTestVt) {
    btnTestVt.addEventListener("click", async function () {
      btnTestVt.disabled = true;
      PG.showAlert(vtResult, "Testing VirusTotal API key...", "warning");
      var res = await PG.apiFetch("/api/settings/test-vt", {
        method: "POST",
        body: { vt_api_key: vtInput ? vtInput.value.trim() : "" },
      });
      PG.showAlert(
        vtResult,
        res.data.message || (res.ok ? "VirusTotal OK." : "VirusTotal test failed."),
        res.ok ? "success" : "danger"
      );
      btnTestVt.disabled = false;
    });
  }

  if (btnRemoveVt) {
    btnRemoveVt.addEventListener("click", async function () {
      var res = await PG.apiFetch("/api/settings/vt-key/remove", { method: "POST" });
      if (res.ok) {
        if (vtInput) vtInput.value = "";
        if (vtBadge) vtBadge.textContent = "Not configured";
        PG.showAlert(vtResult, res.data.message || "Key removed.", "success");
      } else {
        PG.showAlert(vtResult, res.data.message || "Could not remove key.", "danger");
      }
    });
  }

  if (btnTestNotify) {
    btnTestNotify.addEventListener("click", async function () {
      var res = await PG.apiFetch("/api/notifications/test", { method: "POST" });
      PG.showAlert(vtResult, res.data.message || "Notification test completed.", res.ok ? "success" : "warning");
    });
  }

  if (pwForm) {
    pwForm.addEventListener("submit", async function (ev) {
      ev.preventDefault();
      var res = await PG.apiFetch("/api/settings/password", {
        method: "POST",
        body: {
          current_password: document.getElementById("current_password").value,
          new_password: document.getElementById("new_password").value,
          confirm_password: document.getElementById("confirm_password").value,
        },
      });
      if (res.ok) {
        pwForm.reset();
        PG.showAlert(pwFeedback, res.data.message || "Password updated.", "success");
      } else {
        PG.showAlert(pwFeedback, res.data.message || "Failed to update password.", "danger");
      }
    });
  }
})();
