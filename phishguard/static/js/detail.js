/* PhishGuard Lab — Email detail actions */
(function () {
  "use strict";

  var btnRecheck = document.getElementById("btn-recheck");
  if (!btnRecheck) return;

  btnRecheck.addEventListener("click", async function () {
    var emailId = btnRecheck.getAttribute("data-email-id");
    if (!emailId) return;
    btnRecheck.disabled = true;
    btnRecheck.textContent = "Re-evaluating...";
    var res = await window.PhishGuard.apiFetch("/api/email/" + encodeURIComponent(emailId) + "/recheck", {
      method: "POST",
    });
    if (res.ok) {
      window.location.reload();
    } else {
      btnRecheck.disabled = false;
      btnRecheck.textContent = "Re-evaluate";
    }
  });
})();
