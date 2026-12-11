// noForgery UI glue. No inline scripts (CSP: script-src 'self').
(function () {
  if (window.htmx) {
    // Swap 4xx bodies (validation errors, forensics warnings) instead of ignoring them.
    htmx.config.responseHandling = [
      { code: "204", swap: false },
      { code: "[23]..", swap: true },
      { code: "4..", swap: true, error: false },
      { code: "5..", swap: true, error: true },
    ];
  }

  document.addEventListener("htmx:configRequest", function (event) {
    var meta = document.querySelector('meta[name="csrf-token"]');
    if (meta) event.detail.headers["X-CSRF-Token"] = meta.content;
  });

  document.addEventListener("htmx:afterSwap", function (event) {
    if (event.detail.target.id === "result") event.detail.target.focus();
  });

  document.addEventListener("click", function (event) {
    if (event.target.closest("[data-print]")) window.print();

    // One-time secrets: copy to the clipboard and confirm in the button label.
    var copy = event.target.closest("[data-copy]");
    if (copy && navigator.clipboard) {
      var source = document.getElementById(copy.getAttribute("data-copy"));
      if (!source) return;
      navigator.clipboard.writeText(source.textContent.trim()).then(function () {
        var label = copy.firstChild;
        var original = label.nodeValue;
        label.nodeValue = "Copied";
        setTimeout(function () {
          label.nodeValue = original;
        }, 2000);
      });
    }
  });

  // Slow, on-chain form submissions: disable the button and show a status message.
  document.addEventListener("submit", function (event) {
    var form = event.target;
    var busy = form.getAttribute && form.getAttribute("data-busy");
    if (!busy) return;
    var status = document.getElementById(busy);
    if (status) status.hidden = false;
    form.querySelectorAll("button[type=submit]").forEach(function (button) {
      button.disabled = true;
    });
  });
})();
