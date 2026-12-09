// Live dashboard: approve fixes and re-scan, talking to the local Radar server.
// Same origin only; the browser's session cookie (HttpOnly) authenticates.
// Text from the server is only ever set with textContent, never as HTML.
"use strict";

(function () {
  const approver = document.getElementById("approver");
  const execute = document.getElementById("execute"); // only when the server allows real changes
  const NAME_KEY = "radar-approver";

  if (approver) {
    approver.value = localStorage.getItem(NAME_KEY) || "";
    approver.addEventListener("change", () => localStorage.setItem(NAME_KEY, approver.value.trim()));
  }

  async function post(url, body) {
    let response;
    try {
      response = await fetch(url, {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
    } catch (e) {
      return { ok: false, status: 0, data: null };
    }
    let data = null;
    try {
      data = await response.json();
    } catch (e) {
      data = null;
    }
    return { ok: response.ok, status: response.status, data };
  }

  function errorText(r) {
    if (r.status === 0) return "The Radar server is not reachable. Is `python -m radar serve` still running?";
    if (r.status === 401) return "Signed out. Run `python -m radar open` to sign in again.";
    if (r.status === 409) return "This fix is no longer proposed. Re-scan and look again.";
    const detail = r.data && typeof r.data.detail === "string" ? r.data.detail : "";
    return "Not done (" + r.status + ")" + (detail ? ": " + detail : ".");
  }

  function show(out, ok, title, lines) {
    out.replaceChildren();
    out.className = "result " + (ok ? "ok" : "error");
    const head = document.createElement("strong");
    head.textContent = title;
    out.appendChild(head);
    if (lines && lines.length) {
      const list = document.createElement("ul");
      for (const line of lines) {
        const item = document.createElement("li");
        item.textContent = line;
        list.appendChild(item);
      }
      out.appendChild(list);
    }
  }

  async function approve(button) {
    const out = button.parentElement.querySelector("output.result");
    const name = approver ? approver.value.trim() : "";
    if (!name) {
      show(out, false, "Enter your name at the top first; it is recorded with the approval.");
      if (approver) approver.focus();
      return;
    }
    localStorage.setItem(NAME_KEY, name);
    const dryRun = !(execute && execute.checked);
    if (!dryRun && !window.confirm("This will really change access in the source system. Continue?")) {
      return;
    }
    button.disabled = true;
    const id = encodeURIComponent(button.dataset.action || "");
    const r = await post("/api/actions/" + id + "/approve", { approver: name, dry_run: dryRun });
    button.disabled = false;
    if (!r.ok || !r.data) {
      show(out, false, errorText(r));
      return;
    }
    const steps = (r.data.steps || []).map((s) => (s.manual ? "Manual: " : "") + s.description);
    const errors = r.data.errors || [];
    let title;
    if (errors.length) title = "Approved, but some steps failed:";
    else if (r.data.dry_run) title = "Approved as a dry run: nothing was changed. It would:";
    else if (r.data.executed) title = "Approved and done. Re-scan to see the new score:";
    else title = "Approved and recorded. Still to do by hand:";
    show(out, errors.length === 0, title, steps.concat(errors));
  }

  for (const button of document.querySelectorAll("button.approve")) {
    button.addEventListener("click", () => approve(button));
  }

  const refresh = document.getElementById("refresh");
  const status = document.getElementById("refresh-status");
  if (refresh) {
    refresh.addEventListener("click", async () => {
      refresh.disabled = true;
      status.textContent = "Scanning…";
      const r = await post("/api/refresh", {});
      if (r.ok) {
        window.location.reload();
      } else {
        refresh.disabled = false;
        status.textContent = errorText(r);
      }
    });
  }
})();
