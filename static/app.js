// vsfw: menus on touch screens, and confirmation before destructive actions.
document.addEventListener("click", (e) => {
  const label = e.target.closest(".dropdown-label");
  document.querySelectorAll(".dropdown.open").forEach((d) => {
    if (!label || d !== label.parentElement) d.classList.remove("open");
  });
  if (label) label.parentElement.classList.toggle("open");
  if (e.target.closest(".menu-toggle")) document.querySelector(".menu").classList.toggle("open");
});

document.addEventListener("submit", (e) => {
  const msg = e.target.dataset.confirm;
  if (msg && !window.confirm(msg)) e.preventDefault();
});

// Pickers: show the free-form field only when "other" is selected.
document.addEventListener("change", (e) => {
  const sel = e.target.closest("select[data-custom]");
  if (!sel) return;
  const input = sel.parentElement.querySelector("input");
  input.hidden = sel.value !== sel.dataset.custom;
  if (!input.hidden) input.focus();
});

// Table rows with data-href open their edit page (clicks on controls excepted).
document.addEventListener("click", (e) => {
  const tr = e.target.closest("tr[data-href]");
  if (tr && !e.target.closest("a, button, form, input")) location.href = tr.dataset.href;
});
document.addEventListener("keydown", (e) => {
  const tr = e.target.closest && e.target.closest("tr[data-href]");
  if (tr && e.key === "Enter" && e.target === tr) location.href = tr.dataset.href;
});

// Countdown for an unconfirmed change; reload once the rollback has had time to run.
(() => {
  const els = document.querySelectorAll(".countdown[data-left]");
  if (!els.length) return;
  const end = Date.now() / 1000 + Number(els[0].dataset.left);
  const tick = () => {
    const left = Math.max(0, Math.round(end - Date.now() / 1000));
    els.forEach((el) => (el.textContent = left));
    if (left === 0) { clearInterval(timer); setTimeout(() => location.reload(), 5000); }
  };
  const timer = setInterval(tick, 1000);
})();

// Times recorded by the server (UTC) in the browser's time zone.
document.querySelectorAll("time[data-ts]").forEach((t) => {
  const d = new Date(Number(t.dataset.ts) * 1000);
  t.title = t.textContent;
  t.textContent = d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "medium" });
});

// Dynamic DNS form: field labels and visibility follow the selected service.
document.addEventListener("change", (e) => {
  const sel = e.target.closest("select[data-ddns]");
  if (!sel) return;
  const o = sel.selectedOptions[0].dataset;
  const set = (id, label) => {
    const row = document.getElementById("row-" + id);
    if (row) row.hidden = !label;
    const l = document.getElementById("lbl-" + id);
    if (l && label) l.textContent = label;
  };
  set("domain", o.zone);
  set("username", o.user);
  set("secret", o.secret);
  set("extra", o.extra);
  document.getElementById("row-rfc2136").hidden = sel.value !== "rfc2136";
  document.getElementById("lbl-password").textContent = o.pass;
  document.getElementById("provider-help").textContent = o.help;
});
