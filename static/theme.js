// vsfw: the theme chosen on the Account page (this browser's choice, kept in
// localStorage), set before the page is drawn. No choice: Automatic, as the OS is set.
try {
  const t = localStorage.getItem("vsfw-theme");
  if (t && t !== "auto") document.documentElement.dataset.theme = t;
} catch (e) { /* storage blocked: Automatic */ }
