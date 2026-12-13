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
