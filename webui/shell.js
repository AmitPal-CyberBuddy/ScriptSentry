/* Shared navigation for every workspace route. Page controllers own scans. */
(() => {
  "use strict";
  const header = document.querySelector("#site-header");
  const toggle = document.querySelector("#nav-toggle");
  const nav = document.querySelector("#site-nav");
  if (!header || !toggle || !nav) return;
  const setOpen = (open) => {
    nav.classList.toggle("is-open", open);
    toggle.setAttribute("aria-expanded", String(open));
    toggle.setAttribute("aria-label", open ? "Close Navigation Menu" : "Open Navigation Menu");
  };
  toggle.addEventListener("click", () => setOpen(toggle.getAttribute("aria-expanded") !== "true"));
  nav.addEventListener("click", (event) => { if (event.target.closest("a")) setOpen(false); });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && toggle.getAttribute("aria-expanded") === "true") {
      setOpen(false); toggle.focus();
    }
  });
  document.addEventListener("click", (event) => { if (!header.contains(event.target)) setOpen(false); });
  window.addEventListener("resize", () => { if (window.innerWidth > 760) setOpen(false); }, { passive: true });
})();

/* Local-only navigation switcher: no requests, credentials or telemetry. */
(() => {
  "use strict";
  const trigger = document.querySelector("#quick-switch");
  if (!trigger || typeof HTMLDialogElement === "undefined") return;
  const shortcut = trigger.querySelector("kbd");
  if (shortcut && /Mac|iPhone|iPad/.test(navigator.platform)) shortcut.textContent = "⌘ K";
  const dialog = document.createElement("dialog");
  dialog.className = "switcher";
  dialog.setAttribute("aria-label", "Quick switch");
  dialog.innerHTML = `<div class="switcher-head"><input type="search" aria-label="Find a workspace page" placeholder="Where would you like to go?" autocomplete="off" /><button type="button" class="switcher-close" aria-label="Close quick switch">×</button></div><nav class="switcher-results" aria-label="Page shortcuts"></nav><div class="switcher-foot"><span><kbd>↑</kbd> <kbd>↓</kbd> to navigate</span><span><kbd>Enter</kbd> to open</span><span><kbd>Esc</kbd> to close</span></div>`;
  document.body.append(dialog);
  const input = dialog.querySelector("input");
  const results = dialog.querySelector("nav");
  const entries = [...document.querySelectorAll("#site-nav a")].map(link => ({ title: link.textContent.trim(), href: link.getAttribute("href") }));
  let selected = 0;
  const links = () => [...results.querySelectorAll("a")];
  function highlight(index, focus = false) {
    const list = links();
    if (!list.length) return;
    selected = (index + list.length) % list.length;
    list.forEach((link, i) => { link.dataset.active = String(i === selected); });
    if (focus) list[selected].focus();
  }
  function render() {
    results.replaceChildren();
    entries.filter(entry => entry.title.toLowerCase().includes(input.value.trim().toLowerCase())).forEach(entry => {
      const link = document.createElement("a");
      link.href = entry.href;
      const label = document.createElement("span"); label.textContent = entry.title;
      const arrow = document.createElement("span"); arrow.textContent = "↗"; arrow.setAttribute("aria-hidden", "true");
      link.append(label, arrow);
      link.addEventListener("click", () => dialog.close());
      link.addEventListener("focus", () => highlight(links().indexOf(link)));
      results.append(link);
    });
    if (!results.children.length) {
      const empty = document.createElement("p"); empty.textContent = "No matching pages. Try assessments, analyzer or help."; empty.setAttribute("role", "status"); results.append(empty);
    }
    highlight(0);
  }
  const open = () => { if (dialog.open) return; input.value = ""; render(); dialog.showModal(); input.focus(); };
  trigger.addEventListener("click", open);
  dialog.querySelector("button").addEventListener("click", () => dialog.close());
  input.addEventListener("input", render);
  dialog.addEventListener("keydown", event => {
    if (["ArrowDown", "ArrowUp"].includes(event.key)) {
      event.preventDefault();
      const next = event.target === input ? (event.key === "ArrowDown" ? 0 : links().length - 1) : selected + (event.key === "ArrowDown" ? 1 : -1);
      highlight(next, true);
    } else if (event.key === "Enter" && event.target === input) {
      event.preventDefault(); links()[selected]?.click();
    }
  });
  dialog.addEventListener("click", event => {
    const rect = dialog.getBoundingClientRect();
    if (event.target === dialog && (event.clientX < rect.left || event.clientX > rect.right || event.clientY < rect.top || event.clientY > rect.bottom)) dialog.close();
  });
  document.addEventListener("keydown", event => {
    if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") { event.preventDefault(); open(); }
  });
})();
