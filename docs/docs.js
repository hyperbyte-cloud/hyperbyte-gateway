(function () {
  // Site menu on small screens (same behaviour as the home page).
  var menu = document.querySelector(".site-header .menu");
  var nav = document.getElementById("primary-nav");
  if (menu && nav) {
    menu.addEventListener("click", function () {
      var open = nav.classList.toggle("open");
      menu.setAttribute("aria-expanded", open ? "true" : "false");
      menu.textContent = open ? "Close" : "Menu";
    });
  }

  // "On this page" toggle on small screens; it also shows the section being read.
  var toc = document.querySelector(".toc");
  var toggle = document.querySelector(".toc-toggle");
  var label = document.createElement("span");
  label.className = "current";
  if (toggle) toggle.appendChild(label);
  function setOpen(open) {
    if (!toc || !toggle) return;
    toc.classList.toggle("open", open);
    toggle.setAttribute("aria-expanded", open ? "true" : "false");
  }
  if (toggle) {
    toggle.addEventListener("click", function () {
      setOpen(toggle.getAttribute("aria-expanded") !== "true");
    });
  }

  // Highlight the menu entry of the section in view. Links to other pages keep their
  // own state (aria-current="page" marks the page being read).
  var links = Array.prototype.slice.call(document.querySelectorAll('.toc-list a[href^="#"]'));
  var byId = {};
  links.forEach(function (link) {
    byId[link.getAttribute("href").slice(1)] = link;
    link.addEventListener("click", function () { setOpen(false); });
  });
  var sections = Array.prototype.slice.call(document.querySelectorAll(".doc section[id]"));
  function current() {
    var offset = window.innerWidth <= 900 ? 140 : 110;
    var active = sections[0];
    sections.forEach(function (section) {
      if (section.getBoundingClientRect().top - offset <= 0) active = section;
    });
    // At the very bottom the last section may be too short to reach the top.
    if (window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 2) {
      active = sections[sections.length - 1];
    }
    return active;
  }
  var lastId = null;
  function update() {
    var section = current();
    if (!section || section.id === lastId) return;
    lastId = section.id;
    links.forEach(function (link) { link.classList.remove("active"); link.removeAttribute("aria-current"); });
    var link = byId[section.id];
    if (!link) return;
    link.classList.add("active");
    link.setAttribute("aria-current", "location");
    label.textContent = link.textContent;
    // Keep the active entry visible inside a scrolling side menu.
    var list = link.closest(".toc");
    if (list && list.scrollHeight > list.clientHeight) {
      var top = link.offsetTop - list.clientHeight / 2;
      list.scrollTo({ top: Math.max(0, top), behavior: "smooth" });
    }
  }
  var ticking = false;
  window.addEventListener("scroll", function () {
    if (ticking) return;
    ticking = true;
    window.requestAnimationFrame(function () { ticking = false; update(); });
  }, { passive: true });
  window.addEventListener("resize", update);
  update();

  // Copy buttons on code blocks.
  document.querySelectorAll("pre.code .copy").forEach(function (button) {
    button.addEventListener("click", function () {
      var code = button.parentElement.querySelector("code");
      if (!code || !navigator.clipboard) return;
      navigator.clipboard.writeText(code.textContent).then(function () {
        button.textContent = "Copied";
        window.setTimeout(function () { button.textContent = "Copy"; }, 1200);
      });
    });
  });
})();
