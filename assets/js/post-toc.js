(function () {
  "use strict";

  var main = document.querySelector(".post-main");
  if (!main) return;

  var rail = document.querySelector(".post-toc");
  var mobile = document.querySelector(".post-toc-mobile");
  var railNav = rail ? rail.querySelector(".post-toc-nav") : null;
  var mobileNav = mobile ? mobile.querySelector(".post-toc-nav-mobile") : null;

  var headings = Array.prototype.slice.call(main.querySelectorAll("h2, h3"));
  if (!headings.length) {
    if (rail) rail.hidden = true;
    if (mobile) mobile.hidden = true;
    return;
  }

  function slugify(text) {
    return String(text)
      .toLowerCase()
      .normalize("NFD")
      .replace(/[\u0300-\u036f]/g, "")
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "");
  }

  var used = {};
  headings.forEach(function (heading, index) {
    if (!heading.id) {
      var base = slugify(heading.textContent) || ("section-" + (index + 1));
      var candidate = base;
      var suffix = 2;
      while (used[candidate] || document.getElementById(candidate)) {
        candidate = base + "-" + suffix;
        suffix += 1;
      }
      heading.id = candidate;
    }
    used[heading.id] = true;
  });

  function makeLink(heading) {
    var link = document.createElement("a");
    link.className = "post-toc-link";
    link.href = "#" + heading.id;
    link.setAttribute("data-target", heading.id);
    link.textContent = heading.textContent.replace(/\s+/g, " ").trim();
    return link;
  }

  function build(container) {
    if (!container) return;
    var root = document.createElement("ol");
    root.className = "toc-list";
    var currentH2 = null;
    var currentSub = null;

    headings.forEach(function (heading) {
      var level = heading.tagName === "H2" ? 2 : 3;
      var item = document.createElement("li");
      item.className = "toc-h" + level;
      item.appendChild(makeLink(heading));

      if (level === 2) {
        root.appendChild(item);
        currentH2 = item;
        currentSub = null;
        return;
      }

      if (currentH2) {
        if (!currentSub) {
          currentSub = document.createElement("ol");
          currentSub.className = "toc-sub";
          currentH2.appendChild(currentSub);
        }
        currentSub.appendChild(item);
      } else {
        root.appendChild(item);
      }
    });

    container.appendChild(root);
  }

  build(railNav);
  build(mobileNav);

  var links = Array.prototype.slice.call(document.querySelectorAll(".post-toc-link"));
  var activeId = null;

  function setActive(id) {
    if (id === activeId) return;
    activeId = id;
    links.forEach(function (link) {
      var active = link.getAttribute("data-target") === id;
      link.classList.toggle("is-active", active);
      if (active) {
        link.setAttribute("aria-current", "location");
      } else {
        link.removeAttribute("aria-current");
      }
    });

    if (rail && window.getComputedStyle(rail).display !== "none") {
      var activeLink = rail.querySelector(".post-toc-link.is-active");
      if (!activeLink) return;
      var linkRect = activeLink.getBoundingClientRect();
      var railRect = rail.getBoundingClientRect();
      if (linkRect.top < railRect.top + 12 || linkRect.bottom > railRect.bottom - 12) {
        rail.scrollTop += linkRect.top - railRect.top - (railRect.height / 2) + (linkRect.height / 2);
      }
    }
  }

  function updateActive() {
    var y = window.scrollY + 120;
    var current = headings[0];
    for (var i = 0; i < headings.length; i += 1) {
      var top = headings[i].getBoundingClientRect().top + window.scrollY;
      if (top <= y) {
        current = headings[i];
      } else {
        break;
      }
    }
    if (current) setActive(current.id);
  }

  var ticking = false;
  function onScroll() {
    if (ticking) return;
    ticking = true;
    window.requestAnimationFrame(function () {
      updateActive();
      ticking = false;
    });
  }

  window.addEventListener("scroll", onScroll, { passive: true });
  window.addEventListener("resize", onScroll, { passive: true });
  window.addEventListener("hashchange", updateActive);
  updateActive();
})();
