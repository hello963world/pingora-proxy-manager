/* Pingora Proxy Manager — docs shell. Vanilla JS, lazy by design:
   fragments are fetched on first visit and cached; the search index
   is fetched only when search is opened for the first time. */
(function () {
  "use strict";

  var contentEl = document.getElementById("content");
  var tocEl = document.getElementById("toc");
  var pagerEl = document.getElementById("pager");
  var navEl = document.getElementById("nav");
  var overlay = document.getElementById("search-overlay");
  var searchInput = document.getElementById("search-input");
  var searchResults = document.getElementById("search-results");

  var order = [];        // [{slug, title, section}]
  var bySlug = {};
  var cache = {};        // slug -> html string
  var searchIndex = null;
  var searchLoaded = false;
  var currentSlug = null;
  var tocObserver = null;

  /* ---------- theme ---------- */
  var themeBtn = document.getElementById("theme-toggle");
  function currentTheme() {
    return document.documentElement.getAttribute("data-theme") || "light";
  }
  function paintThemeBtn() {
    var dark = currentTheme() === "dark";
    document.getElementById("icon-sun").style.display = dark ? "block" : "none";
    document.getElementById("icon-moon").style.display = dark ? "none" : "block";
  }
  themeBtn.addEventListener("click", function () {
    var next = currentTheme() === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    try { localStorage.setItem("ppm-docs-theme", next); } catch (e) {}
    paintThemeBtn();
  });
  paintThemeBtn();

  /* ---------- mobile drawer ---------- */
  document.getElementById("menu-toggle").addEventListener("click", function () {
    document.body.classList.toggle("nav-open");
  });
  document.getElementById("scrim").addEventListener("click", function () {
    document.body.classList.remove("nav-open");
  });

  /* ---------- manifest / nav ---------- */
  function renderNav() {
    navEl.innerHTML = "";
    order = [];
    bySlug = {};
    window.__manifest.sections.forEach(function (sec) {
      var wrap = document.createElement("div");
      wrap.className = "nav-section";
      var h = document.createElement("div");
      h.className = "nav-section-title";
      h.textContent = sec.title;
      wrap.appendChild(h);
      sec.pages.forEach(function (pg) {
        var item = { slug: pg.slug, title: pg.title, section: sec.title };
        order.push(item);
        bySlug[pg.slug] = item;
        var a = document.createElement("a");
        a.className = "nav-link";
        a.href = "#/" + pg.slug;
        a.textContent = pg.title;
        a.setAttribute("data-slug", pg.slug);
        a.addEventListener("click", function () {
          document.body.classList.remove("nav-open");
        });
        wrap.appendChild(a);
      });
      navEl.appendChild(wrap);
    });
  }

  function markActive(slug) {
    var links = navEl.querySelectorAll(".nav-link");
    for (var i = 0; i < links.length; i++) {
      links[i].classList.toggle("active", links[i].getAttribute("data-slug") === slug);
    }
  }

  /* ---------- TOC ---------- */
  function buildToc() {
    if (tocObserver) { tocObserver.disconnect(); tocObserver = null; }
    tocEl.innerHTML = "";
    var title = document.createElement("div");
    title.className = "toc-title";
    title.textContent = "در این صفحه";
    tocEl.appendChild(title);
    var heads = contentEl.querySelectorAll("h2, h3");
    if (!heads.length) {
      var empty = document.createElement("div");
      empty.className = "toc-empty";
      empty.textContent = "بخشی ندارد";
      tocEl.appendChild(empty);
      return;
    }
    var links = [];
    heads.forEach(function (hd, i) {
      if (!hd.id) hd.id = "sec-" + i;
      var a = document.createElement("a");
      a.className = "toc-link" + (hd.tagName === "H3" ? " lvl3" : "");
      a.href = "#/" + currentSlug;
      a.textContent = hd.textContent;
      a.setAttribute("data-target", hd.id);
      a.addEventListener("click", function (ev) {
        ev.preventDefault();
        var target = document.getElementById(hd.id);
        if (target) target.scrollIntoView({ behavior: "smooth", block: "start" });
        history.replaceState(null, "", "#/" + currentSlug);
      });
      tocEl.appendChild(a);
      links.push(a);
    });
    if ("IntersectionObserver" in window) {
      tocObserver = new IntersectionObserver(function (entries) {
        entries.forEach(function (en) {
          if (!en.isIntersecting) return;
          links.forEach(function (a) {
            a.classList.toggle("active", a.getAttribute("data-target") === en.target.id);
          });
        });
      }, { rootMargin: "-72px 0px -70% 0px" });
      heads.forEach(function (hd) { tocObserver.observe(hd); });
    }
  }

  /* ---------- pager ---------- */
  function renderPager(slug) {
    pagerEl.innerHTML = "";
    var idx = -1;
    order.forEach(function (it, i) { if (it.slug === slug) idx = i; });
    if (idx < 0) return;
    function cell(item, dirLabel, cls) {
      if (!item) {
        var s = document.createElement("span");
        s.className = "spacer";
        return s;
      }
      var a = document.createElement("a");
      a.href = "#/" + item.slug;
      if (cls) a.className = cls;
      var d = document.createElement("span");
      d.className = "dir";
      d.textContent = dirLabel;
      var t = document.createElement("span");
      t.className = "ttl";
      t.textContent = item.title;
      a.appendChild(d);
      a.appendChild(t);
      return a;
    }
    pagerEl.appendChild(cell(order[idx - 1], "قبلی", "prev"));
    pagerEl.appendChild(cell(order[idx + 1], "بعدی", "next"));
  }

  /* ---------- copy buttons ---------- */
  function addCopyButtons() {
    contentEl.querySelectorAll("pre").forEach(function (pre) {
      var btn = document.createElement("button");
      btn.type = "button";
      btn.className = "copy-btn";
      btn.textContent = "کپی";
      btn.addEventListener("click", function () {
        var code = pre.querySelector("code");
        var text = code ? code.textContent : pre.textContent;
        function done() {
          btn.textContent = "کپی شد";
          setTimeout(function () { btn.textContent = "کپی"; }, 1500);
        }
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text).then(done, done);
        } else { done(); }
      });
      pre.appendChild(btn);
    });
  }

  /* ---------- router ---------- */
  function showLoading() {
    contentEl.innerHTML = '<div class="loading"><div class="spinner" role="status" aria-label="در حال بارگذاری"></div></div>';
    pagerEl.innerHTML = "";
    tocEl.innerHTML = "";
  }
  function showError(slug) {
    contentEl.innerHTML = "";
    var box = document.createElement("div");
    box.className = "load-error";
    var p = document.createElement("p");
    p.textContent = "بارگذاری این صفحه ناموفق بود. اتصال را بررسی کنید و دوباره تلاش کنید.";
    var btn = document.createElement("button");
    btn.type = "button";
    btn.className = "hbtn";
    btn.textContent = "تلاش دوباره";
    btn.addEventListener("click", function () { delete cache[slug]; route(); });
    box.appendChild(p);
    box.appendChild(btn);
    contentEl.appendChild(box);
    pagerEl.innerHTML = "";
    tocEl.innerHTML = "";
  }
  function render(slug, html) {
    currentSlug = slug;
    contentEl.innerHTML = html;
    var page = bySlug[slug];
    document.title = (page ? page.title : slug) + " — مستندات Pingora Proxy Manager";
    markActive(slug);
    addCopyButtons();
    buildToc();
    renderPager(slug);
    window.scrollTo(0, 0);
  }
  function route() {
    var slug = (location.hash || "").replace(/^#\//, "").replace(/\/$/, "") || "index";
    if (!bySlug[slug]) slug = "index";
    if (slug === currentSlug && cache[slug]) return;
    if (cache[slug]) { render(slug, cache[slug]); return; }
    showLoading();
    fetch("pages/" + slug + ".html")
      .then(function (r) { if (!r.ok) throw new Error("http " + r.status); return r.text(); })
      .then(function (html) { cache[slug] = html; render(slug, html); })
      .catch(function () { showError(slug); });
  }
  window.addEventListener("hashchange", route);

  /* ---------- search ---------- */
  function openSearch() {
    overlay.classList.add("open");
    searchInput.value = "";
    searchResults.innerHTML = '<div class="search-empty">برای جستجو تایپ کنید</div>';
    setTimeout(function () { searchInput.focus(); }, 0);
    if (!searchLoaded) {
      searchLoaded = true;
      fetch("assets/search.json")
        .then(function (r) { return r.json(); })
        .then(function (data) { searchIndex = data; runSearch(); })
        .catch(function () { searchIndex = []; });
    }
  }
  function closeSearch() { overlay.classList.remove("open"); }
  function norm(s) { return (s || "").toLowerCase().replace(/ي/g, "ی").replace(/ك/g, "ک"); }
  function runSearch() {
    var q = norm(searchInput.value.trim());
    if (!q) {
      searchResults.innerHTML = '<div class="search-empty">برای جستجو تایپ کنید</div>';
      return;
    }
    if (!searchIndex) {
      searchResults.innerHTML = '<div class="search-empty">در حال بارگذاری فهرست جستجو…</div>';
      return;
    }
    var words = q.split(/\s+/);
    var hits = searchIndex.filter(function (it) {
      var hay = norm(it.title + " " + it.text);
      return words.every(function (w) { return hay.indexOf(w) !== -1; });
    }).slice(0, 12);
    searchResults.innerHTML = "";
    if (!hits.length) {
      searchResults.innerHTML = '<div class="search-empty">نتیجه‌ای پیدا نشد</div>';
      return;
    }
    hits.forEach(function (it, i) {
      var a = document.createElement("a");
      a.className = "search-item" + (i === 0 ? " sel" : "");
      a.href = "#/" + it.slug;
      var head = document.createElement("div");
      var t = document.createElement("span");
      t.className = "s-title";
      t.textContent = it.title;
      var s = document.createElement("span");
      s.className = "s-sec";
      s.textContent = it.section || "";
      head.appendChild(t);
      head.appendChild(s);
      var txt = document.createElement("div");
      txt.className = "s-text";
      txt.textContent = it.text || "";
      a.appendChild(head);
      a.appendChild(txt);
      a.addEventListener("click", closeSearch);
      searchResults.appendChild(a);
    });
  }
  searchInput.addEventListener("input", runSearch);
  searchInput.addEventListener("keydown", function (ev) {
    if (ev.key === "Enter") {
      var first = searchResults.querySelector(".search-item");
      if (first) { closeSearch(); location.hash = first.getAttribute("href"); }
    }
  });
  overlay.addEventListener("click", function (ev) { if (ev.target === overlay) closeSearch(); });
  document.getElementById("search-open").addEventListener("click", openSearch);
  document.addEventListener("keydown", function (ev) {
    if ((ev.ctrlKey || ev.metaKey) && (ev.key === "k" || ev.key === "K")) {
      ev.preventDefault();
      overlay.classList.contains("open") ? closeSearch() : openSearch();
      return;
    }
    if (ev.key === "Escape") {
      closeSearch();
      document.body.classList.remove("nav-open");
      return;
    }
    var tag = (document.activeElement && document.activeElement.tagName) || "";
    if (ev.key === "/" && tag !== "INPUT" && tag !== "TEXTAREA") {
      ev.preventDefault();
      openSearch();
    }
  });

  /* ---------- boot ---------- */
  fetch("manifest.json")
    .then(function (r) { if (!r.ok) throw new Error("http " + r.status); return r.json(); })
    .then(function (m) { window.__manifest = m; renderNav(); route(); })
    .catch(function () {
      contentEl.innerHTML = '<div class="load-error"><p>بارگذاری فهرست مستندات ناموفق بود.</p></div>';
    });
})();
