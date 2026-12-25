(function () {
  "use strict";
  var root = document.documentElement;
  var $ = function (s, el) { return (el || document).querySelector(s); };
  var $$ = function (s, el) { return Array.from((el || document).querySelectorAll(s)); };

  // Theme
  var toggle = $("[data-theme-toggle]");
  var system = matchMedia("(prefers-color-scheme: dark)");
  var dark = function () { return (root.dataset.theme || (system.matches ? "dark" : "light")) === "dark"; };
  var label = function () { toggle.textContent = dark() ? "Light mode" : "Dark mode"; };
  toggle.hidden = false;
  label();
  system.addEventListener("change", label);
  toggle.addEventListener("click", function () {
    root.dataset.theme = dark() ? "light" : "dark";
    try { localStorage.setItem("cerberus-theme", root.dataset.theme); } catch (e) { /* not saved */ }
    label();
  });

  // Copy buttons
  if (navigator.clipboard) {
    $$(".highlight, .prose > pre").forEach(function (block) {
      var code = $("code", block);
      if (!code) return;
      var box = block;
      if (block.tagName === "PRE") {
        box = document.createElement("div");
        box.className = "highlight";
        block.replaceWith(box);
        box.append(block);
      }
      var b = document.createElement("button");
      b.type = "button";
      b.className = "copy";
      b.textContent = "Copy";
      b.addEventListener("click", function () {
        navigator.clipboard.writeText(code.textContent.replace(/\n$/, "")).then(
          function () { b.textContent = "Copied"; },
          function () { b.textContent = "Copy failed"; }
        ).then(function () { setTimeout(function () { b.textContent = "Copy"; }, 1600); });
      });
      box.append(b);
    });
  }

  // Packet examples on the home page
  var frames = $("[data-frames]");
  if (frames) {
    var tabs = $$("[role=tab]", frames), timer;
    var mark = function (panel, n) {
      $$("[data-f]", panel).forEach(function (el) { el.classList.toggle("lit", el.dataset.f === String(n)); });
    };
    // Step through the fields once, in the order the decoder reads them.
    var read = function (panel) {
      clearInterval(timer);
      mark(panel, -1);
      if (matchMedia("(prefers-reduced-motion: reduce)").matches) return;
      var n = 0, count = $$("dl [data-f]", panel).length;
      timer = setInterval(function () {
        mark(panel, n < count ? n : -1);
        if (n++ >= count) clearInterval(timer);
      }, 260);
    };
    var select = function (i, focus) {
      tabs.forEach(function (t, j) {
        t.setAttribute("aria-selected", i === j);
        t.tabIndex = i === j ? 0 : -1;
        document.getElementById(t.getAttribute("aria-controls")).classList.toggle("on", i === j);
      });
      if (focus) tabs[i].focus();
      read(document.getElementById(tabs[i].getAttribute("aria-controls")));
    };
    $("[role=tablist]", frames).hidden = false;
    tabs.forEach(function (t, i) {
      t.addEventListener("click", function () { select(i); });
      t.addEventListener("keydown", function (e) {
        var to = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: tabs.length - 1 }[e.key];
        if (to === undefined) return;
        e.preventDefault();
        select((to + tabs.length) % tabs.length, true);
      });
    });
    $$(".panel", frames).forEach(function (panel) {
      panel.addEventListener("pointerover", function (e) {
        var f = e.target.closest("[data-f]");
        if (f) { clearInterval(timer); mark(panel, f.dataset.f); }
      });
      panel.addEventListener("pointerleave", function () { mark(panel, -1); });
    });
    read($(".panel.on", frames));
  }

  // Current section in the page outline
  var links = $$(".toc a");
  if (links.length && "IntersectionObserver" in window) {
    var byId = {};
    links.forEach(function (a) { byId[decodeURIComponent(a.hash.slice(1))] = a; });
    var seen = new IntersectionObserver(function (entries) {
      entries.forEach(function (e) {
        if (!e.isIntersecting || !byId[e.target.id]) return;
        links.forEach(function (a) { a.removeAttribute("aria-current"); });
        byId[e.target.id].setAttribute("aria-current", "true");
      });
    }, { rootMargin: "-80px 0px -70% 0px" });
    $$(".prose h2, .prose h3").forEach(function (h) { seen.observe(h); });
  }

  // Search
  var dialog = $("dialog.search"), open = $("[data-search]");
  if (!dialog.showModal) return;
  var input = $("input", dialog), list = $("ul", dialog), status = $("[role=status]", dialog), index;
  open.hidden = false;

  var load = function () {
    if (index) return Promise.resolve();
    status.textContent = "Loading the search index";
    return fetch(dialog.dataset.index).then(function (r) {
      if (!r.ok) throw new Error(r.status);
      return r.json();
    }).then(function (d) {
      index = d.map(function (x) {
        x.t = (x.page + " " + x.head).toLowerCase();
        x.b = x.text.toLowerCase();
        return x;
      });
      status.textContent = "";
    });
  };
  var snippet = function (x, word) {
    var at = Math.max(0, x.b.indexOf(word) - 50);
    var s = x.text.slice(at, at + 150);
    if (at) s = "…" + s.slice(s.indexOf(" ") + 1);
    return at + 150 < x.text.length ? s + "…" : s;
  };
  var run = function () {
    if (!index) return;
    var words = input.value.toLowerCase().split(/\s+/).filter(Boolean);
    list.replaceChildren();
    if (!words.length) { status.textContent = ""; return; }
    var hits = [];
    index.forEach(function (x) {
      var score = 0;
      for (var i = 0; i < words.length; i++) {
        var w = words[i], s = (x.t.includes(w) ? 10 : 0) + Math.min(4, x.b.split(w).length - 1);
        if (!s) return;
        score += s;
      }
      hits.push({ x: x, score: score });
    });
    hits.sort(function (a, b) { return b.score - a.score; });
    status.textContent = hits.length
      ? hits.length + (hits.length === 1 ? " result" : " results") + (hits.length > 12 ? ", showing the first 12" : "")
      : "No page mentions this. Try a shorter word or a protocol name.";
    hits.slice(0, 12).forEach(function (h) {
      var li = document.createElement("li"), a = document.createElement("a");
      var t = document.createElement("strong"), p = document.createElement("span");
      a.href = h.x.url;
      t.textContent = h.x.head ? h.x.page + ": " + h.x.head : h.x.page;
      p.textContent = snippet(h.x, words[0]);
      a.append(t, p);
      a.addEventListener("click", function () { dialog.close(); });
      li.append(a);
      list.append(li);
    });
  };
  var show = function () {
    dialog.showModal();
    input.select();
    load().then(run, function () {
      status.textContent = "The search index did not load. Check the connection, then close and reopen search.";
    });
  };
  open.addEventListener("click", show);
  input.addEventListener("input", run);
  $("[data-close]", dialog).addEventListener("click", function () { dialog.close(); });
  dialog.addEventListener("click", function (e) { if (e.target === dialog) dialog.close(); });
  document.addEventListener("keydown", function (e) {
    if (e.key !== "/" || e.ctrlKey || e.metaKey || e.altKey || dialog.open) return;
    if (e.target.closest("input, textarea, select, [contenteditable]")) return;
    e.preventDefault();
    show();
  });
})();
