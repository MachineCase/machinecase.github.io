(function () {
  "use strict";

  var DATA = window.DPRK_ATLAS;
  if (!DATA) return;

  var lang = (document.documentElement.lang || "").toLowerCase().indexOf("pt") === 0 ? "pt" : "en";

  var STR = lang === "pt" ? {
    kicker: "30 campanhas · 2018–2026",
    title: "Atlas de campanhas",
    dek: "Selecione um marcador numerado para ver a cadeia de ataque da campanha. Os números correspondem ao índice de campanhas.",
    search: "Buscar campanha, ano, TTP ou procedimento",
    all: "Todas",
    phase: "Fase",
    reset: "Limpar",
    campaigns: "campanhas",
    of: "de",
    selected: "Selecionada",
    reportedLure: "Isca reportada",
    notDocumented: "Não documentado na fonte pública",
    sources: "Fontes",
    index: "Índice de campanhas",
    indexShort: "Índice",
    empty: "Nenhuma campanha encontrada. Ajuste a busca ou limpe os filtros.",
    scrollHint: "Arraste para ver todas as fases",
    stageLabels: ["Acesso inicial", "Execução", "Persistência", "Evasão", "Coleta", "C2 / Saída"],
    legendUser: "linha tracejada: ação do usuário",
    legendMalware: "linha sólida: ação do malware",
    legendNd: "linha pontilhada: lacuna pública",
    caption: "Figura 1. Atlas de campanhas, 2018–2026. Cada marcador numerado é uma campanha e o número corresponde ao índice de campanhas. Selecione um marcador para ver a cadeia de ataque. Linhas tracejadas marcam procedimentos iniciados pelo usuário, linhas sólidas marcam procedimentos iniciados pelo malware e nós pontilhados marcam estágios que a fonte pública não documenta. Fontes: os relatórios do índice de campanhas.",
    mapLabel: "Linha do tempo de campanhas, 2018 a 2026",
    file: "dados",
    catOther: "Lazarus / outras",
    catApple: "AppleJeus",
    catBlue: "BlueNoroff",
    catTrader: "TraderTraitor",
    catKimsuky: "Kimsuky",
    catContagious: "Contagious Interview"
  } : {
    kicker: "30 campaigns · 2018–2026",
    title: "Campaign atlas",
    dek: "Select a numbered marker to open a campaign's attack chain. Numbers match the Campaign index.",
    search: "Search campaign, year, TTP, or procedure",
    all: "All",
    phase: "Phase",
    reset: "Reset",
    campaigns: "campaigns",
    of: "of",
    selected: "Selected",
    reportedLure: "Reported lure",
    notDocumented: "Not documented in the public source",
    sources: "Sources",
    index: "Campaign index",
    indexShort: "Index",
    empty: "No campaigns found. Adjust the search or clear the filters.",
    scrollHint: "Swipe to see all phases",
    stageLabels: ["Initial access", "Execution", "Persistence", "Evasion", "Collection", "C2 / Exit"],
    legendUser: "dashed rule: user action",
    legendMalware: "solid rule: malware action",
    legendNd: "dotted rule: public gap",
    caption: "Figure 1. Campaign atlas, 2018–2026. Each numbered marker is a campaign, and the number matches the Campaign index. Select a marker to open its attack chain. Dashed rules mark user-initiated procedures, solid rules mark malware-initiated procedures, and dotted nodes mark stages the public source does not document. Sources: the reports in the Campaign index.",
    mapLabel: "Campaign timeline, 2018 to 2026",
    file: "data",
    catOther: "Lazarus / other",
    catApple: "AppleJeus",
    catBlue: "BlueNoroff",
    catTrader: "TraderTraitor",
    catKimsuky: "Kimsuky",
    catContagious: "Contagious Interview"
  };

  var STAGES = [
    { key: "access", label: STR.stageLabels[0] },
    { key: "execution", label: STR.stageLabels[1] },
    { key: "persistence", label: STR.stageLabels[2] },
    { key: "evasion", label: STR.stageLabels[3] },
    { key: "collection", label: STR.stageLabels[4] },
    { key: "c2", label: STR.stageLabels[5] }
  ];

  var PHASES = [
    { code: "I", label: lang === "pt" ? "Fase I" : "Phase I", name: lang === "pt" ? "Aplicativos trojanizados" : "Trojanized applications", years: "2018–2020" },
    { code: "II", label: lang === "pt" ? "Fase II" : "Phase II", name: lang === "pt" ? "Recrutadores falsos e cadeia de suprimentos" : "Fake recruiters and supply chain", years: "2021–2023" },
    { code: "III", label: lang === "pt" ? "Fase III" : "Phase III", name: lang === "pt" ? "Iscas nativas do fluxo de trabalho" : "Workflow-native lures", years: "2024–2026" }
  ];

  var CATEGORIES = [
    { key: "applejeus", label: STR.catApple },
    { key: "bluenoroff", label: STR.catBlue },
    { key: "tradertraitor", label: STR.catTrader },
    { key: "kimsuky", label: STR.catKimsuky },
    { key: "contagious", label: STR.catContagious },
    { key: "other", label: STR.catOther }
  ];

  var YEARS = ["2018", "2019", "2020", "2021", "2022", "2023", "2024", "2025", "2026"];

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = text;
    return n;
  }

  function pad(n) {
    return n < 10 ? "0" + n : String(n);
  }

  function category(c) {
    var b = c.base || c;
    var id = String(b.id || "");
    var cl = String(b.cluster || "").toLowerCase();
    if (id.indexOf("applejeus") === 0 || cl.indexOf("applejeus") !== -1) return "applejeus";
    if (id.indexOf("tradertraitor") === 0 || cl.indexOf("tradertraitor") !== -1) return "tradertraitor";
    if (cl.indexOf("kimsuky") !== -1) return "kimsuky";
    if (cl.indexOf("contagious") !== -1) return "contagious";
    if (cl.indexOf("bluenoroff") !== -1) return "bluenoroff";
    return "other";
  }

  function localize(raw) {
    var pt = lang === "pt";
    var detail = pt ? (DATA.ptDetails[raw.id] || {}) : {};
    var meta = pt ? (DATA.ptMeta[raw.id] || {}) : {};
    var chain = (pt ? DATA.chainsPt : DATA.chains)[raw.id] || { stages: {} };
    var chainPt = DATA.chainsPt[raw.id] || { stages: {} };
    var baseChain = DATA.chains[raw.id] || { stages: {} };
    return {
      base: raw,
      id: raw.id,
      num: raw.num,
      year: raw.year,
      phase: raw.phase,
      name: meta.namePt || raw.name,
      cluster: meta.clusterPt || raw.cluster,
      malware: meta.malwarePt || raw.malware,
      initial: detail.initial || raw.initial,
      confidence: detail.confidence || raw.confidence,
      note: detail.note || raw.note,
      chain: chain,
      sources: raw.sources || [],
      search: [
        raw.name, raw.cluster, raw.malware, raw.initial, raw.technique, raw.persistence, raw.c2, raw.note,
        meta.namePt, meta.clusterPt, meta.malwarePt, detail.initial, detail.technique, detail.persistence, detail.c2, detail.confidence, detail.note,
        raw.year, pad(raw.num)
      ].concat(allProcedures(baseChain), allProcedures(chainPt)).join(" ").toLowerCase()
    };
  }

  function allProcedures(chain) {
    var out = [];
    if (!chain || !chain.stages) return out;
    Object.keys(chain.stages).forEach(function (k) {
      (chain.stages[k] || []).forEach(function (n) {
        out.push(n.tid || "", n.procedure || "");
      });
    });
    return out;
  }

  function indexHref(root) {
    if (root.getAttribute("data-embed") === "true") return "#campaign-index";
    return (lang === "pt" ? "/pt/posts/dprk-macos-malware-2018-2026/" : "/posts/dprk-macos-malware-2018-2026/") + "#campaign-index";
  }

  function init(root) {
    var campaigns = DATA.campaigns.map(localize);
    var byId = {};
    campaigns.forEach(function (c) { byId[c.id] = c; });

    var state = {
      selectedId: null,
      phase: "all",
      query: ""
    };

    var compactHead = root.getAttribute("data-compact-head") === "true";
    var figure = el("figure", "dprk-atlas__figure");
    figure.setAttribute("aria-labelledby", "dprk-atlas-title");
    var stage = el("div", "dprk-atlas__shell");
    var aurora = el("div", "dprk-atlas__aurora");
    aurora.setAttribute("aria-hidden", "true");
    var glass = el("div", "dprk-atlas__glass");
    stage.appendChild(aurora);
    stage.appendChild(glass);
    figure.appendChild(stage);
    if (!compactHead) {
      var head = el("div", "dprk-atlas__head");
      var headTop = el("div", "dprk-atlas__headtop");
      var kicker = el("div", "dprk-atlas__kicker", STR.kicker);
      var indexLink = el("a", "dprk-atlas__index-link", STR.index + " →");
      indexLink.href = indexHref(root);
      headTop.appendChild(kicker);
      headTop.appendChild(indexLink);
      head.appendChild(headTop);
      var headTitle = el("div", "dprk-atlas__title", STR.title);
      headTitle.id = "dprk-atlas-title";
      head.appendChild(headTitle);
      head.appendChild(el("p", "dprk-atlas__dek", STR.dek));
      glass.appendChild(head);
    }

    var controls = el("div", "dprk-atlas__controls");
    var searchWrap = el("label", "dprk-atlas__search");
    searchWrap.appendChild(el("span", "dprk-atlas__search-label", STR.search));
    var search = el("input");
    search.type = "search";
    search.className = "dprk-atlas__search-input";
    search.placeholder = STR.search;
    search.setAttribute("aria-label", STR.search);
    searchWrap.appendChild(search);
    controls.appendChild(searchWrap);

    var filters = el("div", "dprk-atlas__filters");
    var phaseButtons = [];
    var phaseOptions = [{ key: "all", label: STR.all }, { key: "I", label: STR.phase + " I" }, { key: "II", label: STR.phase + " II" }, { key: "III", label: STR.phase + " III" }];
    phaseOptions.forEach(function (o) {
      var b = el("button", "dprk-atlas__phase-btn", o.label);
      b.type = "button";
      b.dataset.phase = o.key;
      b.setAttribute("aria-pressed", o.key === "all" ? "true" : "false");
      b.addEventListener("click", function () {
        state.phase = o.key;
        phaseButtons.forEach(function (x) { x.setAttribute("aria-pressed", x === b ? "true" : "false"); });
        applyFilter();
      });
      phaseButtons.push(b);
      filters.appendChild(b);
    });
    controls.appendChild(filters);

    var count = el("span", "dprk-atlas__count");
    count.setAttribute("aria-live", "polite");
    controls.appendChild(count);

    var reset = el("button", "dprk-atlas__reset", STR.reset);
    reset.type = "button";
    reset.addEventListener("click", function () {
      state.query = "";
      state.phase = "all";
      search.value = "";
      phaseButtons.forEach(function (x) { x.setAttribute("aria-pressed", x.dataset.phase === "all" ? "true" : "false"); });
      applyFilter();
    });
    controls.appendChild(reset);
    glass.appendChild(controls);
    var empty = el("div", "dprk-atlas__empty", STR.empty);
    empty.setAttribute("role", "status");
    empty.hidden = true;
    glass.appendChild(empty);
    var scrollHint = el("div", "dprk-atlas__scroll-hint", STR.scrollHint + " →");
    scrollHint.setAttribute("aria-hidden", "true");
    glass.appendChild(scrollHint);

    var mapScroll = el("div", "dprk-atlas__scroll");
    mapScroll.tabIndex = 0;
    mapScroll.setAttribute("role", "region");
    mapScroll.setAttribute("aria-label", STR.mapLabel);
    var map = el("div", "dprk-atlas__map");

    var phaseRow = el("div", "dprk-atlas__phase-row");
    PHASES.forEach(function (p) {
      var n = el("div", "dprk-atlas__phase");
      n.appendChild(el("span", "dprk-atlas__phase-code", p.label));
      n.appendChild(el("span", "dprk-atlas__phase-name", p.name));
      n.appendChild(el("span", "dprk-atlas__phase-years", p.years));
      phaseRow.appendChild(n);
    });
    map.appendChild(phaseRow);

    var yearRow = el("div", "dprk-atlas__year-row");
    var dotFor = {};
    YEARS.forEach(function (year) {
      var col = el("div", "dprk-atlas__year");
      col.dataset.year = year;
      var dots = el("div", "dprk-atlas__dots");
      col.appendChild(dots);
      col.appendChild(el("div", "dprk-atlas__year-label", year));
      yearRow.appendChild(col);
      campaigns.filter(function (c) { return c.year === year; }).forEach(function (c) {
        var b = el("button", "dprk-atlas__dot", pad(c.num));
        b.type = "button";
        b.dataset.id = c.id;
        b.dataset.cat = category(c);
        b.setAttribute("aria-label", "#" + pad(c.num) + " · " + c.name + " · " + c.year + " · " + c.cluster);
        b.title = "#" + pad(c.num) + " · " + c.name + " · " + c.year;
        b.addEventListener("click", function () { select(c.id); });
        dots.appendChild(b);
        dotFor[c.id] = b;
      });
    });
    map.appendChild(yearRow);
    mapScroll.appendChild(map);
    glass.appendChild(mapScroll);

    var legend = el("div", "dprk-atlas__legend");
    var legendDots = el("div", "dprk-atlas__cluster-legend");
    CATEGORIES.forEach(function (cat) {
      var item = el("span", "dprk-atlas__cluster-item");
      var sw = el("span", "dprk-atlas__swatch");
      sw.dataset.cat = cat.key;
      sw.setAttribute("aria-hidden", "true");
      item.appendChild(sw);
      item.appendChild(el("span", "", cat.label));
      legendDots.appendChild(item);
    });
    legend.appendChild(legendDots);
    legend.appendChild(el("span", "dprk-atlas__legend-note", lang === "pt" ? "O anel marca a campanha selecionada; os números correspondem ao índice." : "The ring marks the selected campaign; numbers match the index."));
    glass.appendChild(legend);

    var selected = el("div", "dprk-atlas__selected");
    selected.setAttribute("aria-live", "polite");
    glass.appendChild(selected);

    var chain = el("div", "dprk-atlas__chain");
    glass.appendChild(chain);

    var caption = el("figcaption", "dprk-atlas__caption", STR.caption);
    figure.appendChild(caption);

    root.appendChild(figure);
    bindGlass(stage);

    function select(id, fromHash) {
      if (!byId[id]) return;
      state.selectedId = id;
      Object.keys(dotFor).forEach(function (key) {
        var b = dotFor[key];
        var on = key === id;
        if (on) b.classList.add("is-selected"); else b.classList.remove("is-selected");
        b.setAttribute("aria-pressed", on ? "true" : "false");
      });
      var c = byId[id];
      selected.textContent = STR.selected + ": #" + pad(c.num) + " · " + c.name + " · " + c.year + " · " + c.cluster;
      renderChain(c);
      if (!fromHash) {
        var h = "#campaign=" + encodeURIComponent(id);
        if (location.hash !== h) {
          history.replaceState(null, "", h);
        }
      }
    }

    function applyFilter() {
      var q = state.query.trim().toLowerCase();
      var matches = [];
      campaigns.forEach(function (c) {
        var okPhase = state.phase === "all" || c.phase === state.phase;
        var okQuery = !q || c.search.indexOf(q) !== -1;
        var ok = okPhase && okQuery;
        if (ok) matches.push(c);
        if (dotFor[c.id]) dotFor[c.id].hidden = !ok;
      });
      count.textContent = matches.length + " " + STR.of + " " + campaigns.length + " " + STR.campaigns;
      var hasMatches = matches.length > 0;
      empty.hidden = hasMatches;
      scrollHint.hidden = !hasMatches;
      mapScroll.hidden = !hasMatches;
      legend.hidden = !hasMatches;
      selected.hidden = !hasMatches;
      chain.hidden = !hasMatches;
      if (hasMatches && (!state.selectedId || matches.every(function (c) { return c.id !== state.selectedId; }))) {
        select(matches[0].id);
      }
    }

    function renderChain(c) {
      chain.textContent = "";
      var header = el("div", "dprk-atlas__chain-head");
      var num = el("div", "dprk-atlas__chain-num", "#" + pad(c.num));
      var titleWrap = el("div", "dprk-atlas__chain-title-wrap");
      titleWrap.appendChild(el("div", "dprk-atlas__chain-title", c.name));
      titleWrap.appendChild(el("div", "dprk-atlas__chain-meta", c.year + " · " + c.cluster + " · " + c.malware));
      header.appendChild(num);
      header.appendChild(titleWrap);
      header.appendChild(el("div", "dprk-atlas__chain-confidence", c.confidence));
      chain.appendChild(header);
      if (c.note) chain.appendChild(el("div", "dprk-atlas__chain-note", c.note));

      var scroll = el("div", "dprk-atlas__chain-scroll");
      var stages = el("div", "dprk-atlas__stages");
      STAGES.forEach(function (s, i) {
        var sec = el("section", "dprk-atlas__stage");
        sec.dataset.stage = s.key;
        var sh = el("div", "dprk-atlas__stage-head");
        sh.appendChild(el("span", "dprk-atlas__stage-index", pad(i + 1)));
        sh.appendChild(el("span", "dprk-atlas__stage-label", s.label));
        sec.appendChild(sh);
        var list = el("ul", "dprk-atlas__stage-nodes");
        var nodes = (c.chain.stages && c.chain.stages[s.key]) || [];
        if (s.key === "access" && c.initial && String(c.initial).toLowerCase() !== "n/d") {
          var lure = el("li", "dprk-atlas__node is-context");
          var lureLabel = el("div", "dprk-atlas__node-ttp", STR.reportedLure);
          lure.appendChild(lureLabel);
          lure.appendChild(el("div", "dprk-atlas__node-proc", String(c.initial)));
          list.appendChild(lure);
        }
        nodes.forEach(function (n) {
          var li = el("li", "dprk-atlas__node");
          var tid = String(n.tid || "").replace(/^TCC manipulation$/i, "TCC");
          if (/^(T1566|T1204)(\.|$)/.test(tid)) li.classList.add("is-user");
          li.appendChild(el("div", "dprk-atlas__node-ttp", tid || "n/d"));
          li.appendChild(el("div", "dprk-atlas__node-proc", String(n.procedure || "").replace(/\.$/, "")));
          list.appendChild(li);
        });
        if (!list.children.length) {
          var nd = el("li", "dprk-atlas__node is-nd");
          nd.appendChild(el("div", "dprk-atlas__node-ttp", "n/d"));
          nd.appendChild(el("div", "dprk-atlas__node-proc", STR.notDocumented));
          list.appendChild(nd);
        }
        sec.appendChild(list);
        stages.appendChild(sec);
      });
      scroll.appendChild(stages);
      chain.appendChild(scroll);

      var legend = el("div", "dprk-atlas__chain-legend");
      [
        ["is-user", STR.legendUser],
        ["is-malware", STR.legendMalware],
        ["is-nd", STR.legendNd]
      ].forEach(function (it) {
        var item = el("span", "dprk-atlas__chain-legend-item " + it[0]);
        item.appendChild(el("span", "dprk-atlas__chain-rule"));
        item.appendChild(document.createTextNode(it[1]));
        legend.appendChild(item);
      });
      chain.appendChild(legend);

      var sources = el("div", "dprk-atlas__sources");
      sources.appendChild(document.createTextNode(STR.sources + ": "));
      if (!c.sources.length) {
        sources.appendChild(document.createTextNode("n/d"));
      } else {
        c.sources.forEach(function (key, i) {
          var src = DATA.sources[key];
          if (!src) return;
          if (i) sources.appendChild(document.createTextNode(" · "));
          var a = el("a", "", src.label);
          a.href = src.url;
          sources.appendChild(a);
        });
      }
      chain.appendChild(sources);
    }

    function readHash() {
      var m = location.hash.match(/^#campaign=([^&]+)$/);
      return m ? decodeURIComponent(m[1]) : null;
    }

    search.addEventListener("input", function () {
      state.query = search.value;
      applyFilter();
    });
    window.addEventListener("hashchange", function () {
      var id = readHash();
      if (id && byId[id]) select(id, true);
    });

    var initial = readHash();
    if (!initial || !byId[initial]) initial = campaigns[0].id;
    select(initial, true);
    applyFilter();
  }

  function bindGlass(stage) {
    var reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    var finePointer = window.matchMedia && window.matchMedia("(hover: hover) and (pointer: fine)").matches;
    if (reduce || !finePointer) return;
    var frame = 0;
    stage.addEventListener("pointermove", function (event) {
      if (frame) return;
      frame = window.requestAnimationFrame(function () {
        frame = 0;
        var rect = stage.getBoundingClientRect();
        var x = ((event.clientX - rect.left) / rect.width) * 100;
        var y = ((event.clientY - rect.top) / rect.height) * 100;
        stage.style.setProperty("--atl-light-x", Math.max(-12, Math.min(112, x)).toFixed(1) + "%");
        stage.style.setProperty("--atl-light-y", Math.max(-18, Math.min(118, y)).toFixed(1) + "%");
        stage.style.setProperty("--atl-light-o", "0.38");
      });
    }, { passive: true });
    stage.addEventListener("pointerleave", function () {
      stage.style.setProperty("--atl-light-x", "18%");
      stage.style.setProperty("--atl-light-y", "-8%");
      stage.style.setProperty("--atl-light-o", "0.28");
    });
  }

  var roots = document.querySelectorAll("[data-dprk-atlas]");
  Array.prototype.forEach.call(roots, init);
})();
