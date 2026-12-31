(function () {
  "use strict";

  var SOURCES = {
    cisaMar1: { label: "CISA MAR-10322463-1", url: "https://www.cisa.gov/news-events/analysis-reports/ar21-048a" },
    cisaMar2: { label: "CISA MAR-10322463-2", url: "https://www.cisa.gov/news-events/analysis-reports/ar21-048b" },
    cisaMar3: { label: "CISA MAR-10322463-3", url: "https://www.cisa.gov/news-events/analysis-reports/ar21-048c" },
    objectiveSee2018: { label: "Objective-See 2018", url: "https://objective-see.org/downloads/MacMalware_2018.pdf" },
    objectiveSee2019: { label: "Objective-See 2019", url: "https://objective-see.org/downloads/MacMalware_2019.pdf" },
    objectiveSee2020: { label: "Objective-See 2020", url: "https://objective-see.org/downloads/MacMalware_2020.pdf" },
    objectiveSee2022: { label: "Objective-See 2022", url: "https://objective-see.org/blog/blog_0x6E.html" },
    objectiveSee2023: { label: "Objective-See 2023", url: "https://objective-see.org/downloads/MacMalware_2023.pdf" },
    objectiveSee2024: { label: "Objective-See 2024", url: "https://objective-see.org/blog/blog_0x78.html" },
    systemTwo2026: { label: "System Two 2026", url: "https://systemtwosecurity.com/intel-exchange/019d62f6-5c17-70a3-bc84-5c60e6251c3b" },
    cisa2021: { label: "CISA AA21-048A", url: "https://www.cisa.gov/news-events/cybersecurity-advisories/aa21-048a" },
    cisa2022: { label: "CISA AA22-108A", url: "https://www.cisa.gov/sites/default/files/publications/AA22-108A-TraderTraitor-North_Korea_APT_Targets_Blockchain_Companies.pdf" },
    eset2020: { label: "ESET 2020", url: "https://www.welivesecurity.com/br/2020/06/17/operacao-interception-empresas-militares-e-aeroespaciais-na-mira-de-ciberespioes/" },
    sentinelOne2020: { label: "SentinelOne 2020", url: "https://www.sentinelone.com/blog/four-distinct-families-of-lazarus-malware-target-apples-macos-platform/" },
    sentinelOne2022: { label: "SentinelOne 2022", url: "https://www.sentinelone.com/blog/lazarus-operation-interception-targets-macos-users-dreaming-of-jobs-in-crypto/" },
    sentinelOne2025: { label: "SentinelOne 2025", url: "https://www.sentinelone.com/blog/the-good-the-bad-and-the-ugly-in-cybersecurity-week-6-6/" },
    jamf2023: { label: "Jamf 2023", url: "https://www.jamf.com/blog/bluenoroff-apt-targets-macos-rustbucket-malware/" },
    jamf2024: { label: "Jamf 2024", url: "https://www.jamf.com/blog/jamf-threat-labs-apt-actors-embed-malware-within-macos-flutter-applications/" },
    jamf2025: { label: "Jamf 2025", url: "https://www.jamf.com/blog/flexibleferret-malware-continues-to-adapt/" },
    jamf2026: { label: "Jamf 2026", url: "https://www.jamf.com/blog/contagious-interview-trojanized-macos-installers/" },
    elastic2023: { label: "Elastic 2023", url: "https://www.elastic.co/security-labs/elastic-catches-dprk-passing-out-kandykorn" },
    mandiant2023: { label: "Mandiant 2023 (3CX)", url: "https://www.mandiant.com/resources/blog/3cx-software-supply-chain-compromise" },
    mandiant2023b: { label: "Mandiant 2023 (JumpCloud)", url: "https://www.mandiant.com/resources/blog/north-korea-supply-chain" },
    unit422023: { label: "Unit 42 2023", url: "https://unit42.paloaltonetworks.com/two-campaigns-by-north-korea-bad-actors-target-job-hunters/" },
    gles2024: { label: "g-les 2024", url: "https://g-les.github.io/yara/2024/01/03/100DaysofYARA_SpectralBlur.html" },
    bitdefender2024: { label: "Bitdefender 2024", url: "https://www.bitdefender.com/en-us/blog/labs/new-macos-backdoor-written-in-rust-shows-possible-link-with-windows-ransomware-group" },
    fbi2024: { label: "FBI 2024", url: "https://www.fbi.gov/investigate/cyber/alerts/2024/north-korea-aggressively-targeting-crypto-industry-with-well-disguised-social-engineering-attacks" },
    sentinelLabs2024: { label: "SentinelLabs 2024", url: "https://www.sentinelone.com/labs/bluenoroff-hidden-risk-threat-actor-targets-macs-with-fake-crypto-news-and-novel-persistence/" },
    ntt2024: { label: "NTT 2024", url: "https://jp.security.ntt/insights_resources/tech_blog/contagious-interview-ottercookie/" },
    huntress2025: { label: "Huntress 2025", url: "https://www.huntress.com/blog/inside-bluenoroff-web3-intrusion-analysis" },
    huntability2025: { label: "Huntability 2025", url: "https://huntability.tech/threat-note-2025-04-23-nk-zoom/" },
    kaspersky2025: { label: "Kaspersky 2025", url: "https://www.kaspersky.com.au/blog/bluenoroff-ghostcall-ghosthire-lazarus/35611/" },
    microsoft2026: { label: "Microsoft 2026", url: "https://www.microsoft.com/en-us/security/blog/2026/04/16/dissecting-sapphire-sleets-macos-intrusion-from-lure-to-compromise/" },
    symantec2026: { label: "Symantec 2026", url: "https://www.security.com/threat-intelligence/cloverworm-crypto-north-korea-ai" },
    cointelegraph2026: { label: "Cointelegraph 2026", url: "https://cointelegraph.es/news/lazarus-group-malware-crypto-business-execs-macos" },
    zscaler2026: { label: "Zscaler 2026", url: "https://www.zscaler.com/blogs/security-research/suspected-tradertraitor-group-uses-trojanized-terraform-provider-deliver" },
    sentinelLabs2026: { label: "SentinelLabs 2026", url: "https://www.sentinelone.com/labs/dont-call-us-well-call-your-apis-tradertraitor-backdoors-resurface-on-victim-with-no-crypto-ties/" },
    foxit2026: { label: "Fox-IT 2026", url: "https://www.fox-it.com/nl/research/three-lazarus-rats-coming-for-your-cheese/" }
  };

  var CAMPAIGNS = [
    {
      id: "applejeus-2018", year: "2018", phase: "I", name: "AppleJeus (CelasTradePro)",
      cluster: "Lazarus / AppleJeus", malware: "AppleJeus", initial: "Trojanized trading app",
      technique: "postinstall + LaunchDaemon + XOR; Base64 + RC4; osascript*", persistence: "LaunchDaemon",
      c2: "HTTP POST to celasllc.com/checkupdate.php; GIF89a header", confidence: "High (sample-level note)",
      note: "* osascript is sample-level; the cited public source describes postinstall, LaunchDaemon, XOR, and RC4.",
      sources: ["cisaMar1", "objectiveSee2018"]
    },
    {
      id: "unioncryptotrader-2019", year: "2019", phase: "I", name: "UnionCryptoTrader",
      cluster: "Lazarus / AppleJeus", malware: "UnionCryptoTrader", initial: "Trojanized trading app",
      technique: "postinstall /bin/sh + LaunchDaemon + Base64 + AES-CBC + in-memory; bash*", persistence: "LaunchDaemon",
      c2: "HTTPS unioncrypto.vip/update via libcurl; fallback /tmp/updater", confidence: "High (sample-level note)",
      note: "* bash is sample-level; the cited source describes a /bin/sh postinstall, Base64, AES-CBC, and in-memory execution.",
      sources: ["cisaMar3", "objectiveSee2019", "systemTwo2026"]
    },
    {
      id: "operation-interception-2019", year: "2019", phase: "I", name: "Operation In(ter)ception",
      cluster: "Lazarus", malware: "Operation In(ter)ception", initial: "Fake job offer",
      technique: "signed Mach-O", persistence: "n/d", c2: "n/d", confidence: "High",
      sources: ["eset2020", "sentinelOne2022"]
    },
    {
      id: "applejeus-jmt-2020", year: "2020", phase: "I", name: "AppleJeus (JMT Trading)",
      cluster: "Lazarus / AppleJeus", malware: "AppleJeus", initial: "Trojanized trading app",
      technique: "postinstall + LaunchDaemon + XOR", persistence: "LaunchDaemon",
      c2: "HTTPS beastgoc.com/grepmonux.php; XOR tasking", confidence: "High",
      sources: ["cisaMar2", "objectiveSee2019"]
    },
    {
      id: "dacls-2020", year: "2020", phase: "I", name: "Dacls",
      cluster: "Lazarus", malware: "DaclsRAT", initial: "Trojanized 2FA app",
      technique: "Mach-O + LaunchItem + osascript", persistence: "LaunchAgent", c2: "n/d", confidence: "High",
      sources: ["objectiveSee2020"]
    },
    {
      id: "watchcat-2020", year: "2020", phase: "I", name: "WatchCat",
      cluster: "Lazarus", malware: "WatchCat", initial: "n/d",
      technique: "Mach-O + LaunchDaemon + launchctl", persistence: "LaunchDaemon", c2: "n/d", confidence: "High",
      sources: ["objectiveSee2020"]
    },
    {
      id: "four-families-2020", year: "2020", phase: "I", name: "CoinGoTrade / Cryptoistic / OSX.Casso / MediaRemote",
      cluster: "Lazarus", malware: "CoinGoTrade, Cryptoistic, OSX.Casso, MediaRemote", initial: "Trojanized trading and 2FA apps",
      technique: "n/d", persistence: "n/d", c2: "n/d", confidence: "High (family attribution)",
      sources: ["sentinelOne2020"]
    },
    {
      id: "applejeus-update-2021", year: "2021", phase: "II", name: "AppleJeus update (Kupay, CoinGoTrade, Dorusio, Ants2Whale)",
      cluster: "Lazarus / AppleJeus", malware: "AppleJeus variants", initial: "Trojanized trading apps",
      technique: "postinstall + LaunchDaemon + stage 2", persistence: "LaunchDaemon", c2: "n/d", confidence: "High",
      sources: ["cisa2021"]
    },
    {
      id: "tradertraitor-2022", year: "2022", phase: "II", name: "TraderTraitor",
      cluster: "Lazarus / BlueNoroff", malware: "TraderTraitor", initial: "Fake job offer / trading app",
      technique: "Mach-O", persistence: "n/d", c2: "n/d", confidence: "High",
      sources: ["cisa2022", "objectiveSee2022"]
    },
    {
      id: "operation-interception-2022", year: "2022", phase: "II", name: "Operation In(ter)ception update",
      cluster: "Lazarus", malware: "Operation In(ter)ception", initial: "Fake job offer",
      technique: "signed Mach-O", persistence: "n/d", c2: "n/d", confidence: "High",
      sources: ["sentinelOne2022"]
    },
    {
      id: "rustbucket-2022", year: "2022", phase: "II", name: "RustBucket",
      cluster: "BlueNoroff", malware: "RustBucket", initial: "Fake PDF reader",
      technique: "AppleScript + Rust", persistence: "n/d", c2: "n/d", confidence: "High",
      sources: ["jamf2023"]
    },
    {
      id: "kandykorn-2023", year: "2023", phase: "II", name: "KandyKorn",
      cluster: "Lazarus", malware: "KandyKorn", initial: "Discord / arbitrage bot",
      technique: "Python + Mach-O + reflective loading", persistence: "n/d", c2: "n/d", confidence: "High",
      sources: ["elastic2023"]
    },
    {
      id: "objcshellz-2023", year: "2023", phase: "II", name: "ObjCShellz",
      cluster: "BlueNoroff", malware: "ObjCShellz", initial: "Follow-on download",
      technique: "Objective-C", persistence: "n/d", c2: "n/d", confidence: "High",
      sources: ["objectiveSee2023"]
    },
    {
      id: "3cx-2023", year: "2023", phase: "II", name: "3CX",
      cluster: "Lazarus", malware: "SmoothOperator", initial: "Supply chain",
      technique: "Trojanized desktop app", persistence: "n/d", c2: "n/d", confidence: "High",
      sources: ["mandiant2023", "objectiveSee2023"]
    },
    {
      id: "jumpcloud-2023", year: "2023", phase: "II", name: "JumpCloud",
      cluster: "Lazarus", malware: "STRATOFEAR, FULLHOUSE.DOORED, TieDye", initial: "Supply chain",
      technique: "macOS payloads", persistence: "n/d", c2: "n/d", confidence: "High",
      sources: ["mandiant2023b", "objectiveSee2023"]
    },
    {
      id: "contagious-interview-2023", year: "2023", phase: "II", name: "Contagious Interview",
      cluster: "DPRK-linked", malware: "BeaverTail, InvisibleFerret", initial: "Fake job interview",
      technique: "npm + JavaScript / BeaverTail", persistence: "n/d", c2: "n/d", confidence: "High",
      sources: ["unit422023"]
    },
    {
      id: "spectralblur-2024", year: "2024", phase: "III", name: "SpectralBlur",
      cluster: "BlueNoroff / TA444", malware: "SpectralBlur", initial: "Backdoor",
      technique: "Mach-O", persistence: "n/d", c2: "n/d", confidence: "High",
      sources: ["gles2024", "objectiveSee2024"]
    },
    {
      id: "rustdoor-2024", year: "2024", phase: "III", name: "RustDoor",
      cluster: "DPRK-linked", malware: "RustDoor", initial: "Fake job interview",
      technique: "Rust", persistence: "n/d", c2: "n/d", confidence: "High",
      sources: ["bitdefender2024", "fbi2024"]
    },
    {
      id: "hidden-risk-2024", year: "2024", phase: "III", name: "Hidden Risk",
      cluster: "BlueNoroff", malware: "Hidden Risk", initial: "Fake crypto news PDF",
      technique: "Mach-O", persistence: "n/d", c2: "n/d", confidence: "High",
      sources: ["sentinelLabs2024"]
    },
    {
      id: "flutter-2024", year: "2024", phase: "III", name: "Flutter",
      cluster: "DPRK-linked", malware: "Flutter apps", initial: "Fake app",
      technique: "Flutter / Dart", persistence: "n/d", c2: "n/d", confidence: "High",
      sources: ["jamf2024"]
    },
    {
      id: "ferret-2024", year: "2024", phase: "III", name: "FERRET",
      cluster: "DPRK-linked", malware: "FERRET, FlexibleFerret", initial: "Fake video conferencing",
      technique: "Mach-O", persistence: "n/d", c2: "n/d", confidence: "High",
      sources: ["sentinelOne2025"]
    },
    {
      id: "ottercookie-2024", year: "2024", phase: "III", name: "OtterCookie",
      cluster: "Contagious Interview", malware: "OtterCookie", initial: "Fake job interview",
      technique: "JavaScript", persistence: "n/d", c2: "n/d", confidence: "High",
      sources: ["ntt2024"]
    },
    {
      id: "nimdoor-2025", year: "2025", phase: "III", name: "NimDoor",
      cluster: "DPRK-linked", malware: "NimDoor", initial: "Fake Zoom SDK",
      technique: "AppleScript + Nim / C++", persistence: "LaunchAgent + signal handling", c2: "n/d", confidence: "High",
      sources: ["huntress2025", "huntability2025"]
    },
    {
      id: "ghostcall-2025", year: "2025", phase: "III", name: "GhostCall / GhostHire",
      cluster: "BlueNoroff", malware: "GhostCall, GhostHire", initial: "Fake Zoom / Teams",
      technique: "Mach-O", persistence: "n/d", c2: "n/d", confidence: "High",
      sources: ["kaspersky2025"]
    },
    {
      id: "flexibleferret-2025", year: "2025", phase: "III", name: "FlexibleFerret",
      cluster: "DPRK-linked", malware: "FlexibleFerret", initial: "Fake job interview",
      technique: "Signed Mach-O", persistence: "n/d", c2: "n/d", confidence: "High",
      sources: ["jamf2025"]
    },
    {
      id: "sapphire-sleet-2026", year: "2026", phase: "III", name: "Sapphire Sleet / Cloverworm",
      cluster: "BlueNoroff", malware: "Sapphire Sleet, Cloverworm", initial: "Fake meetings / ClickFix",
      technique: "AppleScript + TCC + ClickFix", persistence: "n/d", c2: "n/d", confidence: "High",
      sources: ["microsoft2026", "symantec2026"]
    },
    {
      id: "mach-o-man-2026", year: "2026", phase: "III", name: "Mach-O Man",
      cluster: "Lazarus", malware: "Mach-O Man", initial: "Fake Zoom / Google Meet",
      technique: "Mach-O + ClickFix", persistence: "n/d", c2: "n/d", confidence: "Reported",
      note: "Reported; the primary technical report was not available at the cutoff.",
      sources: ["cointelegraph2026"]
    },
    {
      id: "tradertraitor-terraform-2026", year: "2026", phase: "III", name: "TraderTraitor / Terraform",
      cluster: "TraderTraitor / Jade Sleet", malware: "FLATROOF, ROOFDECK", initial: "Fake job / Terraform",
      technique: "Terraform + Bash + Python", persistence: "n/d", c2: "n/d", confidence: "High",
      sources: ["zscaler2026", "sentinelLabs2026"]
    },
    {
      id: "theme-forest-rat-2026", year: "2026", phase: "III", name: "ThemeForestRAT",
      cluster: "AppleJeus / Citrine Sleet", malware: "ThemeForestRAT", initial: "Fake job interview",
      technique: "Mach-O", persistence: "n/d", c2: "n/d", confidence: "High",
      sources: ["foxit2026"]
    },
    {
      id: "contagious-interview-ottercookie-2026", year: "2026", phase: "III", name: "Contagious Interview / OtterCookie",
      cluster: "Contagious Interview", malware: "OtterCookie", initial: "Fake job interview",
      technique: "macOS installers + JavaScript", persistence: "n/d", c2: "n/d", confidence: "High",
      sources: ["jamf2026"]
    }
  ];

  var PHASES = {
    I: { label: "Phase I", title: "Trojanized applications", years: "2018-2020" },
    II: { label: "Phase II", title: "Fake recruiters and supply chain", years: "2021-2023" },
    III: { label: "Phase III", title: "Fake meetings and developer workflows", years: "2024-2026" }
  };

  var PHASE_ORDER = ["I", "II", "III"];

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = text;
    return n;
  }

  function makeDetailRow(label, value) {
    var row = el("div", "dprk-tl-field");
    row.appendChild(el("div", "dprk-tl-label", label));
    var val = el("div", "dprk-tl-value" + (value === "n/d" ? " dprk-tl-nd" : ""), value || "n/d");
    row.appendChild(val);
    return row;
  }

  function init(root) {
    if (root.__dprkInit) return;
    root.__dprkInit = true;
    var embed = root.getAttribute("data-embed") === "true";
    root.replaceChildren();

    var shell = el("div", "dprk-tl-shell");
    var toolbar = el("div", "dprk-tl-toolbar");
    var searchWrap = el("div", "dprk-tl-search");
    var search = document.createElement("input");
    search.type = "search";
    search.className = "dprk-tl-search-input";
    search.placeholder = "Search campaign, technique, year...";
    search.setAttribute("aria-label", "Search campaigns");
    searchWrap.appendChild(search);
    toolbar.appendChild(searchWrap);

    var phaseBar = el("div", "dprk-tl-phases");
    phaseBar.setAttribute("role", "group");
    phaseBar.setAttribute("aria-label", "Filter by phase");
    var phaseButtons = [
      ["all", "All"],
      ["I", "Phase I"],
      ["II", "Phase II"],
      ["III", "Phase III"]
    ].map(function (pair) {
      var b = el("button", "dprk-tl-phase-btn", pair[1]);
      b.type = "button";
      b.setAttribute("data-phase", pair[0]);
      b.setAttribute("aria-pressed", pair[0] === "all" ? "true" : "false");
      if (pair[0] === "all") b.classList.add("is-active");
      phaseBar.appendChild(b);
      return b;
    });
    toolbar.appendChild(phaseBar);

    var count = el("div", "dprk-tl-count", CAMPAIGNS.length + " campaigns");
    toolbar.appendChild(count);
    var reset = el("button", "dprk-tl-reset", "Reset");
    reset.type = "button";
    toolbar.appendChild(reset);
    shell.appendChild(toolbar);

    var grid = el("div", "dprk-tl-grid");
    var timeline = el("div", "dprk-tl-timeline");
    timeline.setAttribute("aria-label", "Campaign timeline");
    var detail = el("aside", "dprk-tl-detail");
    detail.setAttribute("aria-live", "polite");
    grid.appendChild(timeline);
    grid.appendChild(detail);
    shell.appendChild(grid);

    var footer = el("div", "dprk-tl-footer");
    footer.appendChild(el("div", "dprk-tl-footnote", "n/d = not detailed in the cited source. * Sample-level note."));
    var links = el("div", "dprk-tl-footer-links");
    if (embed) {
      links.appendChild(makeLink("Open full-screen interactive timeline", "/dprk-macos-timeline/", false));
    } else {
      links.appendChild(makeLink("Back to the article", "/posts/dprk-macos-malware-2018-2026/", false));
    }
    links.appendChild(makeLink("Print version (PDF)", "/assets/files/dprk-macos-product-flow.pdf", true));
    footer.appendChild(links);
    shell.appendChild(footer);

    var backdrop = el("div", "dprk-tl-backdrop");
    backdrop.setAttribute("aria-hidden", "true");
    shell.appendChild(backdrop);

    root.appendChild(shell);

    var currentPhase = "all";
    var query = "";
    var selectedId = null;
    var searchTimer = null;

    function makeLink(text, href, blank) {
      var a = document.createElement("a");
      a.textContent = text;
      a.href = href;
      if (blank) {
        a.target = "_blank";
        a.rel = "noopener";
      }
      return a;
    }

    function mobile() {
      return window.matchMedia("(max-width: 820px)").matches;
    }

    function getFiltered() {
      var q = query.trim().toLowerCase();
      return CAMPAIGNS.filter(function (c) {
        if (currentPhase !== "all" && c.phase !== currentPhase) return false;
        if (!q) return true;
        var hay = [c.name, c.technique, c.initial, c.cluster, c.malware, c.year, c.persistence, c.c2].join(" ").toLowerCase();
        return hay.indexOf(q) !== -1;
      });
    }

    function setActiveButton(id) {
      root.querySelectorAll(".dprk-tl-item").forEach(function (b) {
        var on = b.getAttribute("data-id") === id;
        b.classList.toggle("is-active", on);
        b.setAttribute("aria-pressed", on ? "true" : "false");
      });
    }

    function renderTimeline() {
      var filtered = getFiltered();
      timeline.replaceChildren();
      if (!filtered.length) {
        timeline.appendChild(el("div", "dprk-tl-noresults", "No campaigns match this filter."));
        return;
      }
      PHASE_ORDER.forEach(function (phaseKey) {
        var phaseItems = filtered.filter(function (c) { return c.phase === phaseKey; });
        if (!phaseItems.length) return;
        var phase = PHASES[phaseKey];
        var section = el("section", "dprk-tl-phase");
        section.setAttribute("data-phase", phaseKey);
        var head = el("div", "dprk-tl-phase-head");
        head.appendChild(el("span", "dprk-tl-phase-label", phase.label));
        head.appendChild(el("span", "dprk-tl-phase-title", phase.title));
        head.appendChild(el("span", "dprk-tl-phase-years", phase.years));
        section.appendChild(head);
        var years = [];
        phaseItems.forEach(function (c) { if (years.indexOf(c.year) === -1) years.push(c.year); });
        years.forEach(function (year) {
          var row = el("div", "dprk-tl-year");
          row.appendChild(el("div", "dprk-tl-year-label", year));
          var items = el("div", "dprk-tl-year-items");
          phaseItems.filter(function (c) { return c.year === year; }).forEach(function (c) {
            var b = document.createElement("button");
            b.type = "button";
            b.className = "dprk-tl-item";
            b.setAttribute("data-id", c.id);
            b.setAttribute("aria-pressed", selectedId === c.id ? "true" : "false");
            if (selectedId === c.id) b.classList.add("is-active");
            b.appendChild(el("span", "dprk-tl-item-name", c.name));
            b.appendChild(el("span", "dprk-tl-item-tech", c.technique));
            b.addEventListener("click", function () { selectCampaign(c.id, true); });
            items.appendChild(b);
          });
          row.appendChild(items);
          section.appendChild(row);
        });
        timeline.appendChild(section);
      });
    }

    function renderDetail() {
      detail.replaceChildren();
      var close = el("button", "dprk-tl-close", "Close");
      close.type = "button";
      close.setAttribute("aria-label", "Close details");
      close.addEventListener("click", closeSheet);
      detail.appendChild(close);

      if (!selectedId) {
        detail.appendChild(el("div", "dprk-tl-kicker", "SELECT A CAMPAIGN"));
        detail.appendChild(el("div", "dprk-tl-detail-title", "Campaign detail"));
        detail.appendChild(el("div", "dprk-tl-detail-empty", "Choose a block in the timeline to inspect the loader, encoding, persistence, C2, and sources."));
        return;
      }
      var c = CAMPAIGNS.find(function (x) { return x.id === selectedId; });
      if (!c) return;
      detail.appendChild(el("div", "dprk-tl-kicker", c.year + " / PHASE " + c.phase));
      detail.appendChild(el("div", "dprk-tl-detail-title", c.name));
      detail.appendChild(el("div", "dprk-tl-detail-meta", c.cluster));
      detail.appendChild(makeDetailRow("Malware", c.malware));
      detail.appendChild(makeDetailRow("Initial access", c.initial));
      detail.appendChild(makeDetailRow("Loader / encoding", c.technique));
      detail.appendChild(makeDetailRow("Persistence", c.persistence));
      detail.appendChild(makeDetailRow("C2 / exfil", c.c2));
      detail.appendChild(makeDetailRow("Confidence", c.confidence));
      var srcRow = el("div", "dprk-tl-field");
      srcRow.appendChild(el("div", "dprk-tl-label", "Sources"));
      var srcVal = el("div", "dprk-tl-value dprk-tl-sources");
      (c.sources || []).forEach(function (key, i) {
        var s = SOURCES[key];
        if (!s) return;
        if (i) srcVal.appendChild(document.createTextNode(" "));
        var a = document.createElement("a");
        a.textContent = s.label;
        a.href = s.url;
        a.target = "_blank";
        a.rel = "noopener";
        srcVal.appendChild(a);
      });
      srcRow.appendChild(srcVal);
      detail.appendChild(srcRow);
      if (c.note) {
        detail.appendChild(el("div", "dprk-tl-note", c.note));
      }
    }

    function updateHash() {
      if (!window.history || !window.history.replaceState) return;
      var url = window.location.pathname + window.location.search + (selectedId ? "#" + selectedId : "");
      window.history.replaceState(null, "", url);
    }

    function openSheet() {
      if (!mobile()) return;
      detail.classList.add("is-open");
      backdrop.classList.add("is-open");
    }

    function closeSheet() {
      detail.classList.remove("is-open");
      backdrop.classList.remove("is-open");
    }

    function selectCampaign(id, fromClick) {
      selectedId = id;
      setActiveButton(id);
      renderDetail();
      updateHash();
      if (fromClick) openSheet();
    }

    function updateCount() {
      var n = getFiltered().length;
      count.textContent = (n === CAMPAIGNS.length ? CAMPAIGNS.length : n + " of " + CAMPAIGNS.length) + " campaigns";
    }

    function refresh() {
      var filtered = getFiltered();
      if (selectedId && !filtered.some(function (c) { return c.id === selectedId; })) {
        selectedId = null;
        renderDetail();
        updateHash();
      }
      renderTimeline();
      updateCount();
    }

    phaseButtons.forEach(function (b) {
      b.addEventListener("click", function () {
        currentPhase = b.getAttribute("data-phase");
        phaseButtons.forEach(function (x) {
          var on = x === b;
          x.classList.toggle("is-active", on);
          x.setAttribute("aria-pressed", on ? "true" : "false");
        });
        refresh();
      });
    });

    search.addEventListener("input", function () {
      window.clearTimeout(searchTimer);
      searchTimer = window.setTimeout(function () {
        query = search.value;
        refresh();
      }, 80);
    });

    reset.addEventListener("click", function () {
      query = "";
      currentPhase = "all";
      search.value = "";
      phaseButtons.forEach(function (b) {
        var on = b.getAttribute("data-phase") === "all";
        b.classList.toggle("is-active", on);
        b.setAttribute("aria-pressed", on ? "true" : "false");
      });
      refresh();
    });

    backdrop.addEventListener("click", closeSheet);

    var initialHash = window.location.hash ? window.location.hash.slice(1) : "";
    if (initialHash && CAMPAIGNS.some(function (c) { return c.id === initialHash; })) {
      selectedId = initialHash;
    }
    refresh();
    renderDetail();
    if (selectedId) openSheet();
  }

  function boot() {
    document.querySelectorAll("[data-dprk-timeline]").forEach(init);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
