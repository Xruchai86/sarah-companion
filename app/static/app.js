/* Copyright (c) 2026 V.C. Alle Rechte vorbehalten. */
/* S.A.R.A.H. in the SC Manager: offers its views to the page of the manager (zentrale.html): window.Sarah (at the end), zentrale-kern.js puts them into the menu and the
   looks. No framework, no external resources. Every text that comes from the firewall or from the language model is
   untrusted: it only ever enters the page through esc() (or textContent). */
(function () {
  "use strict";
  var $ = function (s, r) { return (r || document).querySelector(s); };
  var $$ = function (s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); };
  function esc(s) { return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]; }); }

  var TASKS_ON = false;   // Aufträge per Text: abgeschaltet (zusammen mit TASKS_ON in os-scdeck scripts/scdeck/sarah.py)
  var LEVEL = { calm: ["Ruhig", "ok"], watch: ["Beobachten", "warn"], alert: ["Alarm", "bad"] };
  var ACT = { isolate: "Isoliert", rule_off: "Regel aus", zone_expect: "Zonen gelernt", dns: "DNS-Härtung", policy: "Richtlinie", shaper: "Traffic-Shaping", release: "Aufgehoben",
    dismiss: "Abgelehnt", dry: "Nur gemeldet", pol_test: "Testmodus", noaus: "Not-Aus", protect: "Schutzprofil", idspol: "Suricata-Policies", divert: "Divert",
    harden: "Härtung", ids: "IPS-Regel", task_rule: "Regel aus Auftrag", cat_sort: "Kategorien", cat_add: "Kategorien", cat_batch: "Kategorien" };
  var CAPS = [["a_iso", "Geräte isolieren"], ["a_zone", "Zonen lernen"], ["a_rule", "Regeln abschalten"], ["a_dns", "DNS-Härtung"], ["a_pol", "Geräte-Richtlinien"], ["a_inv", "Selbst untersuchen"]];
  var CAPV = { off: "aus", dry: "nur melden", on: "automatisch" };
  var MODES = { observe: "Beobachten", propose: "Vorschlagen", auto: "Autonom" };
  var EVENTS = [["scan", "Scan mit Befund", "Nach einem Scan, der nicht ruhig ist"], ["incident", "Vorfall", "Ein Vorfall öffnet sich"], ["action", "Eingriff von S.A.R.A.H.", "Mit Veto-Möglichkeit"],
    ["investigation", "Untersuchung", "Verdächtig oder gefährlich"], ["proposal", "Wartet auf dich", "Ein Vorschlag braucht deine Entscheidung"], ["weekly", "Wochenbericht", "Montags. Einschalten im DECK unter Einstellungen › Wochenbericht (ab Paket 2.0.31)"], ["offline", "Firewall nicht erreichbar", "Und: Zertifikat geändert"]];
  var CHIPS = ["Was hat sich in den letzten 24 Stunden geändert?", "Warum ist das Internet langsam?", "Welche Geräte verhalten sich ungewöhnlich?", "Sind alle DNS-Sperren aktiv?", "Prüfe, warum das Gerät "];

  var HOST = null;        // the manager: { el, login(), toast(t), changed(), fleet() }
  function view() { return HOST.el; }
  var S = { me: null, data: null, err: null, cached: false, tasks: [], mounted: null, insightTab: "inv", skew: 0, busy: {}, fw: "", fastUntil: 0, lastT: 0, lastAlert: false, installEvt: null, push: { supported: false }, timer: null };
  var UI = (function () { try { return Object.assign({ calm: false, vib: true }, JSON.parse(localStorage.getItem("sarah.ui") || "{}")); } catch (e) { return { calm: false, vib: true }; } })();
  function saveUi() { try { localStorage.setItem("sarah.ui", JSON.stringify(UI)); } catch (e) { /* private mode */ } }

  // ---------------------------------------------------------------- api
  function ApiError(msg, kind, status) { this.message = msg; this.kind = kind; this.status = status; }
  /* a firewall that is connected here takes an action only with the release password: asked for when the server says so, sent once and kept nowhere */
  function signed(path, body, why) {
    return new Promise(function (yes, no) {
      sheet({ title: "Freigeben", html: "<p>" + esc(why) + "</p>", ok: "Freigeben", field: { type: "password", placeholder: "Freigabe-Passwort" },
        onOk: function (v) { api("POST", path, Object.assign({}, body, { release: v })).then(yes, no); }, onNo: function () { no(new ApiError("Nicht ausgeführt.", "release", 400)); } });
    });
  }
  function api(method, path, body) {
    var opt = { method: method, headers: { "X-Requested-With": "sarah" }, credentials: "same-origin" }, at = S.fw;
    if (at) opt.headers["X-Fw"] = at;
    if (method !== "GET") { opt.headers["Content-Type"] = "application/json"; opt.body = JSON.stringify(body || {}); }
    return fetch(path, opt).then(function (r) {
      return r.json().catch(function () { return null; }).then(function (j) {
        if (r.status === 401 && j && j.kind === "login") { S.me = false; HOST.login(); throw new ApiError("Bitte anmelden.", "login", 401); }
        if (at !== S.fw) return new Promise(function () { /* another firewall is shown by now */ });
        if (j && j.kind === "release" && method === "POST") return signed(path, body, j.error);
        if (!r.ok) throw new ApiError((j && j.error) || "Fehler " + r.status, j && j.kind, r.status);
        return j;
      });
    });
  }
  var NONE = "Noch zeigt keine Firewall ihre Lage. Verbinde eine unter Firewalls und gib dort den Bereich „Logs und Auswertungen“ frei oder wähle „Vollständig verwaltet“.";
  function nowS() { return Date.now() / 1000 + S.skew; }
  function ago(t) {
    if (!t) return "nie";
    var s = Math.max(0, Math.round(nowS() - t));
    if (s < 60) return "gerade eben"; if (s < 3600) return "vor " + Math.round(s / 60) + " min"; if (s < 86400) return "vor " + Math.round(s / 3600) + " h"; return "vor " + Math.round(s / 86400) + " Tagen";
  }
  function clock(t) { var d = new Date(t * 1000), p = function (n) { return (n < 10 ? "0" : "") + n; }; return p(d.getHours()) + ":" + p(d.getMinutes()); }
  function dayOf(t) { return new Date(t * 1000).toLocaleDateString("de-DE", { day: "2-digit", month: "2-digit" }); }
  function dayClock(t) { var d = new Date(t * 1000); return nowS() - t > 72000 ? d.toLocaleDateString("de-DE", { day: "2-digit", month: "2-digit" }) + " " + clock(t) : clock(t); }
  function setHtml(el, html) { if (!el || el._h === html) return; el._h = html; el.innerHTML = html; }
  function slotOf(el) { return { set innerHTML(v) { setHtml(el, v); }, set className(v) { if (el && el.className !== v) el.className = v; }, set hidden(v) { if (el && el.hidden !== v) el.hidden = v; } }; }
  function slot(sel) { return slotOf($(sel)); }
  function chip(txt, cls) { return '<span class="chip ' + (cls || "") + '">' + esc(txt) + "</span>"; }
  function st() { return S.data && S.data.status; }
  function toast(msg, bad) {
    HOST.toast(msg, bad);
  }
  function errMsg(e) { return e && e.message ? e.message : "Unbekannter Fehler"; }

  // ---------------------------------------------------------------- the confirm sheet
  function sheet(o) {
    var layer = $("#layer"); if (!layer) return;
    layer.innerHTML = '<div class="veil" data-act="sheet-close"><div class="sheet" role="dialog" aria-modal="true" aria-labelledby="shT"><h2 id="shT">' + esc(o.title) + "</h2><div>" + (o.html || "") + "</div>" +
      (o.field ? '<div style="margin-top:12px"><input id="shF" type="' + (o.field.type || "text") + '" placeholder="' + esc(o.field.placeholder || "") + '" autocomplete="off" autocapitalize="off"></div>' : "") +
      '<div class="row"><button class="btn ghost" data-act="sheet-close">' + esc(o.cancel || "Abbrechen") + '</button>' + (o.ok ? '<button class="btn ' + (o.danger ? "bad" : "pri") + '" id="shOk" data-act="sheet-ok"' + (o.field ? " disabled" : "") + ">" + esc(o.ok) + "</button>" : "") + "</div></div></div>";
    var f = $("#shF"), ok = $("#shOk");
    if (f) { f.addEventListener("input", function () { ok.disabled = !(o.field.valid ? o.field.valid(f.value) : f.value.length > 0); }); f.focus(); } else if (ok) ok.focus(); else $(".sheet .btn").focus();
    S.sheet = o;
  }
  function closeSheet() { var l = $("#layer"); if (l) l.innerHTML = ""; S.sheet = null; }
  function dropSheet() { var o = S.sheet; closeSheet(); if (o && o.onNo) o.onNo(); }
  document.addEventListener("keydown", function (e) { if (e.key === "Escape" && S.sheet) dropSheet(); });

  // ---------------------------------------------------------------- views: skeletons are built once, only the slots change (so a text you are typing survives the refresh)
  var SKEL = {
    core: function () { return '<div class="core-wrap"><div class="core-stage" id="coreStage"><div class="hud" id="hud"></div></div><div class="core-side"><div id="banner"></div><div id="wait"></div><div id="fleet"></div><div class="card" id="lage"></div><div class="card" id="factsCard"></div><div class="card" id="pulseCard"></div><div id="week"></div></div></div>'; },
    tasks: function () {
      return '<div class="card"><h3>Auftrag an S.A.R.A.H.</h3><textarea id="taskText" maxlength="1000" placeholder="z. B. Prüfe, warum das Gerät kamera-hof Probleme macht …" aria-label="Auftrag"></textarea>' +
        '<div class="row sp" style="margin-top:10px"><button class="btn mic" id="mic" data-act="mic" aria-label="Diktieren" hidden><svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><rect x="9" y="3" width="6" height="11" rx="3"/><path d="M5 11a7 7 0 0 0 14 0M12 18v3"/></svg></button><button class="btn pri" data-act="send-task">Senden</button></div>' +
        '<div class="chips">' + CHIPS.map(function (c, i) { return '<button data-act="chip" data-i="' + i + '">' + esc(c.trim()) + (i === CHIPS.length - 1 ? " …" : "") + "</button>"; }).join("") + '</div></div><div class="card" id="taskList"></div>';
    },
    insight: function () { return '<div id="insBody"></div>'; },
    actions: function () { return '<div id="actTop"></div><div class="card" id="actLog"></div><div class="danger"><div class="lbl" style="color:var(--bad)">Not-Aus</div><p class="muted" style="margin:8px 0 12px">Hebt alle aktiven Eingriffe von S.A.R.A.H. auf und schaltet alle Fähigkeiten aus. Sie bleibt im Modus „Beobachten“.</p><button class="btn bad" data-act="noaus">Not-Aus …</button></div>'; },
    incidents: function () { return '<div class="row" style="margin-bottom:12px"><div class="seg"><button data-act="iseg" data-t="live">Aktuell</button><button data-act="iseg" data-t="done">Erledigt</button></div><span class="tiny" id="incTs"></span></div><div id="incBody"></div>'; },
    monitor: function () {
      return '<div class="mon-head">' +
        '<div class="seg">' + RANGES.map(function (r) { return '<button data-act="mon-range" data-r="' + r[0] + '">' + r[1] + "</button>"; }).join("") + "</div>" +
        '<input id="monQ" type="search" placeholder="Suchen (Signatur, Name, Anwendung, Grund …)" autocomplete="off" value="' + esc(MON.f.q || "") + '">' +
        '<div class="seg" id="appView" hidden><button data-act="app-view" data-v="dev">Je Gerät</button><button data-act="app-view" data-v="raw">Verbindungen</button></div>' +
        '<button class="btn sm ghost" id="monLive" data-act="mon-live">Live</button><a class="btn sm ghost" id="monCsv" href="#" download>CSV</a></div><div id="monChips"></div><div id="monBody"></div>';
    },
    protect: function () { return '<div class="row" style="margin-bottom:12px"><div class="seg" id="prSeg"><button data-act="pr-tab" data-t="zones">Zonen</button><button data-act="pr-tab" data-t="profile">Profile</button>' +
      '<button data-act="pr-tab" data-t="divert">Divert</button><button data-act="pr-tab" data-t="ids">Policies</button></div><span class="tiny" id="prTs"></span></div><div id="prBody"></div>'; },
    more: function () { return '<div id="moreBody"></div>'; }
  };
  var mounted = {};
  function mount(v) {
    if (S.mounted === v) return;
    unmountView();
    view().innerHTML = SKEL[v](); S.mounted = v;

    if (v === "core") mountCore();
    if (v === "tasks") { loadTasks(); var mic = $("#mic"); if (mic && (window.SpeechRecognition || window.webkitSpeechRecognition)) mic.hidden = false; }
    if (v === "more") { refreshPush(); loadAn(); }
    if (v === "incidents") loadIncidents();
    if (v === "protect") { updProtect(); loadProtect(); }
    view().classList.toggle("wide", v === "monitor");
    if (v === "monitor") {
      monLoad(false); if (MON.kind === "app") loadApps(); monSources(); api("GET", "/api/logs/rules").then(function (r) { monRules(r || {}); if (S.mounted === "monitor") updMonitor(); }).catch(function () { /* names are a help */ });
      var q = $("#monQ"), qt = null; q.addEventListener("input", function () { clearTimeout(qt); qt = setTimeout(function () { monSearch(q.value.trim()); }, 400); });
    }
    window.scrollTo(0, 0);
  }
  function unmountView() { clearTimeout(PR.timer); if (S.mounted === "core" && S.core) S.core.pause(true); if (S.rec) { try { S.rec.stop(); } catch (e) { /* not running */ } } }

  function mountCore() {
    if (!window.SarahCore) return;
    var stage = $("#coreStage"), hud = $("#hud");
    if (!S.canvas) { S.canvas = document.createElement("canvas"); stage.insertBefore(S.canvas, hud); S.core = new SarahCore(S.canvas, { state: "off" }); } else { stage.insertBefore(S.canvas, hud); S.core.fit(); }
    S.core.pause(!!UI.calm);
    if (window.ResizeObserver) { if (S.ro) S.ro.disconnect(); S.ro = new ResizeObserver(function () { if (S.core) S.core.fit(); }); S.ro.observe(stage); }
  }

  // ---------------------------------------------------------------- update: fills the slots
  function update() {
    var props = waiting().length;
    if (navigator.setAppBadge) { (props ? navigator.setAppBadge(props) : navigator.clearAppBadge()).catch(function () { /* not allowed */ }); }
    var u = { core: updCore, tasks: updTasks, insight: updInsight, actions: updActions, more: updMore, protect: updProtect }[S.mounted];
    if (u) u();
    HOST.changed();
  }
  function waiting() { var a = st() && st().act; return a && a.proposals ? a.proposals : []; }
  function lvlOf() { var s = st(); if (!s) return "calm"; return s.open_incident ? "alert" : (s.last && s.last.level) || s.level || "calm"; }

  function who(ip) { var n = st() && st().names && st().names[ip]; return n ? n + " (" + ip + ")" : ip; }
  function propTitle(p) {                                                    // plain text: it is escaped once, where it is shown
    if (p.type === "isolate") return who(p.ip) + " isolieren (24 h)";
    if (p.type === "rule_off") return "Regel „" + p.descr + "“ ausschalten";
    if (p.type === "dns") return "DNS: " + p.descr;
    if (p.type === "policy") return "Richtlinie für " + who(p.ip);
    if (p.type === "shaper") return "Traffic-Shaping einrichten (FQ-CoDel)";
    return String(p.descr || p.id);
  }
  function propWhy(p) {
    if (p.blocked_reason) return "Wartet: " + esc(p.blocked_reason);
    if (p.type === "dns") return (p.affected && p.affected.length ? "Betrifft " + esc(p.affected.slice(0, 3).map(who).join(", ")) + (p.affected.length > 3 ? " …" : "")
      : "Gerade fragt kein Gerät an der Firewall vorbei. Vorbeugend: Geräte mit fest eingetragenem DNS (z. B. 8.8.8.8) landen dann trotzdem bei deinem Resolver und seinen Sperrlisten.") +
      (p.note ? " " + esc(p.note) : "");
    if (p.type === "isolate") return "Vorfall mit Wert " + esc(p.score) + " · " + esc((p.sources || []).join(", "));
    if (p.type === "shaper") return "Latenz unter Last +" + esc(p.add_ms) + " ms · " + esc(p.down_bw) + " / " + esc(p.up_bw) + " Mbit/s";
    return esc(p.why || p.reason || p.text || "");
  }

  function updCore() {
    var s = st(), d = S.data;
    slot("#fleet").innerHTML = HOST.fleet(); slot("#week").innerHTML = weekCard(d);
    var banner = [];
    if (S.err) banner.push(['bad', "Keine Verbindung zu SC Manager. " + esc(S.err)]);
    else if (d && d.none) banner.push(["warn", NONE]);
    else if (d && d.stale) {
      if (d.kind === "pin") banner.push(["bad", "Das Zertifikat der Firewall hat sich geändert. Aus Sicherheitsgründen wird nichts gesendet.<br><button class=\"btn sm\" data-act=\"go\" data-v=\"more\">Prüfen</button>"]);
      else if (d.kind === "auth") banner.push(["bad", esc(d.error)]);
      else banner.push(["warn", esc(d.error || "Die Firewall ist nicht erreichbar.") + " Angezeigt wird der letzte Stand."]);
    }
    if (s) { (s.warnings || []).forEach(function (w) { banner.push(["warn", esc(w)]); }); if (s.fail) banner.push(["warn", "Letzte Analyse fehlgeschlagen: " + esc(s.fail.error)]); if (!s.enabled) banner.push(["warn", "S.A.R.A.H. ist ausgeschaltet (Einstellungen › S.A.R.A.H. in der Firewall)."]); }
    slot("#banner").innerHTML = banner.map(function (b) { return '<div class="banner ' + (b[0] === "bad" ? "bad" : "") + '" role="alert">' + b[1] + "</div>"; }).join("");
    if (!s) { slot("#lage").innerHTML = '<h3>Lage</h3><p class="muted">Warte auf die Firewall …</p>'; slot("#wait").innerHTML = ""; slot("#factsCard").hidden = true; slot("#pulseCard").hidden = true; setHud("off", "Aus", ""); return; }
    var last = s.last || {}, lv = lvlOf(), running = s.running || S.busy.analyze;
    var core = running ? "think" : (s.state || "calm");
    if (S.core) { S.core.setState(core); if (last.t && S.lastT && last.t !== S.lastT) S.core.pulse(); }
    var all = HOST.worst();                                       // [state of the core, word]: a firewall that needs you counts as much as what S.A.R.A.H. sees
    if (S.core && all && !running && core !== "act") S.core.setState(all[0] === "bad" || core === "alert" ? "alert" : core);
    setHud(running ? "think" : core === "act" ? "act" : all && lv !== "alert" ? (all[0] === "bad" ? "alert" : "watch") : core === "off" ? "off" : lv, running ? "Denkt" : core === "act" ? "Handelt" : all && lv !== "alert" ? all[1] : core === "off" ? "Aus" : LEVEL[lv][0], running ? "Analyse läuft" : "Analyse " + ago(last.t));
    S.lastT = last.t || S.lastT;
    var pfl = (last.pflege || []).length ? '<details class="item"><summary class="tiny">Pflege (' + last.pflege.length + ')</summary>' + last.pflege.map(function (f) { return '<div class="item"><b>' + esc(f.title) + "</b><div>" + esc(f.text) + "</div></div>"; }).join("") + "</details>" : "";
    var find = (last.findings || []).map(function (f) { return '<div class="item"><b>' + esc(f.title) + "</b><div>" + esc(f.text) + '</div><div class="tiny">' + esc(f.ref || "") + (f.src ? " · " + esc(f.src) : "") + "</div>" + (f.unbelegt ? '<div class="warnline">Zahlen, die nicht in den Daten stehen: ' + esc((f.unbelegt || []).join ? f.unbelegt.join(", ") : f.unbelegt) + "</div>" : "") + "</div>"; }).join("");
    slot("#lage").className = "card " + (lv === "alert" ? "bad" : lv === "watch" ? "warn" : "ok");
    slot("#lage").innerHTML = '<div class="row sp"><h3 style="margin:0">Lage · ' + esc(last.t ? clock(last.t) : "–") + "</h3>" + chip(LEVEL[lv][0], LEVEL[lv][1]) + "</div>" +
      '<p class="lage-text">' + esc(last.summary || (last.ok === false ? last.error : "Noch keine Analyse.")) + "</p>" + (last.level_note ? '<div class="tiny" style="margin-bottom:8px">' + esc(last.level_note) + "</div>" : "") +
      (last.summary_unbelegt ? '<div class="warnline">Zahlen in der Zusammenfassung, die nicht in den Daten stehen: ' + esc(last.summary_unbelegt.join(", ")) + "</div>" : "") +
      (find ? "<details><summary>Befunde (" + (last.findings || []).length + ")</summary>" + find + "</details>" : "") + pfl +
      '<div class="row sp" style="margin-top:10px"><span class="tiny">' + esc(last.model || "") + (last.ms ? " · " + Math.round(last.ms / 1000) + " s" : "") + (s.today ? " · " + esc(s.today.calls) + "/" + esc(s.today.cap) + " heute" : "") + '</span><button class="btn pri" data-act="analyze"' + (running ? " disabled" : "") + ">" + (running ? "Analysiere …" : "Jetzt analysieren") + "</button></div>";
    var w = waiting();
    slot("#wait").innerHTML = w.length ? '<div class="card warn"><h3>Wartet auf dich · ' + w.length + "</h3>" + w.map(function (p) {
      return '<div class="item prop"><b>' + esc(propTitle(p)) + '</b><div class="why">' + propWhy(p) + '</div><div class="row">' + (p.blocked_reason ? "" : '<button class="btn ok sm" data-act="prop-do" data-id="' + esc(p.id) + '">Ausführen …</button>') +
        '<button class="btn ghost sm" data-act="prop-no" data-id="' + esc(p.id) + '">Ablehnen</button></div></div>'; }).join("") + "</div>" : "";
    var facts = last.facts || [];
    slot("#factsCard").hidden = !facts.length;
    slot("#factsCard").innerHTML = "<h3>Fakten</h3><div class=\"facts\">" + facts.map(function (f) { return "<div><b>" + esc(f[0]) + "</b><span>" + esc(f[1]) + "</span></div>"; }).join("") + "</div>";
    var h = (s.history || []).slice(0, 12).reverse();
    slot("#pulseCard").hidden = !h.length;
    slot("#pulseCard").innerHTML = "<h3>Verlauf der letzten Analysen</h3><div class=\"pulse\">" + h.map(function (x, i) { return '<button class="' + (x.ok ? x.level === "alert" ? "alert" : x.level === "watch" ? "watch" : "" : "fail") + '" data-act="hist" data-i="' + i + '" aria-label="' + esc(clock(x.t) + " " + (LEVEL[x.level] ? LEVEL[x.level][0] : "Fehler")) + '"></button>'; }).join("") + "</div>";
    S.hist = h;
    if (lv === "alert" && !S.lastAlert && UI.vib && navigator.vibrate && document.visibilityState === "visible" && S.lastT) navigator.vibrate([200, 100, 200]);
    S.lastAlert = lv === "alert";
  }
  function setHud(cls, label, sub) { var h = $("#hud"); if (h) { h.className = "hud " + cls; h.innerHTML = "<b>" + esc(label) + "</b><small>" + esc(sub) + "</small>"; } }

  // ---------------------------------------------------------------- tasks
  function loadTasks() {
    return api("GET", "/api/tasks").then(function (j) { S.tasks = (j.result && j.result.tasks) || []; if (S.mounted === "tasks") updTasks(); scheduleTasks(); }).catch(function () { /* the next round tries again */ });
  }
  function scheduleTasks() {
    clearTimeout(S.tt); if (S.mounted !== "tasks") return;
    var busy = S.tasks.some(function (t) { return t.status === "queued" || t.status === "running"; });
    S.tt = setTimeout(loadTasks, busy ? 3000 : 20000);
  }
  function updTasks() {
    var el = $("#taskList"); if (!el) return; el = slotOf(el);
    el.innerHTML = "<h3>Deine Aufträge</h3>" + (S.tasks.length ? S.tasks.map(function (t) {
      var st2 = { queued: ["wartet", "vi"], running: ["läuft", "vi"], done: ["fertig", "ok"], error: ["Fehler", "bad"] }[t.status] || [t.status, ""];
      var acts = (t.actions || []).map(function (a) { return '<div class="row" style="margin:6px 0"><button class="btn ok sm" data-act="task-do" data-id="' + esc(a.id) + '" data-l="' + esc(a.label) + '"' + (a.blocked ? " disabled" : "") + ">" + esc(a.label) + "</button>" + (a.blocked ? '<span class="tiny">' + esc(a.blocked) + "</span>" : "") + "</div>"; }).join("");
      return '<div class="item"><div class="row sp"><span class="when">' + esc(dayClock(t.t)) + " · " + esc(t.who || "") + "</span>" + chip(st2[0], st2[1]) + '</div><div class="q">' + esc(t.text) + "</div>" +
        (t.answer ? '<div class="ans">' + esc(t.answer) + "</div>" : t.status === "queued" ? '<div class="tiny">Sie denkt darüber nach … das kann ein paar Minuten dauern.</div>' : "") +
        (t.error ? '<div class="warnline">' + esc(t.error) + "</div>" : "") + (t.unbelegt && t.unbelegt.length ? '<div class="warnline">Zahlen, die nicht in den Daten stehen: ' + esc(t.unbelegt.join(", ")) + "</div>" : "") + acts + "</div>";
    }).join("") : '<p class="muted">Noch keine Aufträge. Frag sie, was dich beschäftigt.</p>');
  }
  function sendTask() {
    var ta = $("#taskText"), text = ta.value.trim(); if (!text) { ta.focus(); return; }
    var b = $("[data-act=send-task]"); b.disabled = true;
    api("POST", "/api/task", { text: text }).then(function () { ta.value = ""; toast("Auftrag gesendet"); return loadTasks(); }).catch(function (e) { toast(errMsg(e), true); }).then(function () { b.disabled = false; });
  }
  function dictate() {
    var R = window.SpeechRecognition || window.webkitSpeechRecognition, mic = $("#mic"); if (!R) return;
    if (S.rec && mic.classList.contains("rec")) { S.rec.stop(); return; }
    var r = new R(); r.lang = "de-DE"; r.interimResults = false; r.maxAlternatives = 1; S.rec = r;
    r.onresult = function (e) { var t = e.results[0][0].transcript, ta = $("#taskText"); ta.value = (ta.value ? ta.value.replace(/\s*$/, " ") : "") + t; ta.focus(); };
    r.onerror = function (e) { toast(e.error === "not-allowed" ? "Mikrofon nicht erlaubt." : "Spracheingabe nicht möglich.", true); };
    r.onend = function () { mic.classList.remove("rec"); };
    mic.classList.add("rec"); try { r.start(); } catch (e) { mic.classList.remove("rec"); }
  }

  // ---------------------------------------------------------------- insight
  function updInsight() {

    var el = $("#insBody"); if (!el) return; el = slotOf(el);
    if (S.insightTab === "imp") {
      var imp = (st() && st().improve) || [];
      el.innerHTML = imp.length ? imp.map(function (x, i) {
        return '<div class="card ' + (x.prio === "hoch" ? "bad" : x.prio === "mittel" ? "warn" : "") + '"><div class="row sp"><b>' + esc(x.title) + "</b>" + chip(x.prio || "", x.prio === "hoch" ? "bad" : x.prio === "mittel" ? "warn" : "") + "</div><p class=\"muted\" style=\"margin-top:8px\">" + esc(x.text) + "</p>" +
          ((x.ex || []).length ? '<details><summary>Beispiele</summary>' + x.ex.map(function (e) { return '<div class="tiny">' + esc(e) + "</div>"; }).join("") + "</details>" : "") +
          (TASKS_ON ? '<div class="row" style="margin-top:8px"><button class="btn sm" data-act="imp-ask" data-i="' + i + '">Als Auftrag fragen</button></div>' : '') + '</div>'; }).join("") : '<div class="card ok"><p class="muted">Nichts zu verbessern. Das ist gut.</p></div>';
      return;
    }
    var inv = S.data && S.data.inv || { items: [] };
    var head = '<div class="card"><h3>Gerät untersuchen</h3><div class="row" style="flex-wrap:nowrap"><input id="invIp" type="text" inputmode="decimal" placeholder="IP-Adresse, z. B. 192.168.1.90" autocomplete="off" aria-label="IP-Adresse"><button class="btn pri" data-act="inv-now">Los</button></div>' +
      (inv.running ? '<p class="tiny" style="margin-top:8px">' + chip("läuft", "vi") + " " + esc(who(inv.running.ip)) + " · " + esc(inv.running.anlass) + "</p>" : "") +
      ((inv.queue || []).length ? '<p class="tiny">' + chip("wartet", "") + " " + esc(inv.queue.map(function (q) { return who(q.ip); }).join(", ")) + "</p>" : "") +
      '<p class="tiny" style="margin-top:8px">' + esc(inv.today || 0) + " von " + esc(inv.max_day || 6) + " Untersuchungen heute" + (inv.next ? " · als Nächstes: " + esc(inv.next) : "") + "</p></div>";
    var keep = $("#invIp") ? $("#invIp").value : "";
    el.innerHTML = head + (inv.items && inv.items.length ? inv.items.slice(0, 10).map(invItem).join("") : '<div class="card"><p class="muted">Noch keine Untersuchung. Sie startet von selbst bei einem belegten Anlass.</p></div>');
    if ($("#invIp")) $("#invIp").value = keep;
  }
  var VERD = { harmlos: ["Harmlos", "ok"], unklar: ["Unklar", ""], verdaechtig: ["Verdächtig", "warn"], gefaehrlich: ["Gefährlich", "bad"] };
  var TNAME = { profil: "Verhaltensprofil", dns: "DNS-Anfragen", vorfaelle: "Vorfälle", suricata: "Suricata", umgehung: "DNS-Umgehung", weg: "Weg nach außen", menge: "Datenmengen" };
  var ANAME = { beobachten: "Beobachten", isolieren: "Isolieren", richtlinie: "Richtlinie durchsetzen", dns_haerten: "DNS härten", pruefen: "Selbst prüfen", nichts: "Nichts tun" };
  function invItem(it) {
    var v = VERD[it.urteil] || ["Fehler", "bad"];
    var h = '<div class="card ' + (v[1] === "bad" ? "bad" : v[1] === "warn" ? "warn" : "") + '"><div class="row sp"><b>' + esc(it.name || it.ip) + "</b>" + chip(it.ok ? v[0] : "Fehler", it.ok ? v[1] : "bad") + '</div><div class="tiny">' + esc(dayClock(it.t)) + " · " + esc(it.anlass) + "</div>";
    if (!it.ok) return h + '<div class="warnline">' + esc(it.error) + "</div></div>";
    h += '<p class="ans">' + esc(it.begruendung) + "</p>" + (it.unbelegt && it.unbelegt.length ? '<div class="warnline">Zahlen, die nicht in den Belegen stehen: ' + esc(it.unbelegt.join(", ")) + "</div>" : "");
    h += "<details><summary>Was sie sich angesehen hat</summary>" + (it.tools || []).map(function (t) { return '<div class="tiny"><b>' + esc(TNAME[t.name] || t.name) + "</b> " + esc(t.warum) + "</div>"; }).join("") + (it.belege || []).map(function (b) { return '<div class="tiny">· ' + esc(b) + "</div>"; }).join("") + "</details>";
    if ((it.plan || []).length) h += '<div class="plan">' + it.plan.map(function (p) {
      var tag = { vorschlag: ["Vorschlag", "warn"], empfehlung: ["Empfehlung", "cy"], verworfen: ["Verworfen", ""], info: ["Notiz", ""] }[p.status] || ["", ""];
      return "<div>" + chip(tag[0], tag[1]) + " <b>" + esc(ANAME[p.aktion] || p.aktion) + "</b> " + esc(p.warum) + (p.hinweis ? '<div class="tiny">' + esc(p.hinweis) + "</div>" : "") +
        (p.link && p.status === "vorschlag" ? '<div class="row" style="margin-top:6px"><button class="btn ok sm" data-act="inv-do" data-id="' + esc(p.link) + '" data-l="' + esc(ANAME[p.aktion] || p.aktion) + '">Ausführen …</button></div>' : "") + "</div>"; }).join("") + "</div>";
    return h + "</div>";
  }

  // ---------------------------------------------------------------- actions
  function updActions() {
    var s = st(); if (!s) return;
    var c = s.config || {};
    slot("#actTop").innerHTML = '<div class="card"><div class="row sp"><h3 style="margin:0">Autonomie</h3>' + chip(MODES[c.mode] || c.mode, c.mode === "auto" ? "warn" : "cy") + "</div><div class=\"facts\" style=\"margin-top:8px\">" +
      CAPS.map(function (k) { var v = c[k[0]]; return "<div><b style=\"grid-column:1\">" + esc(k[1]) + "</b><span>" + esc(CAPV[v] || v || "aus") + "</span></div>"; }).join("") + '</div><p class="tiny" style="margin-top:8px">Geändert wird das in der Firewall (Einstellungen › S.A.R.A.H.), nicht hier.</p></div>';
    var log = ((s.act && s.act.actions) || []).slice().sort(function (a, b) { return b.id - a.id; }).slice(0, 40);
    slot("#actLog").innerHTML = "<h3>Was sie getan hat</h3>" + (log.length ? log.map(function (e) {
      var probation = e.probation_until && !e.final && nowS() < e.probation_until;
      var res = e.result === "failed" ? chip("fehlgeschlagen", "bad") : e.result === "refused" ? chip("abgelehnt", "warn") : "";
      return '<div class="item"><div class="row sp"><span class="when">' + esc(dayClock(e.t)) + " · " + esc(e.who || "") + "</span><span>" + res + (e.final ? chip("dauerhaft", "ok") : probation ? chip("auf Probe bis " + new Date(e.probation_until * 1000).toLocaleDateString("de-DE", { day: "2-digit", month: "2-digit" }), "warn") : "") +
        '</span></div><div class="q">' + esc(ACT[e.type] || e.type) + "</div><div class=\"muted\">" + esc(e.descr || e.text || (e.ip ? who(e.ip) : "")) + (e.error ? " · " + esc(e.error) : "") + "</div>" +
        (e.active ? '<div class="row" style="margin-top:8px"><button class="btn sm ' + (probation ? "bad" : "") + '" data-act="release" data-id="' + esc(e.id) + '" data-l="' + esc((ACT[e.type] || e.type) + ": " + (e.descr || e.ip || "")) + '">' + (probation ? "Veto" : "Rückgängig") + "</button>" + (e.left ? '<span class="tiny">noch ' + Math.round(e.left / 60) + " min</span>" : "") + "</div>" : "") + "</div>";
    }).join("") : '<p class="muted">Noch nichts. Sie handelt nur, wenn du es erlaubt hast.</p>');
  }

  // ---------------------------------------------------------------- more: connection, notifications, app
  function pushSupported() { return "serviceWorker" in navigator && "PushManager" in window && "Notification" in window && window.isSecureContext; }
  function refreshPush() {
    if (!pushSupported()) { S.push = { supported: false, secure: window.isSecureContext }; if (S.mounted === "more") updMore(); return; }
    navigator.serviceWorker.getRegistration().then(function (reg) { return reg ? reg.pushManager.getSubscription() : null; }).then(function (sub) {
      S.push = { supported: true, on: !!sub, perm: Notification.permission, endpoint: sub && sub.endpoint }; if (S.mounted === "more") updMore();
    }).catch(function () { S.push = { supported: true, on: false, perm: Notification.permission }; if (S.mounted === "more") updMore(); });
  }
  function u8(b64) { var p = "=".repeat((4 - b64.length % 4) % 4), s = atob((b64 + p).replace(/-/g, "+").replace(/_/g, "/")), a = new Uint8Array(s.length); for (var i = 0; i < s.length; i++) a[i] = s.charCodeAt(i); return a; }
  function pushOn() {
    return Notification.requestPermission().then(function (perm) {
      if (perm !== "granted") throw new ApiError("Benachrichtigungen sind für diese Seite blockiert. Erlaube sie in den Browser-Einstellungen.");
      return navigator.serviceWorker.ready;
    }).then(function (reg) {
      var opts = { userVisibleOnly: true, applicationServerKey: u8(S.data.push.key) };
      return reg.pushManager.getSubscription().then(function (old) { return old ? old.unsubscribe() : true; }).then(function () { return reg.pushManager.subscribe(opts); });
    }).then(function (sub) { return api("POST", "/api/push/subscribe", { subscription: sub.toJSON() }); });
  }
  function pushOff() {
    return navigator.serviceWorker.getRegistration().then(function (reg) { return reg ? reg.pushManager.getSubscription() : null; }).then(function (sub) {
      if (!sub) return null; var ep = sub.endpoint; return sub.unsubscribe().then(function () { return api("POST", "/api/push/unsubscribe", { endpoint: ep }); });
    });
  }
  function savePrefs(p) { return api("POST", "/api/prefs", p).then(function (j) { if (S.data) S.data.prefs = j; update(); }).catch(function (e) { toast(errMsg(e), true); update(); }); }
  function weekCard(d) {
    var wk = d && d.status && d.status.week;                    /* os-scdeck 2.0.31 and later, only while switched on there; high up, because its push message opens this page */
    if (wk && Array.isArray(wk.lines)) return '<div class="card" data-week><h3>Wochenbericht</h3><p class="tiny">' + esc((wk.from ? dayOf(wk.from) + " bis " : "") + dayOf(wk.t)) + "</p>" +
      wk.lines.filter(Array.isArray).map(function (l) { return '<div class="set"><span>' + esc(l[0]) + "<small>" + esc(l[1]) + "</small></span></div>"; }).join("") + "</div>";
    return "";
  }
  function updMore() {
    var el = $("#moreBody"); if (!el || !S.data) { if (el) el.innerHTML = '<div class="card"><p class="muted">Lade …</p></div>'; return; }
    if (el.contains(document.activeElement) && /^(INPUT|SELECT)$/.test(document.activeElement.tagName) && document.activeElement.type !== "checkbox") return;   // do not pull a field out from under your finger
    var d = S.data, p = d.prefs, pn = d.pin, ps = S.push, h = d.health || {};
    var conn = (h.ok === false || d.stale) ? chip("offline", "bad") : chip("verbunden", "ok");
    var want = function (k) { return S.part === k; };
    var html = "";
    if (want("link") && d.none) html += '<div class="card"><h3>Verbindung zur Firewall</h3><p>' + NONE + "</p></div>";
    else if (want("link")) html += '<div class="card ' + (d.kind === "pin" ? "bad" : "") + '"><h3>Verbindung zur Firewall</h3><div class="row sp"><b class="mono">' + esc(d.host) + "</b>" + conn + "</div>" +
      (d.error ? '<p class="warnline" style="margin-top:8px">' + esc(d.error) + "</p>" : "") + '<p class="tiny" style="margin-top:8px">Letzter Kontakt ' + esc(ago(h.ok_t)) + (d.verify === "line" ? " · Über die Verbindung, die die Firewall selbst hält" : " · Prüfung: ") + (d.verify === "line" ? "" : d.verify === "system" ? "Zertifikat der Zertifizierungsstelle" : "Fingerabdruck (selbst signiert)") + "</p>" +
      (pn ? '<pre class="fp">SHA-256 ' + esc(pn.fp) + "</pre><div class=\"tiny\">gemerkt seit " + esc(dayClock(pn.since)) + "</div>" : "") +
      (d.verify === "pin" ? '<div class="row" style="margin-top:10px"><button class="btn sm' + (d.kind === "pin" ? " bad" : "") + '" data-act="pin-trust">Zertifikat erneut bestätigen …</button></div>' : "") + "</div>";
    var pushHtml;
    if (!ps.supported) pushHtml = '<p class="warnline">' + (ps.secure === false ? "Push braucht eine sichere Verbindung (https). Öffne die App über deine https-Adresse." : "Dieser Browser kann keine Push-Meldungen empfangen. Auf iPhone/iPad: erst „Zum Home-Bildschirm“ hinzufügen.") + "</p>";
    else pushHtml = '<div class="row sp"><span>Auf diesem Gerät: ' + (ps.on ? chip("an", "ok") : chip("aus", "")) + '</span><span class="row">' + (ps.on ? '<button class="btn sm" data-act="push-test">Test</button><button class="btn sm ghost" data-act="push-off">Ausschalten</button>' : '<button class="btn sm pri" data-act="push-on">Einschalten</button>') + "</span></div>" +
      (ps.perm === "denied" ? '<p class="warnline">Im Browser blockiert. Erlaube Benachrichtigungen für diese Seite.</p>' : "") + '<p class="tiny" style="margin-top:6px">' + esc(d.push.devices) + " Gerät(e) angemeldet" + (d.push.ntfy ? " · ntfy aktiv" : "") + "</p>";
    if (want("note")) html += '<div class="card"><h3>Benachrichtigungen</h3>' + pushHtml + '<p class="tiny" style="margin:10px 0 4px">Ein ruhiger Scan meldet sich nie.</p>' +
      '<div class="set"><span>Mindeststufe für einen Scan</span><div class="seg"><button data-act="lvl" data-l="watch" class="' + (p.level === "watch" ? "on" : "") + '">Beobachten</button><button data-act="lvl" data-l="alert" class="' + (p.level === "alert" ? "on" : "") + '">Alarm</button></div></div>' +
      EVENTS.map(function (e) { return '<div class="set"><span>' + esc(e[1]) + "<small>" + esc(e[2]) + '</small></span><label class="sw"><input type="checkbox" data-pref="' + e[0] + '"' + (p.events[e[0]] ? " checked" : "") + ' aria-label="' + esc(e[1]) + '"><i></i></label></div>'; }).join("") +
      '<div class="set"><span>Ruhezeiten<small>Nur ein Alarm kommt durch, der Rest als eine Sammelmeldung</small></span><label class="sw"><input type="checkbox" data-pref="quiet" ' + (p.quiet.on ? "checked" : "") + ' aria-label="Ruhezeiten"><i></i></label></div>' +
      (p.quiet.on ? '<div class="row" style="margin-top:8px"><input type="time" data-q="from" value="' + esc(p.quiet.from) + '" style="width:auto" aria-label="von"><span class="muted">bis</span><input type="time" data-q="to" value="' + esc(p.quiet.to) + '" style="width:auto" aria-label="bis"></div>' : "") + "</div>";
    if (want("app")) html += HOST.looks() + '<div class="card"><h3>App</h3>' + (S.installEvt ? '<div class="set"><span>Auf dem Startbildschirm</span><button class="btn sm pri" data-act="install">Installieren</button></div>' : "") +
      '<div class="set"><span>Animation anhalten<small>Spart Akku</small></span><label class="sw"><input type="checkbox" data-ui="calm"' + (UI.calm ? " checked" : "") + ' aria-label="Animation anhalten"><i></i></label></div>' +
      '<div class="set"><span>Vibrieren bei Alarm<small>Wenn die App offen ist</small></span><label class="sw"><input type="checkbox" data-ui="vib"' + (UI.vib ? " checked" : "") + ' aria-label="Vibrieren bei Alarm"><i></i></label></div>' +
      '<div class="set"><span class="tiny">SC Manager ' + esc(d.version) + '</span><button class="btn sm ghost" data-act="logout">Abmelden</button></div></div>';
    if (want("link")) html += anCard();
    setHtml(el, html);
  }

  // ---------------------------------------------------------------- refresh loop
  function refresh() {
    return api("GET", "/api/state").then(function (j) {
      if (S.fw && j.fw !== S.fw) { S.fw = ""; keepFw(); }      /* it is not connected any more */
      S.data = j; S.err = null; S.cached = false; S.skew = j.now - Date.now() / 1000;
      try { localStorage.setItem("sarah.last", JSON.stringify({ t: j.now, data: j })); } catch (e) { /* too large or private mode */ }
      var s = j.status; if (S.busy.analyze && s && !s.running && s.last && s.last.t > S.analyzeFrom) { S.busy.analyze = false; toast("Analyse fertig: " + (LEVEL[s.last.level] ? LEVEL[s.last.level][0] : "")); }
      update();
    }).catch(function (e) { if (e.kind === "login") return; S.err = errMsg(e); update(); });
  }
  function keepFw() { try { localStorage.setItem("sarah.fw", S.fw); } catch (e) { /* private mode */ } }
  /* another firewall: nothing of the one before may stay on the page */
  function choose(id) {
    if (id === (S.data && S.data.fw)) return;
    S.fw = id; keepFw(); S.data = null; S.tasks = []; S.busy = {}; INC.d = null; INC.open = null; APPV.d = null; APPV.open = null; APPV.det = null; PR.d = null; PR.err = null; PR.msg = {}; closeSheet();
    if (S.mounted === "incidents") loadIncidents(); if (S.mounted === "protect") loadProtect();
    update(); tick();
  }
  function tick() {
    clearTimeout(S.timer);
    if (!document.hidden) refresh();
    S.timer = setTimeout(tick, S.fastUntil > Date.now() ? 2000 : S.mounted !== "core" ? 20000 : 6000);
  }
  function stopTimers() { clearTimeout(S.timer); clearTimeout(S.tt); }
  document.addEventListener("visibilitychange", function () { if (S.me && !document.hidden) { tick(); if (S.mounted === "tasks") loadTasks(); } });

  // ---------------------------------------------------------------- clicks
  /* ---- Vorfälle: the same incidents and the same work on them as on the DECK page of the firewall */
  var SRCN = { radar: "Radar", suricata: "Suricata", dns: "DNS", lernmodus: "Lernmodus", fernzugriff: "Fernzugriff", tls: "TLS", beacon: "Beaconing", l7: "Anwendungen", dnstunnel: "DNS-Tunnel",
    intel: "Threat-Intel", zenarmor: "Zenarmor", lan: "LAN-Wächter", virus: "Virenprüfung" };
  var CASEN = [["new", "Neu"], ["progress", "In Bearbeitung"], ["done", "Erledigt"], ["false", "Fehlalarm"]];
  var INC = { d: null, tab: "live", open: null, t: 0, timer: null };
  function loadIncidents() {
    return api("GET", "/api/incidents").then(function (j) { INC.d = j.result || {}; INC.t = nowS(); if (S.mounted === "incidents") updIncidents(); })
      .catch(function (e) { slot("#incBody").innerHTML = '<div class="card bad"><h3>Vorfälle nicht abrufbar</h3><p>' + esc(errMsg(e)) + "</p></div>"; })
      .then(function () { clearTimeout(INC.timer); if (S.mounted === "incidents") INC.timer = setTimeout(loadIncidents, 60000); });
  }
  function incState(i) { return i.state === "open" ? ["Offen", "bad"] : i.state === "done" ? ["Erledigt", "ok"] : ["Beobachten", "warn"]; }
  function updIncidents() {
    $$("[data-act=iseg]").forEach(function (b) { b.classList.toggle("on", b.dataset.t === INC.tab); });
    var d = INC.d || {}, L = (d.incidents || []).filter(function (i) { return INC.tab === "done" ? i.state === "done" : i.state !== "done"; }), k = d.kpi || {};
    slot("#incTs").innerHTML = INC.t ? " Stand " + clock(INC.t) : "";
    if (!L.length) { slot("#incBody").innerHTML = '<div class="card ok"><h3>' + (INC.tab === "done" ? "Nichts erledigt" : "Keine Vorfälle") + "</h3><p>" + (INC.tab === "done" ? "In den letzten 24 Stunden wurde kein Vorfall erledigt." : "In den letzten 24 Stunden fällt kein Gerät in mehreren Quellen zugleich auf.") + "</p></div>"; return; }
    var head = INC.tab === "live" ? '<div class="facts" style="margin-bottom:12px"><div><b>Offen</b><span>' + (k.open || 0) + "</span></div><div><b>Beobachtet</b><span>" + (k.watch || 0) + "</span></div><div><b>Höchster Wert</b><span>" + (k.max || 0) + "/100</span></div></div>" : "";
    slot("#incBody").innerHTML = head + L.map(function (i) {
      var s = incState(i), c = i.case || {}, open = INC.open === i.id;
      var h = '<div class="card ' + s[1] + '" data-inc="' + esc(i.id) + '"><div class="row" data-act="inc-open" data-id="' + esc(i.id) + '" style="cursor:pointer"><b style="font-size:20px;min-width:52px">' + i.score + '</b><div style="flex:1"><b>' + esc(who(i.ip)) + '</b><div class="tiny">seit ' + dayClock(i.start) + " · " + i.signals.length + (i.more ? "+" : "") + " Indizien</div></div>" + chip(s[0], s[1]) + "</div>" +
        '<div style="margin-top:8px">' + i.sources.map(function (x) { return chip(SRCN[x] || x, "cy"); }).join(" ") + (c.status && c.status !== "new" ? " " + chip((CASEN.filter(function (z) { return z[0] === c.status; })[0] || [0, c.status])[1], "vi") : "") + "</div>";
      h += incPlan(i);                                        /* 1.08: the next steps, each with its button - always visible */
      if (open) {
        var ld = i.signals.filter(function (x) { return x.lead; })[0];
        if (ld) h += '<h3 style="margin-top:14px">Ausschlaggebend</h3><div class="item"><span class="tiny">' + clock(ld.t) + " · " + esc(SRCN[ld.src] || ld.src) + "</span><b>" + esc(ld.title) + '</b><div class="tiny">' + esc(ld.detail || "") + "</div></div>";
        h += '<h3 style="margin-top:14px">Zeitverlauf</h3>' + i.signals.slice().sort(function (a, b) { return a.t - b.t; }).map(function (x) { return '<div class="item"><span class="tiny">' + clock(x.t) + " · " + esc(SRCN[x.src] || x.src) + "</span><b>" + esc(x.title) + '</b><div class="tiny">' + esc(x.detail || "") + "</div></div>"; }).join("") +
          "<h3>Warum dieser Wert?</h3>" + i.contrib.map(function (x) { return '<div class="row tiny"><span style="flex:1">' + esc(SRCN[x.src] || x.src) + "</span><b>+" + x.pts + "</b></div>"; }).join("") + (i.ctx ? '<div class="row tiny"><span style="flex:1">Neues Gerät</span><b>+' + i.ctx + "</b></div>" : "") +
          '<h3>Bearbeitung</h3><div class="seg" style="flex-wrap:wrap">' + CASEN.map(function (z) { return '<button data-act="inc-case" data-ip="' + esc(i.ip) + '" data-st="' + z[0] + '" data-until="' + i.ack_until + '" class="' + ((c.status || "new") === z[0] ? "on" : "") + '">' + z[1] + "</button>"; }).join("") + "</div>" +
          (c.by ? '<div class="tiny" style="margin-top:6px">zuletzt: ' + esc(c.by === "du" ? "Du" : c.by) + " · " + ago(c.at) + "</div>" : "") +
          (c.status === "false" ? '<p class="tiny">Als Fehlalarm markiert: die beteiligten Quellen zählen bei diesem Gerät künftig weniger.</p>' : "") +
          "<h3>S.A.R.A.H.</h3>" + incSarah(i) +
          "<h3>Notizen</h3>" + (c.notes || []).map(function (n) { return '<div class="item"><span class="tiny">' + dayClock(n.t) + " · " + esc(n.who === "du" ? "Du" : n.who) + "</span><div>" + esc(n.text) + "</div></div>"; }).join("") +
          '<textarea id="incNote" maxlength="1000" rows="2" placeholder="Notiz zum Vorfall …"></textarea><div class="row" style="margin-top:8px"><button class="btn sm" data-act="inc-note" data-ip="' + esc(i.ip) + '">Notiz speichern</button></div>';
      }
      return h + "</div>";
    }).join("");
  }
  function incPlan(i) {
    var P = i.plan || [];
    if (!P.length || i.state === "done") return "";
    return '<div class="plan" style="margin-top:12px"><div class="tiny"><b>' + (i.state === "watch" && (i.hard || []).length ? "Nächste Schritte" : (i.hard || []).length ? "Plan: harte Belege" : "Plan: keine harten Belege") + "</b>" +
      ((i.hard || []).length ? "" : " · Gefahr nicht belegt: prüfen und einordnen") + "</div>" + P.map(function (s) {
        var b = s.kind === "do" ? '<button class="btn sm ' + (s.level === "hot" ? "bad" : "") + '" data-act="inv-do" data-id="' + esc(s.id) + '" data-l="' + esc(s.text) + '">Ausführen</button>' :
          s.kind === "normal" ? '<button class="btn sm" data-act="inc-norm" data-ip="' + esc(i.ip) + '" data-name="' + esc(s.name) + '">Ist normal</button>' :
          s.kind === "case" ? '<button class="btn sm" data-act="inc-case" data-ip="' + esc(i.ip) + '" data-st="' + esc(s.st) + '" data-until="' + i.ack_until + '">' + (s.st === "false" ? "Fehlalarm" : "Beobachten") + "</button>" :
          s.kind === "handover" ? '<button class="btn sm" data-act="inc-hand" data-ip="' + esc(i.ip) + '">Untersuchen</button>' : "";
        return '<div class="item row" style="gap:10px"><div style="flex:1" class="' + (s.kind === "check" ? "tiny" : "") + '">' + esc(s.text) + "</div>" + b + "</div>"; }).join("") + "</div>";
  }
  function incSarah(i) {
    var s = (i.case || {}).sarah || {};
    if (s.pending) return '<p class="muted">Untersucht gerade …</p>';
    if (s.item) {
      var it = s.item;
      return "<p><b>" + esc(it.urteil || "") + "</b> " + esc(it.begruendung || "") + "</p>" + (it.plan || []).map(function (p) {
        return '<div class="item"><b>' + esc(p.aktion) + '</b><div class="tiny">' + esc(p.warum || "") + "</div>" + (p.status === "vorschlag" && p.link ? '<button class="btn ok sm" data-act="inv-do" data-id="' + esc(p.link) + '" data-l="' + esc(p.aktion) + '">Ausführen …</button>' : "") + "</div>"; }).join("");
    }
    return '<p class="muted">Sie untersucht das Gerät mit diesem Vorfall als Anlass (nur lesend) und schlägt vor, was zu tun ist. Ausgeführt wird nur, was du bestätigst.</p><button class="btn sm" data-act="inc-hand" data-ip="' + esc(i.ip) + '">An S.A.R.A.H. übergeben</button>';
  }
  /* ---- Analyzer: the firewall's logs arrive here (os-scdeck 0.60+, DECK › Einstellungen › Analyzer) */
  function loadAn() { api("GET", "/api/analyzer").then(function (j) { S.an = j; if (S.mounted === "more") updMore(); }).catch(function () { /* shown as missing */ }); }
  function anCard() {
    var a = S.an; if (!a) return "";
    if (a.off) return '<div class="card"><h3>Protokolle der Firewall</h3><p class="tiny">Aus (ANALYZER_PORT=0).</p></div>';
    var c = a.counters || {}, e = (a.tables || {}).eve || {}, sy = (a.tables || {}).sys || {}, px = a.proxy || {}, gb = function (b) { return (b / 1073741824).toFixed(b > 1073741824 ? 1 : 2) + " GB"; };
    var live = c.last && nowS() - c.last < 300;
    return '<div class="card' + (c.refused && !c.received ? " warn" : "") + '"><h3>Protokolle der Firewall</h3><div class="row sp"><b class="mono">Port ' + esc(a.port) + " · " + (a.tls ? "TLS" : "TCP") + "</b>" + (live ? chip("empfängt", "ok") : chip(c.received ? "ruhig" : "wartet", c.received ? "" : "warn")) + "</div>" +
      '<div class="facts" style="margin-top:10px"><div><b>Suricata (IPS)</b><span>' + ((e.rows || 0) - (px.rows || 0)).toLocaleString("de-DE") + '</span></div><div><b>Proxy, nDPI</b><span>' + (px.last ? (px.rows || 0).toLocaleString("de-DE") + " · " + esc(ago(px.last)) : "kommt nicht an") + '</span></div><div><b>System</b><span>' + (sy.rows || 0).toLocaleString("de-DE") + '</span></div><div><b>Speicher</b><span>' + gb(a.bytes || 0) + " / " + esc(a.max_gb) + ' GB</span></div><div><b>Aufbewahrung</b><span>' + esc(a.days) + " Tage</span></div></div>" +
      '<p class="tiny" style="margin-top:8px">Empfangen ' + (c.received || 0) + " · geschrieben " + (c.written || 0) + " · verworfen " + ((c.dropped_queue || 0) + (c.dropped_long || 0)) + " · unlesbar " + (c.bad || 0) + " · abgewiesen " + (c.refused || 0) + " · zuletzt " + esc(c.last ? ago(c.last) : "nie") + "</p>" +
      '<p class="tiny">Erlaubte Absender: ' + esc((a.allow || []).join(", ") || "keiner") + "</p>" +
      (S.data && S.data.runner ? '<p class="tiny">Modell-Fragen von S.A.R.A.H. (über diesen Container): ' + S.data.runner.analyses + " Analysen, " + S.data.runner.investigations + " Untersuchungen" +
        (S.data.runner.busy ? " · gerade: " + (S.data.runner.busy.kind === "analyze" ? "Lage-Analyse" : "Untersuchung") : "") + (S.data.runner.why === "cloud" ? " · Cloud-Modell: fragt die Firewall selbst" : "") +
        (S.data.runner.error ? '</p><p class="warnline">' + esc(S.data.runner.error) : "") + "</p>" : "") +
      (a.feed ? '<p class="tiny">Lieferung an die Firewall: ' + (a.feed.last ? "zuletzt " + esc(ago(a.feed.last)) + " · " + a.feed.delivered + " Lieferungen, " + a.feed.records + " Datensätze" : "noch keine") +
        (a.feed.failed ? " · " + a.feed.failed + " fehlgeschlagen" : "") + (a.feed.error ? '</p><p class="warnline">' + esc(a.feed.error) : "") + "</p>" : "") +
      (a.cert ? '<details><summary>Zertifikat für die Firewall (SC Deck › S.A.R.A.H. › Modell und Zugang › Protokolle an den SC Manager)</summary><pre class="fp">' + esc(a.cert) + '</pre><div class="tiny">SHA-256 ' + esc(a.cert_sha256) + "</div></details>" : "") + "</div>";
  }
  /* ---- Monitor: the firewall's logs in the Analyzer.
     Four log types, time range, text search, field filters (a value in the table is a filter with one tap, "!" excludes), overview with
     the course over time and top lists, detail of an entry, CSV with the same filters. Everything is filtered on the server. */
  var LCOLS = {
    threat: [["t", "Zeit"], ["sev", "Schwere"], ["action", "Aktion"], ["src", "Quelle"], ["dst", "Ziel"], ["dport", "Port"], ["sig", "Signatur"]],
    app: [["t", "Zeit"], ["type", "Quelle"], ["action", "Aktion"], ["src", "Gerät"], ["host", "Name / Anwendung"], ["dst", "Ziel"], ["dport", "Port"], ["rid", "Regel"], ["reason", "Grund"]],
    traffic: [["t", "Zeit"], ["action", "Aktion"], ["dir", "Richtung"], ["iface", "Schnittstelle"], ["proto", "Protokoll"], ["src", "Quelle"], ["dst", "Ziel"], ["dport", "Port"], ["rid", "Regel"]],
    system: [["t", "Zeit"], ["program", "Programm"], ["msg", "Meldung"]]
  };
  var LF = { src: "Quelle", dst: "Ziel", port: "Port", action: "Aktion", sev: "Schwere", proto: "Protokoll", iface: "Schnittstelle", host: "Name", rid: "Regel", program: "Programm", sig: "Signatur", type: "Art", dir: "Richtung", version: "TLS", app: "Anwendung", reason: "Grund", cat: "Kategorie", url: "Pfad", agent: "Programm", ja4: "Fingerabdruck", sid: "Signatur-Nr.", sport: "Quellport", fw: "Firewall", dport: "Zielport", len: "Länge", id: "Nr.", t: "Zeit", msg: "Meldung", q: "Text" };
  var LTYPE = { proxy: "Proxy", ndpi: "nDPI", web: "Web-Anfrage", virus: "Virenprüfung", tls: "Suricata TLS", http: "Suricata HTTP", alert: "Suricata", drop: "Suricata" };
  var LACT = { pass: "erlaubt", block: "gesperrt", failed: "gescheitert", blocked: "gesperrt", allowed: "erlaubt" };                /* the proxy's and nDPI's own words (proxylog.py) */
  /* the built-in rules by their English names (Vale 23.12.2026); the proxy writes the bare verdict when no policy decided */
  var LBUILTIN = { "default": "interzone-/intrazone-default", allow: "intrazone-default", intra: "intrazone-default", deny: "widersprüchliche Angaben, sicher gesperrt", reject: "sicher gesperrt", error: "Richtlinie nicht bestimmbar, sicher gesperrt", "native": "OPNsense entscheidet" };
  /* several firewalls may send their logs: which ones, and a rule is known by its firewall (its number may be another rule elsewhere) */
  function monSources() { api("GET", "/api/logs/sources").then(function (r) { MON.src = ((r && r.sources) || []).map(function (x) { return { id: String(x.id), name: String(x.name || x.id), last: x.last }; }); MON.fw = MON.fw.filter(fwName); if (S.mounted === "monitor") updMonitor(); HOST.changed(); }).catch(function () { MON.src = []; MON.fw = []; }); }
  function monRules(r) {
    var n = {}; if (!r.fw || typeof r.fw !== "object") { MON.rby = {}; MON.rules = r; return; }
    MON.rby = r.fw; MON.rules = {};
    Object.keys(r.fw).forEach(function (f) { Object.keys(r.fw[f] || {}).forEach(function (k) { var L = n[k] = n[k] || []; if (L.indexOf(r.fw[f][k]) < 0) L.push(r.fw[f][k]); }); });
    Object.keys(n).forEach(function (k) { MON.rules[k] = n[k].join(" / "); });
  }
  function fwName(i) { var x = MON.src.filter(function (y) { return y.id === String(i); })[0]; return x ? x.name : ""; }
  function monMany() { return (MON.fw.length || MON.src.length) > 1; }
  function monFws() {
    if (MON.src.length < 2) return "";
    return '<div class="mc" role="group" aria-label="Firewall">' + MON.src.map(function (x) { return '<button data-act="mon-fw" data-v="' + esc(x.id) + '" aria-pressed="' + (!MON.fw.length || MON.fw.indexOf(x.id) >= 0) + '"><b>' + esc(x.name) + "</b>" + (x.last ? "" : "<small>hat noch nichts geschickt</small>") + "</button>"; }).join("") + "</div>" + (MON.fw.length ? '<div class="tools"><button class="btn sm" data-act="mon-fw" data-v="">Alle Firewalls</button></div>' : "");
  }
  function ruleName(v, fw) { v = String(v); return (fw && (MON.rby[fw] || {})[v]) || MON.rules[v] || LBUILTIN[v] || (v.indexOf("K2:") === 0 ? "Richtlinie " + v.slice(3) : /^scdeck(-in)?:/.test(v) ? "Richtlinie (wird zugeordnet)" : v.slice(0, 8) + "…"); }
  function appName(v) { var a = ((APPV.d || {}).apps || []).filter(function (x) { return x.app === v; })[0]; return a ? a.name : v; }
  var FILTERABLE = { sev: 1, action: 1, src: 1, dst: 1, dport: "port", sport: "port", sig: 1, host: 1, type: 1, dir: 1, iface: 1, proto: 1, rid: 1, program: 1, version: 1, app: 1 };
  var RANGES = [[3600, "1 h"], [86400, "24 h"], [7 * 86400, "7 Tage"], [30 * 86400, "30 Tage"], [90 * 86400, "90 Tage"], [365 * 86400, "1 Jahr"]];
  var MON = { kind: "threat", range: 86400, f: {}, rows: [], total: 0, offset: 0, sum: null, counts: {}, rules: {}, rby: {}, src: [], fw: [], live: true, timer: null, busy: false };
  (function () { try { var x = JSON.parse(localStorage.getItem("sarah.mon") || "{}"); if (x.kind) MON.kind = x.kind; if (x.range) MON.range = x.range; } catch (e) { /* private mode */ } })();
  function monSave() { try { localStorage.setItem("sarah.mon", JSON.stringify({ kind: MON.kind, range: MON.range })); } catch (e) { /* private mode */ } }
  function monQuery(extra) {
    var p = { from: Math.floor(nowS() - MON.range) }; Object.keys(MON.f).filter(mfits).forEach(function (k) { p[k] = MON.f[k]; }); if (MON.fw.length) p.fw = MON.fw.join(",");
    Object.keys(extra || {}).forEach(function (k) { p[k] = extra[k]; });
    return Object.keys(p).map(function (k) { return encodeURIComponent(k) + "=" + encodeURIComponent(p[k]); }).join("&");
  }
  function monLoad(more) {
    if (MON.busy) { MON.again = MON.again || !more; return; } MON.busy = true; MON.again = false;
    var off = more ? MON.rows.length : 0, was = MON.kind, base = "/api/logs/" + was;
    var jobs = [api("GET", base + "?" + monQuery({ offset: off, limit: 100 }))];
    if (!more) jobs.push(api("GET", base + "/summary?" + monQuery()), api("GET", "/api/logs/counts"));
    Promise.all(jobs).then(function (r) {
      if (was !== MON.kind) return;                                          // another log was opened meanwhile: its own answer follows
      MON.rows = more ? MON.rows.concat(r[0].rows) : r[0].rows; MON.total = r[0].total; MON.clamped = !!r[0].clamped; MON.proxy = r[0].proxy; MON.err = null;
      if (!more) { MON.sum = r[1]; MON.counts = r[2]; }
    }).catch(function (e) { MON.err = errMsg(e); }).then(function () { MON.busy = false; if (S.mounted === "monitor" && (was !== MON.kind || MON.again)) { monLoad(false); return; } if (S.mounted === "monitor") updMonitor(); monTimer(); });
  }
  document.addEventListener("input", function (e) { if (e.target.id === "monV" && MP) { MP.v = e.target.value; updMonitor(); } });
  document.addEventListener("keydown", function (e) { if (e.key === "Enter" && e.target.id === "monV" && MP) { e.preventDefault(); monOwn(); } });
  function monTimer() { clearTimeout(MON.timer); if (S.mounted === "monitor" && MON.live && MON.rows.length <= 100) MON.timer = setTimeout(function () { monLoad(false); }, 30000); }
  /* the filters: {field: "a|!b"}, one of the values and none of those with a "!" (app/logs.py where). "|", "!" and "%" of a value itself as %7C, %21, %25 */
  var MFLD = { threat: ["src", "dst", "port", "sig", "sev", "action", "host", "rid", "proto"], app: ["src", "host", "app", "rid", "action", "dst", "port", "type", "proto"], traffic: ["src", "dst", "port", "action", "rid", "iface", "dir", "proto"], system: ["program"] };
  var MFIX = { sev: ["1", "2", "3", "4"], dir: ["in", "out"] }, MP = null, SEV = { 1: "kritisch", 2: "hoch", 3: "mittel", 4: "niedrig" };
  function mcode(v) { return String(v).replace(/[%|]/g, function (c) { return c === "%" ? "%25" : "%7C"; }).replace(/^!/, "%21"); }
  function mparts(k) { return !MON.f[k] ? [] : k === "q" ? [[MON.f.q, false]] : MON.f[k].split("|").map(function (x) { var no = x.charAt(0) === "!"; return [decodeURIComponent(no ? x.slice(1) : x), no]; }); }
  function mset(k, L) { if (L.length) MON.f[k] = L.map(function (x) { return (x[1] ? "!" : "") + mcode(x[0]); }).join("|"); else delete MON.f[k]; }
  function madd(k, v, no) {
    var L = mparts(k).filter(function (x) { return x[0] !== v; }).concat([[v, !!no]]), was = MON.f[k]; mset(k, L);
    if (MON.f[k].length > 400) { if (was) MON.f[k] = was; else delete MON.f[k]; toast("So viele Werte passen nicht in einen Filter.", true); return false; }
    return true;
  }
  /* what this log does not know rests until another one is opened */
  function mfits(k) { return k === "q" || MFLD[MON.kind].indexOf(k) >= 0 || (k === "version" && MON.kind === "app"); }
  function mnames() { return (S.data && S.data.status && S.data.status.names) || {}; }
  function moffers() {
    var n = {}, k = MP.k, add = function (v, c) { if (v != null && v !== "") { v = String(v); n[v] = Math.max(n[v] || 0, c || 0); } }, c = {};
    (MFIX[k] || []).forEach(function (v) { add(v); });
    MON.rows.forEach(function (x) { (k === "port" ? [x.sport, x.dport] : [x[k]]).forEach(function (v) { if (v != null && v !== "") c[v] = (c[v] || 0) + 1; }); });
    if (k === "port") (((MON.sum || {}).top || {}).dport || []).forEach(function (x) { add(x.v, x.n); });
    (((MON.sum || {}).top || {})[k] || []).forEach(function (x) { add(x.v, x.n); }); Object.keys(c).forEach(function (v) { add(v, c[v]); });
    if (k === "src" || k === "dst") Object.keys(mnames()).forEach(function (v) { add(v); }); if (k === "rid") Object.keys(MON.rules).forEach(function (v) { add(v); });
    var s = MP.v.trim().toLowerCase();
    return Object.keys(n).map(function (v) { return [v, fltText(k, v), n[v]]; }).filter(function (x) { return !s || (x[0] + " " + x[1]).toLowerCase().indexOf(s) >= 0; }).sort(function (x, y) { return MFIX[k] ? 0 : y[2] - x[2] || x[1].localeCompare(y[1]); });
  }
  function monFilters() {
    var L = []; Object.keys(MON.f).forEach(function (k) { mparts(k).forEach(function (x, i) { L.push([k, x[0], x[1], i]); }); });
    var h = '<div class="fr" role="group" aria-label="Filter">' + L.map(function (x) { var t = esc(LF[x[0]] || x[0]), off = !mfits(x[0]), d = '" data-k="' + x[0] + '" data-i="' + x[3] + '"';
      return '<span class="flt fc' + (x[2] ? " no" : "") + (off ? " off" : "") + '"><button data-act="' + (x[0] === "q" ? "mon-unf" : "mon-turn") + d + ' title="' + (x[2] ? "Wieder nur das zeigen" : "Umkehren: alles außer dem") + '">' + t + (x[2] ? " nicht" : "") + " <b>" + esc(fltText(x[0], x[1])) + "</b>" + (off ? " <small>gilt hier nicht</small>" : "") + '</button><button class="x" data-act="mon-unf' + d + ' aria-label="' + t + " " + esc(fltText(x[0], x[1])) + ' entfernen">×</button></span>'; }).join("") +
      '<button class="flt plus" id="monAdd" data-act="mon-add" aria-expanded="' + !!MP + '">' + (MP ? "Fertig" : "+ Filter") + "</button>" + (L.length ? '<button class="flt" data-act="mon-clear">Alle weg</button>' : "") + "</div>";
    if (!MP) return h;
    h += '<div class="fp" role="group" aria-label="Filter hinzufügen"><div class="fr">' + MFLD[MON.kind].map(function (k) { return '<button class="flt' + (MP.k === k ? " on" : "") + '" data-act="mon-field" data-k="' + k + '" aria-pressed="' + (MP.k === k) + '">' + esc(LF[k]) + "</button>"; }).join("") + "</div>";
    if (!MP.k || !mfits(MP.k)) return h + "</div>";
    var O = moffers(), fix = MFIX[MP.k];
    return h + '<div class="fe"><div class="seg" role="group" aria-label="' + esc(LF[MP.k]) + '"><button data-act="mon-no" data-v="" aria-pressed="' + !MP.no + '">ist</button><button data-act="mon-no" data-v="1" aria-pressed="' + MP.no + '">ist nicht</button></div>' +
      (fix ? "" : '<div class="fq"><input id="monV" maxlength="200" value="' + esc(MP.v) + '" placeholder="' + esc({ src: "Name, Adresse oder Netz", dst: "Name, Adresse oder Netz", port: "z. B. 443" }[MP.k] || "Wert, * steht für alles") + '" aria-label="' + esc(LF[MP.k]) + '" autocomplete="off" autocapitalize="off" spellcheck="false"><button class="btn main" data-act="mon-own">Hinzufügen</button></div>') + "</div>" +
      (O.length ? '<div class="fr fo">' + O.slice(0, 24).map(function (x) { return '<button class="flt" data-act="mon-off" data-v="' + esc(x[0]) + '">' + esc(x[1]) + (x[2] ? " <small>" + x[2].toLocaleString("de-DE") + "</small>" : "") + "</button>"; }).join("") + "</div>" : "") + "</div>";
  }
  function monOwn() {
    var v = MP.v.trim(), k = MP.k, low = v.toLowerCase(); if (!v) return;
    /* a name instead of the address or the number: the one it belongs to */
    var D = k === "src" || k === "dst" ? mnames() : k === "rid" ? MON.rules : {}, hit = Object.keys(D).filter(function (x) { return String(D[x]).toLowerCase() === low; })[0]; if (hit) v = hit;
    if (k === "port" && !(/^\d{1,5}$/.test(v) && +v <= 65535)) { toast("Ein Port ist eine Zahl bis 65535.", true); return; }
    if ((k === "src" || k === "dst") && !/^[0-9a-fA-F.:/*]+$/.test(v)) { toast("Dieses Gerät ist hier nicht bekannt. Nimm seine Adresse.", true); return; }
    if (madd(k, v, MP.no)) { MP.v = ""; monLoad(false); }
  }
  function fltText(k, v) { if (k === "sev" && SEV[v]) return SEV[v]; if (k === "dir") return { "in": "eingehend", out: "ausgehend" }[v] || v; if ((k === "src" || k === "dst") && mnames()[v]) return mnames()[v]; return fltWord(k, v); }
  function fltWord(k, v) { return k === "rid" ? ruleName(v) : k === "app" ? appName(v) : k === "type" ? LTYPE[v] || v : k === "action" ? LACT[v] || v : v; }
  function monCell(k, r) {
    var v = r[k];
    if (k === "host" && !v && r.app) { k = "app"; v = r.app; }                              /* no server name: the application itself */
    if (v == null || v === "") return '<span class="tiny">–</span>';
    var shown;
    if (k === "t") return '<span class="mono">' + dayClock(v) + "</span>";
    if (k === "sev") shown = chip({ 1: "kritisch", 2: "hoch", 3: "mittel", 4: "niedrig" }[v] || v, { 1: "bad", 2: "warn", 3: "", 4: "" }[v]);
    else if (k === "type") shown = esc(LTYPE[v] || v);
    else if (k === "action" && MON.kind === "app") shown = chip(LACT[v] || v, v === "block" ? "warn" : v === "pass" ? "ok" : "");
    else if (k === "action") shown = chip(LACT[v] || v, MON.kind === "traffic" ? (/block|drop|reject/.test(v) ? "warn" : "ok") : /block|drop|reject/.test(v) ? "ok" : v === "allowed" ? "bad" : "");
    else if (k === "dir") shown = esc(fltText(k, v));
    else if (k === "src" || k === "dst") shown = esc(S.data && S.data.status && S.data.status.names && S.data.status.names[v] ? S.data.status.names[v] + " (" + v + ")" : v);
    else if (k === "rid") shown = esc(ruleName(v, r.fw));
    else if (k === "app") shown = esc(appName(v));
    else shown = esc(v);
    var f = FILTERABLE[k]; if (!f) return shown;
    return '<button class="lv" data-act="mon-f" data-k="' + (f === "port" ? "port" : k) + '" data-v="' + esc(v) + '" title="Als Filter">' + shown + "</button>";
  }
  function updMonitor() {
    var el = $("#monBody"); if (!el) return;
    var av = $("#appView"); if (av) { av.hidden = MON.kind !== "app"; $$("[data-act=app-view]").forEach(function (b) { b.classList.toggle("on", b.dataset.v === APPV.view); }); }
    if (MON.kind === "app" && APPV.view === "dev") {

      slot("#monChips").innerHTML = '<span class="tiny">Je Gerät: wie die Firewall die Anwendungen zuordnet. Jede einzelne Verbindung mit Regel und Grund steht unter „Verbindungen“.</span>';
      return updApps();
    }
    var cols = LCOLS[MON.kind], s = MON.sum || { hist: [], top: {} };
    $$("[data-act=mon-range]").forEach(function (b) { b.classList.toggle("on", +b.dataset.r === MON.range); });
    $("#monLive").classList.toggle("on", MON.live);
    var ch = slot("#monChips"), h = monFilters(), cur = document.activeElement, pos = cur && cur.id === "monV" ? cur.selectionStart : -1;
    ch.innerHTML = monFws() + h; if (pos >= 0 && $("#monV") && document.activeElement !== $("#monV")) { $("#monV").focus(); $("#monV").setSelectionRange(pos, pos); }
    var mx = Math.max.apply(null, s.hist.map(function (h) { return h.n; }).concat([1]));
    var top = Object.keys(s.top || {}).map(function (k) {
      var L = s.top[k] || []; if (!L.length) return "";
      var m = Math.max.apply(null, L.map(function (x) { return x.n; }).concat([1])), fk = FILTERABLE[k] === "port" ? "port" : k;
      return '<div class="card topl"><h3>' + esc({ src: "Häufigste Quellen", dst: "Häufigste Ziele", sig: "Häufigste Signaturen", host: "Häufigste Namen", app: "Häufigste Anwendungen", dport: "Häufigste Ports", rid: "Häufigste Regeln", program: "Programme", action: "Aktion", sev: "Schwere" }[k] || k) + "</h3>" +
        L.map(function (x) { var lab = k === "rid" ? ruleName(x.v) : k === "app" ? appName(x.v) : k === "action" ? LACT[x.v] || x.v : k === "sev" ? ({ 1: "kritisch", 2: "hoch", 3: "mittel", 4: "niedrig" }[x.v] || x.v) : (k === "src" || k === "dst") && S.data && S.data.status && S.data.status.names && S.data.status.names[x.v] ? S.data.status.names[x.v] : x.v;
          return '<div class="tb" role="button" tabindex="0" data-act="mon-f" data-k="' + fk + '" data-v="' + esc(x.v) + '"><span>' + esc(lab) + '</span><i style="width:' + Math.round(x.n / m * 100) + '%"></i><b>' + x.n.toLocaleString("de-DE") + "</b></div>"; }).join("") + "</div>";
    }).join("");
    var many = monMany(), head = "<tr>" + (many ? "<th>Firewall</th>" : "") + cols.map(function (c) { return "<th>" + esc(c[1]) + "</th>"; }).join("") + "<th></th></tr>";
    var body = MON.rows.map(function (r) { return "<tr>" + (many ? '<td data-c="fw">' + esc(fwName(r.fw)) + "</td>" : "") + cols.map(function (c) { return '<td data-c="' + c[0] + '">' + monCell(c[0], r) + (MON.kind === "app" && c[0] === "host" ? '<span class="subsrc">' + esc(r.src || "") + "</span>" : "") + "</td>"; }).join("") + '<td><button class="btn sm ghost" data-act="mon-row" data-id="' + esc(r.id) + '" data-fw="' + esc(r.fw || "") + '" aria-label="Details">›</button></td></tr>'; }).join("");
    var noProxy = MON.kind === "app" && MON.proxy === false && !MON.err ? '<div class="card warn" data-noproxy><h3>Protokoll von Proxy und nDPI fehlt</h3><p>Die Firewall schickt es noch nicht hierher. Einschalten: SC Deck › S.A.R.A.H. › Modell und Zugang › Protokolle an den SC Manager, Haken „Anwendungen (Proxy, nDPI)“, dann speichern.</p>' +
      '<p class="tiny">Gibt es den Haken dort nicht, braucht die Firewall das Paket 2.0.30 oder neuer. „Je Gerät“ zeigt die Anwendungen auch ohne ihn.</p></div>' : "";
    el.innerHTML = noProxy + (MON.err ? '<div class="card bad"><h3>Abfrage nicht möglich</h3><p>' + esc(MON.err) + "</p></div>" : "") +
      '<div class="card"><div class="row sp"><h3 style="margin:0">' + s.hist.reduce(function (a, h) { return a + h.n; }, 0).toLocaleString("de-DE") + " Einträge · " + esc((RANGES.filter(function (x) { return x[0] === MON.range; })[0] || [0, ""])[1]) + '</h3><span class="tiny">je Balken ' + ((s.step || 60) >= 3600 ? Math.round(s.step / 3600) + " h" : Math.round((s.step || 60) / 60) + " min") + (s.hourly ? " · aus Stundenwerten" : "") + "</span></div>" +
      (s.note ? '<p class="tiny">' + esc(s.note) + "</p>" : "") + (MON.clamped ? '<p class="tiny">Die Liste zeigt die letzten 90 Tage (' + MON.total.toLocaleString("de-DE") + " Einzelzeilen), die Übersicht den ganzen Zeitraum.</p>" : "") + '<div class="hist">' +
      s.hist.map(function (h) { return '<i style="height:' + Math.max(2, Math.round(h.n / mx * 100)) + '%" title="' + esc(dayClock(h.b) + " · " + h.n) + '"></i>'; }).join("") + "</div></div>" +
      '<div class="tops">' + top + "</div>" +
      (MON.rows.length ? '<div class="card logs"><table class="lt k-' + esc(MON.kind) + '">' + head + body + "</table></div>" : '<div class="card"><p class="muted">Keine Einträge für diesen Filter und Zeitraum.</p></div>') +
      (MON.rows.length < MON.total ? '<div class="row" style="justify-content:center"><button class="btn sm" data-act="mon-more">Ältere laden (' + (MON.total - MON.rows.length).toLocaleString("de-DE") + ")</button></div>" : "");
    $("#monCsv").href = "/api/logs/" + MON.kind + "/csv?" + monQuery();
  }
  function monDetail(id, fw) {
    api("GET", "/api/logs/" + MON.kind + "/entry/" + encodeURIComponent(id) + (fw ? "?fw=" + encodeURIComponent(fw) : "")).then(function (d) {
      var pretty = d.raw; try { pretty = JSON.stringify(JSON.parse(d.raw), null, 2); } catch (e) { /* plain text */ }
      var rows = Object.keys(d).filter(function (k) { return k !== "raw" && d[k] != null && d[k] !== ""; }).map(function (k) {
        var f = FILTERABLE[k], key = f === "port" ? "port" : k;
        return "<div><b>" + esc(LF[k] || k) + "</b><span>" + (k === "t" ? esc(dayClock(d[k])) : esc(k === "fw" ? fwName(d[k]) : k === "rid" ? ruleName(d[k], d.fw) : k === "app" ? appName(d[k]) : k === "type" ? LTYPE[d[k]] || d[k] : k === "action" ? LACT[d[k]] || d[k] : d[k])) +
          (f ? ' <button class="chip cy" data-act="mon-f" data-k="' + esc(key) + '" data-v="' + esc(d[k]) + '">nur das</button> <button class="chip" data-act="mon-f" data-k="' + esc(key) + '" data-no="1" data-v="' + esc(d[k]) + '">ohne</button>' : "") + "</span></div>";
      }).join("");
      sheet({ title: "Eintrag", html: '<div class="facts">' + rows + '</div>' + (d.raw ? '<details><summary class="tiny">Rohdaten</summary><pre class="fp raw">' + esc(pretty) + "</pre></details>" : '<p class="tiny">Rohdaten werden nur für die letzten Tage aufbewahrt. Alle Felder oben bleiben erhalten.</p>'), cancel: "Schließen" });
    }).catch(function (e) { toast(errMsg(e), true); });
  }
  /* applications per device: the firewall's App-ID (proxy, nDPI, DNS, Zenarmor; os-scdeck before 2.0.28 also Suricata) */
  var APPV = { view: "dev", d: null, open: null, det: null, err: null };
  function loadApps() {
    return api("GET", "/api/apps").then(function (j) { APPV.d = j.result || {}; APPV.err = null; }).catch(function (e) { APPV.err = errMsg(e); })
      .then(function () { if (S.mounted === "monitor" && MON.kind === "app" && APPV.view === "dev") updApps(); });
  }
  function updApps() {
    var el = $("#monBody"); if (!el) return;
    if (APPV.err) { el.innerHTML = '<div class="card bad"><h3>Anwendungen je Gerät nicht abrufbar</h3><p>' + esc(APPV.err) + "</p></div>"; return; }
    var d = APPV.d; if (!d) { el.innerHTML = '<div class="card"><p class="muted">Lade …</p></div>'; return; }
    var SN = { proxy: "Proxy", http: "Proxy", proxy6: "Proxy", http6: "Proxy", ndpi: "nDPI", dns: "DNS (Unbound)", zenarmor: "Zenarmor" };
    var src = d.sources ? d.sources.map(function (s) { return SN[s] || s; }).filter(function (x, i, l) { return l.indexOf(x) === i; }).join(", ") || "keine in den letzten 24 Stunden" : d.source === "zenarmor" ? "Zenarmor je Gerät (mit MAC), ergänzt um Suricata" : "Suricata (TLS/HTTP), am WAN über die NAT-Zuordnung der Firewall";   // d.sources: plugin after 2.0.27
    var byId = {}; (d.apps || []).forEach(function (a) { byId[a.app] = a; });
    var devs = d.devices || [], RK = ["", "Hinweis", "erhöht", "hoch"];
    if (devs.length && !devs.some(function (r) { return r.key === APPV.open; })) {   // first visit: the device with the highest risk
      APPV.open = devs.slice().sort(function (a, b) { return (b.risk || 0) - (a.risk || 0) || (b.apps || 0) - (a.apps || 0); })[0].key; APPV.det = null; appDetail(APPV.open);
    }
    var cur = devs.filter(function (r) { return r.key === APPV.open; })[0];
    var label = function (r) { return who(r.ip) + (r.key !== r.ip ? " · " + r.key : "") + " · " + r.apps + " Anw." + (r.risk ? " · " + RK[r.risk] : ""); };
    el.innerHTML = '<div class="card"><h3>' + devs.length + " Geräte · " + (d.apps || []).length + ' Anwendungen</h3><p class="tiny">Quelle: ' + esc(src) + (d.analyzer ? " · ausgewertet im SC Manager" : "") + "</p>" +
      (devs.length ? '<div class="row" style="flex-wrap:nowrap"><select id="appDev" aria-label="Gerät">' + devs.slice().sort(function (a, b) { return (b.risk || 0) - (a.risk || 0) || String(who(a.ip)).localeCompare(String(who(b.ip))); }).map(function (r) {
        return '<option value="' + esc(r.key) + '"' + (r.key === APPV.open ? " selected" : "") + ">" + esc(label(r)) + "</option>"; }).join("") + "</select></div>" : "") + "</div>" +
      (!devs.length ? '<div class="card"><p class="muted">' + esc(d.hint || "Noch kein Gerät erkannt.") + "</p></div>" : (function () {
        var dt = APPV.det && (APPV.det.devices || []).filter(function (x) { return x.key === APPV.open; })[0];
        return '<div class="card" id="appDetail"><h3>' + esc(cur ? who(cur.ip) : "") + (cur && cur.risk ? " " + chip(RK[cur.risk], cur.risk >= 3 ? "bad" : cur.risk >= 2 ? "warn" : "") : "") + "</h3>" +
          (cur ? '<p class="tiny">' + cur.apps + " Anwendungen · " + Math.round((cur.unknown_share || 0) * 100) + " % unbekannt</p>" : "") + (!dt ? '<p class="muted">Lade …</p>' :
          ((dt.zapps || []).length ? '<p class="tiny">Zenarmor erkennt: ' + dt.zapps.slice(0, 25).map(function (z) { return esc(z.name) + " ×" + z.n; }).join(", ") + "</p>" : "") +
          (dt.detail || []).slice(0, 30).map(function (x) { var a = byId[x.app] || { name: x.app }; return '<div class="item"><b>' + esc(a.name) + "</b> " + (a.risk >= 2 ? chip(RK[a.risk], "warn") : "") + '<div class="tiny">' + esc(x.host) + " · " + x.n + " Verbindungen · zuletzt " + esc(ago(x.last)) + "</div></div>"; }).join("")) + "</div>";
      })());
  }
  function appDetail(k) {
    api("GET", "/api/apps?device=" + encodeURIComponent(k)).then(function (j) { if (APPV.open === k) { APPV.det = j.result; updApps(); } }).catch(function (e) { toast(errMsg(e), true); });
  }
  /* ---- Schutz: DECK › Schutzprofile of the firewall (os-scdeck 0.79+). The view and the previews are the firewall's (/api/scdeck/stats/protect);
     applying goes through S.A.R.A.H. (do prf:/sup:, release) - the firewall checks everything again (mode, memory). */
  var PRL = [["basis", "Basis"], ["standard", "Standard"], ["streng", "Streng"]];
  var PRLTXT = { basis: "Bedrohungs-Listen (HaGeZi TIF, ThreatFox), Umleitung von Port 53", standard: "dazu HaGeZi PRO (Werbung, Tracking, Schadsoftware), Betrug, Schadsoftware-Hoster; DoT gesperrt",
    streng: "PRO++ statt PRO, dazu Umgehung (DoH/VPN/TOR/Proxy), dynamisches DNS, Glücksspiel; DoH gesperrt" };
  var PRTYPES = { hgz011: "Bedrohungen (HaGeZi TIF)", hgz012: "Bedrohungen (HaGeZi TIF Medium)", atf: "Abuse.ch ThreatFox", hgz003: "HaGeZi PRO (Werbung, Tracking, Schadsoftware)", hgz005: "HaGeZi PRO++ (strenger)",
    hgz009: "Betrug und Fälschungen", hgz017: "Schadsoftware-Hoster", hgz014: "Umgehung: DoH, VPN, TOR, Proxy", hgz016: "dynamisches DNS", hgz019: "Glücksspiel" };
  var PRSTEPS = { rdr: "Umleitung von Port 53 auf den eigenen Resolver", dot: "DNS über TLS (Port 853) sperren", doh: "bekannte DoH-Resolver sperren (Port 443)", dohcore: "DoH-Resolver mit IPv6 sperren" };
  var PRCOLS = [["threat", "Bedrohungen"], ["web", "Web-/DNS-Filter"], ["app", "Anwendungen"], ["dns", "DNS-Durchsetzung"], ["intel", "IP-Sperre"]];
  var PRBY = { zenarmor: "Zenarmor", suricata: "Suricata", unbound: "Unbound-Liste", pf: "Firewall-Regel", l7: "nur Erkennung" };
  var PRST = { ok: ["OK", "ok"], gap: ["Lücke", "bad"], missing: ["Fehlt", "warn"], info: ["Hinweis", ""], zen: ["Zenarmor", "cy"] };
  var PRGOALS = { reputation: "Bekannte Angreifer-Adressen", malware: "Malware und C2", exploit: "Exploits", phishing: "Phishing und Betrug", tor: "Anonymisierung (Tor)" };
  var PRSUP = { basis: "Verwerfen: bekannte Angreifer-Adressen; Malware, Exploits, Phishing mit Schwere kritisch/hoch und hohem Vertrauen", standard: "wie Basis, dazu Regeln mit mittlerem Vertrauen",
    streng: "wie Standard, dazu Schwere „gering“ und Tor-Knoten" };
  var PR = { d: null, err: null, t: 0, tab: "zones", zone: "", level: "standard", plan: null, slevel: "standard", splan: null, busy: false, msg: {}, timer: null };
  (function () { try { var x = JSON.parse(localStorage.getItem("sarah.pr") || "{}"); if (x.tab) PR.tab = x.tab; } catch (e) { /* private mode */ } })();
  function prSave() { try { localStorage.setItem("sarah.pr", JSON.stringify({ tab: PR.tab })); } catch (e) { /* private mode */ } }
  function loadProtect() {
    return api("GET", "/api/protect").then(function (j) { PR.d = j.result || {}; PR.err = null; PR.t = nowS(); })
      .catch(function (e) { if (e.kind !== "login") PR.err = errMsg(e); })
      .then(function () {
        if (S.mounted !== "protect") return;
        updProtect(); clearTimeout(PR.timer);
        var d = PR.d || {}, ip = d.idspol || {}, dv = d.divert || {};
        var busy = (ip.entry_t && !(ip.reload && ip.reload.done >= ip.entry_t)) || dv.state === "pending";   // loading rules / waiting Divert: look again sooner
        PR.timer = setTimeout(loadProtect, busy ? 15000 : 60000);
      });
  }
  function prLevel(l) { return (PRL.filter(function (x) { return x[0] === l; })[0] || ["", l || "?"])[1]; }
  function prZoneName(k) { var c = ((PR.d || {}).choose || []).filter(function (x) { return x.key === k; })[0]; return c ? c.name : k; }
  function prModeOk() { var c = st() && st().config; return !c || c.mode === "propose" || c.mode === "auto"; }
  function prModeHint() { return prModeOk() ? "" : '<p class="warnline">Umsetzen geht nur, wenn S.A.R.A.H. im Modus „Vorschlagen“ oder „Autonom“ ist (Einstellungen › S.A.R.A.H. in der Firewall). Ansehen geht immer.</p>'; }
  function prMsg(k) { return PR.msg[k] ? '<p class="warnline" data-prmsg="' + k + '">' + esc(PR.msg[k]) + "</p>" : ""; }
  function prFind(tag, cls, title, text, attr) { return '<div class="item"' + (attr || "") + "><div>" + chip(tag, cls) + " <b>" + esc(title) + "</b></div>" + (text ? '<div class="muted" style="font-size:13.5px;margin-top:4px">' + text + "</div>" : "") + "</div>"; }
  function updProtect() {
    $$("[data-act=pr-tab]").forEach(function (b) { b.classList.toggle("on", b.dataset.t === PR.tab); });
    slot("#prTs").innerHTML = PR.t ? " Stand " + clock(PR.t) : "";
    var el = $("#prBody"); if (!el) return;
    if (el.contains(document.activeElement) && document.activeElement.tagName === "SELECT") return;     // an open list keeps its place
    if (!PR.d) { setHtml(el, PR.err ? '<div class="card bad"><h3>Schutz nicht abrufbar</h3><p>' + esc(PR.err) + "</p></div>" : '<div class="card"><p class="muted">Lade …</p></div>'); return; }
    var h = PR.err ? '<div class="banner">' + esc(PR.err) + " Angezeigt wird der letzte Stand.</div>" : "";
    h += { zones: prZones, profile: prProfile, divert: prDivert, ids: prIds }[PR.tab]();
    setHtml(el, h);
    if (PR.tab === "profile" && (!PR.plan || PR.plan.zone !== PR.zone || PR.plan.level !== PR.level)) prLoadPlan();
    if (PR.tab === "ids" && (!PR.splan || PR.splan.level !== PR.slevel)) prLoadIds();
  }
  function prZones() {
    var d = PR.d, zs = d.zones || [], c = d.counts || {};
    var mode = { A: "nur Suricata", B: "Suricata am WAN, Zenarmor innen", mixed: "gemischt" }[d.mode] || d.mode;
    var h = '<div class="card"><h3>Übersicht</h3><div class="facts"><div><b>Betriebsart</b><span>' + esc(mode) + ((d.zenarmor || {}).installed ? " · Zenarmor erkannt" : " · ohne Zenarmor") + "</span></div>" +
      "<div><b>Zonen</b><span>" + esc(c.zones || 0) + "</span></div><div><b>Mit Lücke</b><span>" + (c.gaps ? chip(c.gaps, "bad") : "0") + "</span></div><div><b>Doppelt</b><span>" + (c.double ? chip(c.double, "warn") : "0") + "</span></div>" +
      "<div><b>Perimeter</b><span>" + esc((d.uplinks || []).map(function (u) { return u.name + ": " + (u.perimeter ? "Suricata bewacht" + ((d.suricata || {}).ips ? " (sperrt)" : " (meldet nur)") : "nicht bewacht"); }).join(" · ") || "kein WAN erkannt") + "</span></div></div></div>";
    h += zs.length ? zs.map(function (z) {
      var b = z.blocks || {}, bad = (z.gaps || []).length;
      var rows = PRCOLS.map(function (col) {
        var v = b[col[0]] || {}, s = PRST[v.state] || [v.state, ""], by = v.by ? PRBY[v.by] || v.by : "–", ex = "";
        if (col[0] === "web" && v.by === "unbound") ex = " · " + (v.scope === "zone" ? "eigene Liste" : "Liste für alle") + ((v.lists || []).length ? " (" + v.lists.map(function (t) { return PRTYPES[t] || t; }).join(", ") + ")" : "");
        if (col[0] === "web" && v.by === "zenarmor" && (v.unbound || []).length) ex = " + Unbound-Liste " + v.unbound.join(", ");
        if (col[0] === "threat" && v.by === "suricata") ex = v.ips ? " · sperrt (IPS)" : " · meldet nur";
        if (col[0] === "dns" && v.steps) ex = " · " + (["rdr", "dot", "doh"].filter(function (x) { return v.steps[x]; }).map(function (x) { return { rdr: "Umleitung", dot: "DoT", doh: "DoH" }[x]; }).join(", ") || "nichts");
        return '<div data-cell="' + col[0] + '" data-state="' + esc(v.state) + '"><b>' + esc(col[1]) + "</b><span>" + chip(s[0], s[1]) + " " + esc(by + ex) + "</span></div>";
      }).join("");
      var notes = (z.gaps || []).indexOf("zen_missing") >= 0 ? '<p class="warnline">Zenarmor läuft, schützt aber diese Zone nicht (Schnittstelle fehlt in Zenarmor).</p>' : "";
      (z.double || []).forEach(function () { notes += '<p class="warnline">Zenarmor und Suricata überwachen dieselbe Zone: eines genügt (CPU, doppelte Meldungen).</p>'; });
      if ((z.notes || []).indexOf("trunk") >= 0) notes += '<p class="tiny">Trunk: Zenarmor schützt die VLANs, nur das native Netz nicht.</p>';
      if ((z.notes || []).indexOf("unbound_extra") >= 0) notes += '<p class="tiny">Eine Unbound-Liste sperrt hier zusätzlich zu Zenarmor (zweite Schicht).</p>';
      var ap = ((d.applied || {})[z.key] || []).map(function (a) { return chip("Profil " + prLevel(a.level), "ok"); }).join(" ");
      return '<div class="card ' + (bad ? "bad" : "ok") + '" data-zone="' + esc(z.key) + '"><div class="row sp"><b>' + esc(z.name) + "</b><span>" + (z.zenarmor ? chip("Zenarmor", "cy") + " " : "") + (z.suricata ? chip("Suricata", "cy") + " " : "") + ap + "</span></div>" +
        '<div class="tiny" style="margin:4px 0 8px">' + esc((z.nets || []).join(", ") || "kein Netz bekannt") + '</div><div class="facts">' + rows + "</div>" + notes + "</div>";
    }).join("") : '<div class="card"><p class="muted">Keine inneren Zonen erkannt.</p></div>';
    if (zs.some(function (z) { return z.zenarmor; })) h += '<p class="tiny" style="margin:-4px 0 12px">„ZENARMOR“: zuständig ist Zenarmor. Ob seine Richtlinie Sicherheit und Web-Filter einschaltet, zeigt das DECK in OPNsense (Zenarmor-Schnittstelle, für die App nicht freigegeben).</p>';
    var bl = d.dnsbl_all || d.dnsbl || [];
    h += '<div class="card" data-unbound><h3>Unbound-Blocklisten · ' + bl.length + "</h3>" + (bl.length ? bl.map(function (x) {
      return '<div class="item"><div class="row sp"><b>' + esc(x.descr || "(ohne Beschreibung)") + "</b>" + chip(x.enabled ? "an" : "aus", x.enabled ? "ok" : "") + '</div><div class="tiny">' +
        esc((x.types || []).map(function (t) { return PRTYPES[t] || t; }).join(", ") || "keine Listen-Typen") + (x.own_lists ? " · " + x.own_lists + " eigene URL(s)" : "") + " · gilt für " + esc((x.source_nets || []).length ? x.source_nets.join(", ") : "alle Netze") + "</div></div>";
    }).join("") : '<p class="muted">Keine Unbound-Blockliste.</p>') + '<p class="tiny" style="margin-top:8px">Neue Listen und Stufen legt ein Schutzprofil an (Reiter „Profile“), mit Speicherprüfung vor dem Umsetzen.</p></div>';
    h += '<div class="card" data-choose><h3>Betrachtete Schnittstellen</h3><p class="tiny">Abgewählte Schnittstellen erscheinen nicht in der Übersicht (z. B. ein Trunk ohne eigene Geräte).</p>' + (d.choose || []).map(function (c) {
      return '<div class="set"><span>' + esc(c.name) + (c.uplink ? " (WAN)" : "") + "<small>" + esc(c.dev || c.key) + '</small></span><label class="sw"><input type="checkbox" data-pskip="' + esc(c.key) + '"' + (c.skip ? "" : " checked") + ' aria-label="' + esc(c.name) + '"><i></i></label></div>';
    }).join("") + prMsg("sel") + "</div>";
    return h;
  }
  function prChange(c) {
    if (c.kind === "dnsbl_off") return prFind("Aus", "warn", "Deine Unbound-Liste(n) abschalten", esc((c.names || []).join(" · ")) + ": Ihr Inhalt steckt als Kopie in der Stufen-Liste. „Rückgängig“ schaltet sie wieder ein.", ' data-change="dnsbl_off"');
    if (c.kind === "dnsbl_move") return prFind("Wechsel", "", "Zone verlässt " + c.name, esc((c.nets || []).join(", ")) + ((c.rest || []).length ? "" : ": Die Liste ist danach leer und wird abgeschaltet."), ' data-change="dnsbl_move"');
    if (c.kind === "dnsbl_level") {
      var bits = [];
      if ((c.add_types || []).length) bits.push("dazu: " + c.add_types.map(function (t) { return PRTYPES[t] || t; }).join(", "));
      if (c.allow) bits.push(c.allow + " Ausnahme(n)"); if (c.block) bits.push(c.block + " eigene Sperr-Domain(s)"); if (c.urls) bits.push(c.urls + " eigene Listen-URL(s)"); if (c.wild) bits.push(c.wild + " Wildcard(s)");
      return prFind(c.list ? "Ergänzt" : "Neu", "cy", (c.name || "") + " · " + (c.nets || []).join(", "), ((c.from || []).length ? "geklont aus: " + esc(c.from.join(" · ")) + (bits.length ? " · " : "") : "") + esc(bits.join(" · ")), ' data-change="dnsbl_level"');
    }
    return prFind("Neu", "cy", "DNS-Regel", esc(PRSTEPS[c.step] || c.step), ' data-change="' + esc(c.step) + '"');
  }
  function prProfile() {
    var d = PR.d, zs = d.zones || [];
    if (!PR.zone || !zs.some(function (z) { return z.key === PR.zone; })) PR.zone = zs.length ? zs[0].key : "";
    if (!PR.zone) return '<div class="card"><p class="muted">Keine Zone.</p></div>';
    var h = '<div class="card"><h3>Schutzprofil umsetzen</h3><div class="row" style="flex-wrap:nowrap"><select id="prZone" aria-label="Zone">' + zs.map(function (z) { return '<option value="' + esc(z.key) + '"' + (z.key === PR.zone ? " selected" : "") + ">" + esc(z.name) + "</option>"; }).join("") + "</select></div>" +
      '<div class="seg" style="margin-top:10px">' + PRL.map(function (l) { return '<button data-act="pr-level" data-l="' + l[0] + '" class="' + (l[0] === PR.level ? "on" : "") + '">' + l[1] + "</button>"; }).join("") + "</div>" +
      '<p class="tiny" style="margin-top:8px">' + esc(PRLTXT[PR.level]) + "</p>";
    var p = PR.plan && PR.plan.zone === PR.zone && PR.plan.level === PR.level ? PR.plan : null;
    if (!p) h += '<p class="muted">Vorschau lädt …</p>';
    else if (p.error) h += '<p class="warnline">' + esc(p.error) + "</p>";
    else {
      var ch = p.changes || [], m = p.memory;
      h += '<div data-plan>' + (ch.length ? ch.map(prChange).join("") : prFind("OK", "ok", "Nichts zu tun", "Alles, wofür das DECK in dieser Zone zuständig ist, ist für dieses Profil schon da.")) + "</div>" +
        (p.notes || []).map(function (n) { return '<p class="tiny">' + esc(n) + "</p>"; }).join("");
      if (m) h += '<div class="facts" data-memory="' + esc(m.state) + '" style="margin-top:8px"><div><b>Speicher</b><span>' + chip({ ok: "reicht", warn: "knapp", block: "zu wenig" }[m.state] || m.state, { ok: "ok", warn: "warn", block: "bad" }[m.state] || "") +
        " Aufbau der Blocklisten vorher " + esc(m.now) + " MB, danach " + esc(m.after) + " MB, frei " + esc(m.avail || "?") + " MB</span></div>" +
        ((m.unknown || []).length ? "<div><b>Unbekannt</b><span>Größe noch nie geladener Listen, nicht eingerechnet: " + esc(m.unknown.map(function (t) { return PRTYPES[t] || t; }).join(", ")) + "</span></div>" : "") + "</div>";
      if (p.blocked) h += '<div class="banner bad" data-blocked style="margin-top:10px">' + esc(p.blocked) + "</div>";
      if (ch.length && !p.blocked) h += prModeHint() + '<div class="row" style="margin-top:10px"><button class="btn pri" data-act="pr-apply"' + (PR.busy || !prModeOk() ? " disabled" : "") + ">" + (PR.busy ? "Setzt um …" : "Umsetzen …") + "</button></div>";
    }
    h += prMsg("profile") + "</div>";
    var ap = (d.applied || {})[PR.zone] || [];
    if (ap.length) h += '<div class="card ok"><h3>Aktiv in ' + esc(prZoneName(PR.zone)) + "</h3>" + ap.map(function (a) {
      return '<div class="item" data-applied="' + esc(a.id) + '"><div class="row sp"><span>' + chip("Aktiv", "ok") + " <b>Schutzprofil " + esc(prLevel(a.level)) + '</b> <span class="tiny">' + esc(ago(a.t)) + "</span></span>" +
        '<button class="btn sm" data-act="pr-release" data-id="' + esc(a.id) + '" data-k="profile" data-l="' + esc("Schutzprofil " + prLevel(a.level) + " für " + prZoneName(PR.zone)) + '">Rückgängig …</button></div></div>';
    }).join("") + "</div>";
    return h;
  }
  /* Divert on OPNsense rules belonged to the old policy engine: only what is left of it, and its way back */
  function prDivert() {
    var v = PR.d.divert || {}, h = '<div class="card' + (v.entry ? " warn" : "") + '" data-dvtstate="' + esc(v.state || "off") + '"><h3>Suricata · Divert (IPS)</h3>';
    h += '<p class="muted">Suricata prüft Richtlinien mit IPS-Profil. Eingestellt wird das auf der Firewall in ATLAS unter Richtlinien.</p>';
    if (v.entry) h += "<p>An OPNsense-Regeln ist Divert aus einer früheren Version noch an.</p>" + prModeHint() +
      '<div class="row" style="margin-top:10px"><button class="btn" data-act="pr-release" data-id="' + esc(v.entry) + '" data-k="divert" data-l="Suricata auf Divert (IPS)">Rückgängig …</button></div>';
    return h + prMsg("divert") + "</div>";
  }
  function prIds() {
    var v = PR.d.idspol || {}, h = "";
    if (v.error || !v.ids) return '<div class="card"><h3>Suricata · Policies nach Ziel</h3><p class="muted">' + esc(v.error || "keine Daten") + "</p></div>";
    if (v.entry) {
      var done = v.reload && v.entry_t && v.reload.done >= v.entry_t;
      h += '<div class="card ok" data-supactive><div class="row sp"><span>' + chip("Aktiv", "ok") + " <b>Policies nach Ziel · " + esc(prLevel(v.level)) + "</b></span>" + chip(done ? "Wirkt" : "Lädt", done ? "ok" : "cy") + "</div>" +
        '<p class="muted" style="margin-top:8px" data-supload="' + (done ? "done" : "wait") + '">' + (done ? "Suricata hat die Regeln übernommen · " + esc(ago(v.reload.done)) : "Suricata lädt die Regeln im Hintergrund neu (ohne Unterbrechung, kann einige Minuten dauern). Bis dahin gelten die bisherigen.") + "</p>" +
        '<p class="tiny">' + (v.ours || []).length + " Policy(s) des DECK" + ((v.owner || []).length ? " · deine eigenen gehen vor: " + esc(v.owner.map(function (o) { return o.description || o.uuid; }).slice(0, 4).join(", ")) : "") + "</p>" +
        '<div class="row"><button class="btn sm" data-act="pr-release" data-id="' + esc(v.entry) + '" data-k="ids" data-l="Suricata-Policies des DECK (deine eigenen bleiben)">Rückgängig …</button></div></div>';
    }
    h += '<div class="card"><h3>Suricata · Policies nach Ziel</h3><div class="seg">' + PRL.map(function (l) { return '<button data-act="pr-slevel" data-l="' + l[0] + '" class="' + (l[0] === PR.slevel ? "on" : "") + '">' + l[1] + "</button>"; }).join("") + "</div>" +
      '<p class="tiny" style="margin-top:8px">' + esc(PRSUP[PR.slevel]) + "</p>";
    var p = PR.splan && PR.splan.level === PR.slevel ? PR.splan : null;
    if (!p) h += '<p class="muted">Vorschau lädt …</p>';
    else if (p.error) h += '<p class="warnline">' + esc(p.error) + "</p>";
    else {
      var ch = p.changes || [];
      h += '<div data-supplan>' + (ch.length ? ch.map(function (c) {
        var g = c.goal ? (PRGOALS[c.goal] || c.goal) : "unbekannt";
        if (c.kind === "del") return prFind("WEG", "warn", g, "Policy des DECK entfällt in dieser Stufe", ' data-supchange="del"');
        var b = c.body || {}, cs = (b.content || "").split(",").filter(Boolean),
          sev = cs.filter(function (x) { return x.indexOf("signature_severity.") === 0; }).map(function (x) { return x.split(".")[1]; }), conf = cs.filter(function (x) { return x.indexOf("confidence.") === 0; }).map(function (x) { return x.split(".")[1]; });
        return prFind(c.kind === "add" ? "Neu" : "Ändern", "cy", g + " · verwerfen", esc((sev.length ? "Schwere: " + sev.join("/") + " · Vertrauen: " + conf.join("/") : "alle Regeln der Regelsätze") + " · " + (b.rulesets || "").split(",").filter(Boolean).length + " Regelsatz/-sätze"), ' data-supchange="' + esc(c.kind) + '"');
      }).join("") : prFind("OK", "ok", "Nichts zu tun", "Die Suricata-Policies stehen schon so.")) + "</div>" +
        (p.notes || []).map(function (n) { return '<p class="tiny">' + esc(n) + "</p>"; }).join("") +
        '<p class="tiny">Nur Regeln, die heute melden, werden verworfen. Deine eigenen Policies und von Hand geänderte Regeln gehen vor. Suricata lädt ohne Neustart neu. Das kann einige Minuten dauern.</p>';
      if (ch.length) h += prModeHint() + '<div class="row" style="margin-top:10px"><button class="btn pri" data-act="pr-sapply"' + (PR.busy || !prModeOk() ? " disabled" : "") + ">" + (PR.busy ? "Setzt um …" : "Umsetzen …") + "</button></div>";
    }
    return h + prMsg("ids") + "</div>";
  }
  function prLoadPlan() {
    var z = PR.zone, l = PR.level; if (PR.planBusy === z + l) return; PR.planBusy = z + l;
    api("GET", "/api/protect/plan?zone=" + encodeURIComponent(z) + "&level=" + l).then(function (j) { return j.result || {}; }, function (e) { return { error: errMsg(e) }; })
      .then(function (p) { PR.planBusy = null; if (z === PR.zone && l === PR.level) { PR.plan = Object.assign({}, p, { zone: z, level: l }); if (S.mounted === "protect") updProtect(); } });
  }
  function prLoadIds() {
    var l = PR.slevel; if (PR.sBusy === l) return; PR.sBusy = l;
    api("GET", "/api/protect/ids?level=" + l).then(function (j) { return j.result || {}; }, function (e) { return { error: errMsg(e) }; })
      .then(function (p) { PR.sBusy = null; if (l === PR.slevel) { PR.splan = Object.assign({}, p, { level: l }); if (S.mounted === "protect") updProtect(); } });
  }
  function prDo(id, key, okText) {                         // the confirmed click: the firewall checks again and answers with an error when it says no
    PR.busy = true; PR.msg[key] = ""; updProtect();
    return api("POST", "/api/do", { id: id }).then(function () { toast(okText); }).catch(function (e) { PR.msg[key] = errMsg(e); toast(errMsg(e), true); })
      .then(function () { PR.busy = false; PR.plan = PR.splan = null; return loadProtect(); }).then(refresh);
  }
  function prSet(key, value, msgKey) {
    PR.msg[msgKey] = "";
    return api("POST", "/api/protect/set", { key: key, value: value }).catch(function (e) { PR.msg[msgKey] = errMsg(e); toast(errMsg(e), true); }).then(loadProtect);
  }
  function monSearch(v) { if (v) MON.f.q = v; else delete MON.f.q; monLoad(false); }
  function doThen(label, p, after) { return p.then(function () { toast(label); return refresh(); }).then(after || function () { }).catch(function (e) { toast(errMsg(e), true); }); }
  document.addEventListener("click", function (e) {
    var b = e.target.closest("[data-act]"); if (!b || !S.me && b.dataset.act !== "sheet-close") return;
    var a = b.dataset.act;
    if (a === "sheet-close") { if (e.target === b || b.classList.contains("btn")) dropSheet(); return; }
    if (a === "sheet-ok") { var o = S.sheet, f = $("#shF"), v = f ? f.value : ""; closeSheet(); if (o && o.onOk) o.onOk(v); return; }
    if (a === "go") { location.hash = "#" + b.dataset.v; return; }
    if (a === "refresh") { refresh().then(function () { toast("Aktualisiert"); }); if (S.mounted === "tasks") loadTasks(); return; }
    if (a === "analyze") { S.busy.analyze = true; S.analyzeFrom = (st() && st().last && st().last.t) || 0; S.fastUntil = Date.now() + 240000; update(); api("POST", "/api/analyze").then(function () { toast("Analyse gestartet"); tick(); }).catch(function (x) { S.busy.analyze = false; toast(errMsg(x), true); update(); }); return; }
    if (a === "hist") { var x = S.hist && S.hist[+b.dataset.i]; if (x) sheet({ title: (LEVEL[x.level] ? LEVEL[x.level][0] : "Fehler") + " · " + dayClock(x.t), html: "<p>" + esc(x.summary) + '</p><p class="tiny">' + esc(x.model || "") + " · " + Math.round((x.ms || 0) / 1000) + " s · Anlass: " + esc(x.why || "") + "</p>" }); return; }
    if (a === "prop-do" || a === "task-do" || a === "inv-do") {
      var id = b.dataset.id, p = waiting().filter(function (q) { return q.id === id; })[0], title = p ? propTitle(p) : (b.dataset.l || id);
      sheet({ title: "Ausführen?", html: "<p><b>" + esc(title) + "</b></p><p class=\"muted\">S.A.R.A.H. prüft vor der Ausführung alles noch einmal und baut zurück, wenn etwas nicht stimmt. Eine Woche lang kannst du ein Veto einlegen.</p>", ok: "Jetzt ausführen",
        onOk: function () { doThen("Ausgeführt", api("POST", "/api/do", { id: id }), function () { if (S.mounted === "tasks") loadTasks(); }); } }); return;
    }
    if (a === "prop-no") { var id2 = b.dataset.id; doThen("Abgelehnt", api("POST", "/api/dismiss", { id: id2 })); return; }
    if (a === "send-task") { sendTask(); return; }
    if (a === "chip") { var c = CHIPS[+b.dataset.i], ta = $("#taskText"); ta.value = c; ta.focus(); ta.setSelectionRange(c.length, c.length); return; }
    if (a === "mic") { dictate(); return; }

    if (a === "app-view") { APPV.view = b.dataset.v; updMonitor(); if (APPV.view === "dev") loadApps(); else monLoad(false); return; }
    if (a === "mon-range") { MON.range = +b.dataset.r; monSave(); monLoad(false); return; }
    if (a === "mon-f") { if (madd(b.dataset.k, b.dataset.v, b.dataset.no === "1")) { if (S.sheet) closeSheet(); monLoad(false); } return; }
    if (a === "mon-unf") { var ml = mparts(b.dataset.k); ml.splice(+b.dataset.i, 1); mset(b.dataset.k, ml); if (b.dataset.k === "q") $("#monQ").value = ""; monLoad(false); return; }
    if (a === "mon-turn") { var mt = mparts(b.dataset.k); mt[+b.dataset.i][1] = !mt[+b.dataset.i][1]; mset(b.dataset.k, mt); monLoad(false); return; }
    if (a === "mon-fw") {
      var fv = b.dataset.v, fl = MON.fw.length ? MON.fw.slice() : MON.src.map(function (x) { return x.id; }), fi = fl.indexOf(fv);
      if (!fv) fl = []; else if (fi < 0) fl.push(fv); else if (fl.length > 1) fl.splice(fi, 1);
      MON.fw = fl.length === MON.src.length ? [] : fl; monLoad(false); return;
    }
    if (a === "mon-add") { MP = MP ? null : { k: "", no: false, v: "" }; updMonitor(); return; }
    if (a === "mon-field") { MP = { k: b.dataset.k, no: MP.no, v: "" }; updMonitor(); if ($("#monV")) $("#monV").focus(); return; }
    if (a === "mon-no") { MP.no = b.dataset.v === "1"; updMonitor(); return; }
    if (a === "mon-off") { if (madd(MP.k, b.dataset.v, MP.no)) { MP.v = ""; monLoad(false); } return; }
    if (a === "mon-own") { monOwn(); return; }
    if (a === "mon-clear") { MON.f = {}; $("#monQ").value = ""; monLoad(false); return; }
    if (a === "mon-more") { monLoad(true); return; }
    if (a === "mon-live") { MON.live = !MON.live; updMonitor(); monTimer(); return; }
    if (a === "mon-row") { monDetail(b.dataset.id, b.dataset.fw); return; }
    if (a === "pr-tab") { PR.tab = b.dataset.t; prSave(); updProtect(); return; }
    if (a === "pr-level") { PR.level = b.dataset.l; PR.msg.profile = ""; updProtect(); return; }
    if (a === "pr-slevel") { PR.slevel = b.dataset.l; PR.msg.ids = ""; updProtect(); return; }
    if (a === "pr-apply") { var pz = PR.zone, pl = PR.level, pp = PR.plan || {};
      sheet({ title: "Schutzprofil umsetzen?", html: "<p><b>" + esc(pp.title || "Schutzprofil " + prLevel(pl) + " für " + prZoneName(pz)) + "</b></p><p>" + (pp.changes || []).length + " Änderung(en) wie in der Vorschau.</p>" +
        '<p class="muted">Die Firewall prüft alles noch einmal (auch den Speicher). Ändert sich danach etwas an den Leitungen, nimmt sie alles wieder zurück. „Rückgängig“ entfernt Listen und Regeln des Profils.</p>', ok: "Jetzt umsetzen",
        onOk: function () { prDo("prf:" + pz + ":" + pl, "profile", "Schutzprofil umgesetzt"); } }); return; }
    if (a === "pr-sapply") { var sl = PR.slevel;
      sheet({ title: "Suricata-Policies umsetzen?", html: "<p><b>Policies nach Ziel · " + esc(prLevel(sl)) + "</b></p><p class=\"muted\">Die Policies des DECK werden gespeichert und die Regeln ohne Neustart neu geladen (kann einige Minuten dauern, bis dahin gelten die bisherigen). Deine eigenen Policies bleiben und gehen vor.</p>", ok: "Jetzt umsetzen",
        onOk: function () { prDo("sup:" + sl, "ids", "Suricata-Policies gespeichert"); } }); return; }
    if (a === "pr-release") { var prid = b.dataset.id, pk = b.dataset.k;
      sheet({ title: "Rückgängig machen?", html: "<p><b>" + esc(b.dataset.l) + "</b></p><p class=\"muted\">Die Firewall entfernt, was das DECK dafür angelegt hat, und stellt den vorherigen Stand her.</p>", ok: "Ja, zurücknehmen", danger: true,
        onOk: function () { PR.msg[pk] = ""; api("POST", "/api/release", { id: prid }).then(function () { toast("Zurückgenommen"); }).catch(function (e) { PR.msg[pk] = errMsg(e); toast(errMsg(e), true); }).then(function () { PR.plan = PR.splan = null; return loadProtect(); }).then(refresh); } }); return; }
    if (a === "iseg") { INC.tab = b.dataset.t; INC.open = null; updIncidents(); return; }
    if (a === "inc-open") { INC.open = INC.open === b.dataset.id ? null : b.dataset.id; updIncidents(); return; }
    if (a === "inc-case") { doThen("Gespeichert", api("POST", "/api/incident/case", { ip: b.dataset.ip, status: b.dataset.st, until: +b.dataset.until }), loadIncidents); return; }
    if (a === "inc-norm") { b.disabled = true; doThen("Als normal markiert", api("POST", "/api/incident/normal", { ip: b.dataset.ip, name: b.dataset.name }), loadIncidents); return; }
    if (a === "inc-hand") { b.disabled = true; doThen("An S.A.R.A.H. übergeben", api("POST", "/api/incident/handover", { ip: b.dataset.ip }), loadIncidents); return; }
    if (a === "inc-note") { var nt = ($("#incNote") || {}).value || ""; if (!nt.trim()) return; doThen("Notiz gespeichert", api("POST", "/api/incident/note", { ip: b.dataset.ip, text: nt.trim() }), loadIncidents); return; }
    if (a === "inv-now") { var ip = $("#invIp").value.trim(); if (!ip) { $("#invIp").focus(); return; } doThen("Untersuchung eingeplant", api("POST", "/api/inv/now", { ip: ip }), function () { $("#invIp").value = ""; S.fastUntil = Date.now() + 300000; }); return; }
    if (a === "imp-ask") { var im = st().improve[+b.dataset.i]; location.hash = "#tasks"; setTimeout(function () { var t2 = $("#taskText"); if (t2) { t2.value = "Erkläre mir und prüfe: " + im.title; t2.focus(); } }, 50); return; }
    if (a === "release") { var rid = b.dataset.id; sheet({ title: b.textContent.trim() === "Veto" ? "Veto einlegen?" : "Rückgängig machen?", html: "<p><b>" + esc(b.dataset.l) + "</b></p><p class=\"muted\">Die Änderung wird zurückgenommen.</p>", ok: "Ja, zurücknehmen", danger: true,
      onOk: function () { doThen("Zurückgenommen", api("POST", "/api/release", { id: rid })); } }); return; }
    if (a === "noaus") { sheet({ title: "Not-Aus", html: "<p>Alle aktiven Eingriffe werden aufgehoben und alle Fähigkeiten ausgeschaltet.</p><p class=\"muted\">Zur Bestätigung tippe <b>NOT-AUS</b>.</p>", field: { placeholder: "NOT-AUS", valid: function (v) { return v.trim().toUpperCase() === "NOT-AUS"; } }, ok: "Not-Aus auslösen", danger: true,
      onOk: function () { doThen("Not-Aus ausgelöst", api("POST", "/api/noaus", { confirm: true })); } }); return; }
    if (a === "pin-trust") { sheet({ title: "Zertifikat bestätigen", html: "<p>SC Manager vertraut ab jetzt dem Zertifikat, das die Firewall <b>gerade</b> zeigt. Tu das nur, wenn du es selbst geändert hast (z. B. neu installiert oder Zertifikat erneuert).</p><p class=\"muted\">Zur Bestätigung dein Passwort:</p>", field: { type: "password", placeholder: "Passwort", valid: function (v) { return v.length >= 8; } }, ok: "Vertrauen", danger: true,
      onOk: function (pw) { doThen("Zertifikat bestätigt", api("POST", "/api/pin/trust", { password: pw })); } }); return; }
    if (a === "push-on") { pushOn().then(function () { toast("Meldungen sind an"); return refresh(); }).then(refreshPush).catch(function (x) { toast(errMsg(x), true); refreshPush(); }); return; }
    if (a === "push-off") { pushOff().then(function () { toast("Meldungen sind aus"); return refresh(); }).then(refreshPush).catch(function (x) { toast(errMsg(x), true); }); return; }
    if (a === "push-test") { api("POST", "/api/push/test").then(function (j) { toast(j.sent ? "Test gesendet" : "Kein Gerät hat es erhalten" + (j.errors && j.errors.length ? " (" + j.errors[0] + ")" : ""), !j.sent); }).catch(function (x) { toast(errMsg(x), true); }); return; }
    if (a === "lvl") { savePrefs({ level: b.dataset.l }); return; }
    if (a === "install") { var ev = S.installEvt; S.installEvt = null; ev.prompt(); updMore(); return; }
    if (a === "logout") { api("POST", "/api/logout").then(function () { try { localStorage.removeItem("sarah.last"); } catch (x) { /* private mode */ } location.reload(); }); return; }
  });
  document.addEventListener("change", function (e) {
    var t = e.target;
    if (t.dataset.pref === "quiet") { savePrefs({ quiet: { on: t.checked } }); }
    else if (t.dataset.pref) { var ev = {}; ev[t.dataset.pref] = t.checked; savePrefs({ events: ev }); }
    else if (t.dataset.q) { var q = {}; q[t.dataset.q] = t.value; savePrefs({ quiet: q }); }
    else if (t.id === "prZone") { PR.zone = t.value; PR.msg.profile = ""; t.blur(); updProtect(); }
    else if (t.id === "appDev") { APPV.open = t.value; APPV.det = null; t.blur(); updApps(); appDetail(t.value); }
    else if (t.dataset.pskip != null) { var off = $$("[data-pskip]").filter(function (x) { return !x.checked; }).map(function (x) { return x.dataset.pskip; }); prSet("pskip", off.length ? off.join(",") : "none", "sel"); }
    else if (t.dataset.ui) { UI[t.dataset.ui] = t.checked; saveUi(); if (t.dataset.ui === "calm" && S.core) S.core.pause(UI.calm); }
  });
  document.addEventListener("keydown", function (e) {
    if (e.key === "Enter" && (e.ctrlKey || e.metaKey) && e.target.id === "taskText") sendTask();
    if (e.key === "Enter" && e.target.id === "invIp") { var b = $("[data-act=inv-now]"); if (b) b.click(); }
  });
  window.addEventListener("beforeinstallprompt", function (e) { e.preventDefault(); S.installEvt = e; if (S.mounted === "more") updMore(); });

  /* ---- the manager's page: show(page) puts one of these views into HOST.el, leave() ends it (timers, sphere) */
  var PAGES = { core: ["core"], incidents: ["incidents"], probe: ["insight", function () { S.insightTab = "inv"; }], better: ["insight", function () { S.insightTab = "imp"; }], actions: ["actions"], protect: ["protect"],
    threat: ["monitor", kind("threat")], app: ["monitor", kind("app")], traffic: ["monitor", kind("traffic")], system: ["monitor", kind("system")],
    note: ["more", function () { S.part = "note"; }], link: ["more", function () { S.part = "link"; }], look: ["more", function () { S.part = "app"; }] };
  function kind(k) { return function () { if (MON.kind !== k) { MON.kind = k; MP = null; mset("action", mparts("action").map(function (x) { return [(k === "threat" ? { pass: "allowed", block: "blocked" } : { allowed: "pass", blocked: "block" })[x[0]] || x[0], x[1]]; })); MON.rows = []; MON.sum = null; monSave(); } }; }
  function embed(host) {
    HOST = host; var on = "", going = false;
    try { S.fw = localStorage.getItem("sarah.fw") || ""; } catch (e) { S.fw = ""; }
    try { var c = JSON.parse(localStorage.getItem("sarah.last") || "null"); if (c && c.data) { S.data = c.data; S.cached = true; S.skew = c.data.now - Date.now() / 1000; } } catch (e) { /* no cache */ }
    if ("serviceWorker" in navigator && window.isSecureContext) navigator.serviceWorker.register("/sw.js").catch(function () { /* the app works without it */ });
    return {
      has: function (p) { return !!PAGES[p]; }, page: function () { return on; }, state: function () { return S.data; }, sources: function () { return MON.src.length; }, waiting: function () { return waiting().length; }, open: function () { var s = st(); return s && s.open_incident ? 1 : 0; },
      start: function () { if (going) return; going = S.me = true; tick(); },
      stop: function () { stopTimers(); going = S.me = false; closeSheet(); },
      show: function (p) { if (on === p) return; if (on) this.leave(); PAGES[p][1] && PAGES[p][1](); on = p; HOST.el.classList.add("sv"); mount(PAGES[p][0]); update(); },
      leave: function () { if (!on) return; unmountView(); clearTimeout(INC.timer); clearTimeout(MON.timer); S.mounted = null; on = ""; HOST.el.classList.remove("wide", "sv"); },
      redraw: function () { if (on) update(); }, choose: choose
    };
  }
  window.Sarah = embed;
})();
