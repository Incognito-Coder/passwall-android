var cachedApps = [];
var cachedNodes = [];
var cachedSubs = [];
var cachedClientsData = null;
var clientFilterType = "all";
var clientsReqSeq = 0;
var flushingClients = false;
var selectedUIDMap = {};
var geoviewFile = "geosite";
var geoviewTagsData = null;
var geoviewSelectedTag = "";
var geoviewSelectedAttr = "";
var geoviewBrowseData = null;
var geoviewOffset = 0;
var geoviewLimit = 80;
var geoviewTagsReqSeq = 0;
var geoviewBrowseReqSeq = 0;
var geoviewLookupReqSeq = 0;
var subInitialized = false;
var dnsInitialized = false;
var settingsInitialized = false;
var checkingConn = false;
var connCheckedOnce = false;
var currentEditTab = "visual";
var editingBaseOutbound = null;

function safeJSONParse(text) {
  try { return JSON.parse(text); } catch (e) { return null; }
}

function parseErrMsg(text, fallback) {
  var obj = safeJSONParse(text);
  if (obj && obj.error) return String(obj.error);
  return text || fallback || "Request failed";
}

function req(method, url, body, cb) {
  var xhr = new XMLHttpRequest();
  xhr.open(method, url, true);
  if (body) { xhr.setRequestHeader("Content-Type", "application/json"); }
  xhr.onreadystatechange = function () {
    if (xhr.readyState === 4) { cb(xhr.status, xhr.responseText); }
  };
  xhr.send(body ? JSON.stringify(body) : null);
}

var toastTimer = null;
function showMsg(txt) {
  var el = document.getElementById("toast");
  if (!el) return;
  if (toastTimer) { clearTimeout(toastTimer); toastTimer = null; }
  el.textContent = txt ? String(txt) : "";
  if (txt) {
    toastTimer = setTimeout(function () {
      el.textContent = "";
      toastTimer = null;
    }, 4500);
  }
}

function showTab(name) {
  var tabs = ["status", "nodes", "clients", "dns", "geo", "apps", "config", "settings", "logs"];
  for (var i = 0; i < tabs.length; i++) {
    var t = tabs[i];
    var tabEl = document.getElementById("t-" + t);
    var panelEl = document.getElementById("p-" + t);
    if (tabEl) tabEl.className = (t === name) ? "tab active" : "tab";
    if (panelEl) panelEl.className = (t === name) ? "card" : "card hidden";
  }
  var activeTabEl = document.getElementById("t-" + name);
  if (activeTabEl && activeTabEl.parentNode && activeTabEl.parentNode.scrollWidth > activeTabEl.parentNode.clientWidth) {
    var nav = activeTabEl.parentNode;
    nav.scrollLeft = Math.max(0, activeTabEl.offsetLeft - (nav.clientWidth - activeTabEl.offsetWidth) / 2);
  }
  if (name === "status" || name === "nodes") { refreshStatus(); }
  if (name === "clients") { loadClients(); }
  if (name === "dns") { loadDNS(); }
  if (name === "geo") { loadGeo(); }
  if (name === "apps") { loadApps(); }
  if (name === "config") { loadConfig(); }
  if (name === "settings") { loadSettings(); }
  if (name === "logs") { loadLogs(); }
  schedulePoll();
}

function setDNSField(id, val) {
  document.getElementById(id).value = val;
}

function applyDNSUI(d) {
  if (!d) return;
  document.getElementById("dnsRemoteInput").value = d.remote_dns || "tcp://1.1.1.1";
  document.getElementById("dnsDirectInput").value = d.direct_dns || "1.1.1.1";
  var fallbackQS = d.query_strategy || "UseIPv4";
  document.getElementById("dnsRemoteStrategySel").value = d.remote_query_strategy || fallbackQS;
  document.getElementById("dnsDirectStrategySel").value = d.direct_query_strategy || fallbackQS;
  document.getElementById("dnsRedirectChk").checked = (d.dns_redirect !== false);
}

function loadDNS() {
  req("GET", "/api/dns", null, function (code, text) {
    if (code !== 200) { return; }
    var d = safeJSONParse(text);
    if (!d) { return; }
    applyDNSUI(d);
    dnsInitialized = true;
  });
}

function saveDNS() {
  var r = document.getElementById("dnsRemoteInput").value;
  var d = document.getElementById("dnsDirectInput").value;
  var rs = document.getElementById("dnsRemoteStrategySel").value;
  var ds = document.getElementById("dnsDirectStrategySel").value;
  var rd = document.getElementById("dnsRedirectChk").checked;
  var combined = (rs === ds) ? rs : "UseIP";
  showMsg("Applying DNS settings and reloading engine...");
  req("POST", "/api/dns", {
    remote_dns: r,
    direct_dns: d,
    query_strategy: combined,
    remote_query_strategy: rs,
    direct_query_strategy: ds,
    dns_redirect: rd
  }, function (code, text) {
    if (code === 200) {
      showMsg("DNS updated and proxy engine restarted.");
      refreshStatus();
    } else {
      var err = {};
      try { err = JSON.parse(text); } catch (e) { }
      showMsg("DNS error: " + (err.error || text));
    }
  });
}

var GEO_PRESETS = {
  chocolate4u: {
    label: "Chocolate4U/Iran-v2ray-rules",
    shortLabel: "Chocolate4U",
    geoip: "https://github.com/Chocolate4U/Iran-v2ray-rules/releases/latest/download/geoip.dat",
    geosite: "https://github.com/Chocolate4U/Iran-v2ray-rules/releases/latest/download/geosite.dat"
  },
  fdeghy: {
    label: "FDeghy/Iran-v2ray-rules",
    shortLabel: "FDeghy",
    geoip: "https://github.com/FDeghy/Iran-v2ray-rules/releases/latest/download/geoip.dat",
    geosite: "https://github.com/FDeghy/Iran-v2ray-rules/releases/latest/download/geosite.dat"
  },
  loyalsoldier: {
    label: "Loyalsoldier/v2ray-rules-dat",
    shortLabel: "Loyalsoldier",
    geoip: "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat",
    geosite: "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat"
  }
};
var installedGeoSource = "";

function normalizeGeoPresetKey(preset) {
  var k = String(preset || "").toLowerCase().trim();
  if (k === "iran") return "chocolate4u";
  if (k === "v2fly") return "loyalsoldier";
  if (GEO_PRESETS[k]) return k;
  if (k === "custom") return "custom";
  return "";
}

function geoSourceLabel(key) {
  var norm = normalizeGeoPresetKey(key);
  if (norm && GEO_PRESETS[norm]) return GEO_PRESETS[norm].label;
  if (norm === "custom") return "Custom URLs";
  return "Default";
}

function detectGeoPresetFromInputs() {
  var ipEl = document.getElementById("geoIpUrlInput");
  var siteEl = document.getElementById("geoSiteUrlInput");
  var ipUrl = ipEl ? ipEl.value.trim() : "";
  var siteUrl = siteEl ? siteEl.value.trim() : "";
  var keys = ["chocolate4u", "fdeghy", "loyalsoldier"];
  for (var i = 0; i < keys.length; i++) {
    var k = keys[i];
    if (ipUrl === GEO_PRESETS[k].geoip && siteUrl === GEO_PRESETS[k].geosite) {
      return k;
    }
  }
  return "custom";
}

function syncGeoSourceSelection() {
  var selected = detectGeoPresetFromInputs();
  var selEl = document.getElementById("geoSourceSel");
  if (selEl) { selEl.value = selected; }

  var keys = ["chocolate4u", "fdeghy", "loyalsoldier"];
  for (var i = 0; i < keys.length; i++) {
    var k = keys[i];
    var btn = document.getElementById("geoPreset-" + k);
    if (btn) {
      btn.className = (selected === k) ? "btn-sm btn-active" : "btn-sm";
    }
  }

  var hintEl = document.getElementById("geoSourceHint");
  var updBtn = document.getElementById("btnUpdateGeo");
  var instNorm = normalizeGeoPresetKey(installedGeoSource);
  var switching = !!(instNorm && selected !== instNorm);
  if (hintEl) {
    if (switching && selected !== "custom") {
      hintEl.className = "node-sub-prose mb-8";
      hintEl.innerHTML = esc(geoSourceLabel(instNorm)) + " &rarr; <b>" + esc(geoSourceLabel(selected)) + "</b>";
    } else {
      hintEl.className = "node-sub-prose mb-8 hidden";
      hintEl.innerHTML = "";
    }
  }
  if (updBtn && !updBtn.disabled) {
    updBtn.innerHTML = switching ? "Switch &amp; Update Geo Files" : "Update Geo Files";
  }
}

function loadGeo() {
  req("GET", "/api/geo", null, function (code, text) {
    if (code !== 200) { return; }
    var d = safeJSONParse(text);
    if (!d) { return; }
    document.getElementById("geoDomainStrategySel").value = d.domain_strategy || "IPIfNonMatch";
    document.getElementById("geoDomainMatcherSel").value = d.domain_matcher || "hybrid";
    document.getElementById("geoBypassIranChk").checked = (d.bypass_iran !== false);
    document.getElementById("geoBypassCNChk").checked = (d.bypass_cn !== false);
    document.getElementById("geoBlockAdsChk").checked = (d.block_ads !== false);

    document.getElementById("geoDirectDomains").value = (d.direct_domains || []).join("\n");
    document.getElementById("geoDirectIPs").value = (d.direct_ips || []).join("\n");
    document.getElementById("geoProxyDomains").value = (d.proxy_domains || []).join("\n");
    document.getElementById("geoProxyIPs").value = (d.proxy_ips || []).join("\n");
    document.getElementById("geoBlockDomains").value = (d.block_domains || []).join("\n");
    document.getElementById("geoBlockIPs").value = (d.block_ips || []).join("\n");

    document.getElementById("geoIpUrlInput").value = d.geoip_url || "";
    document.getElementById("geoSiteUrlInput").value = d.geosite_url || "";
    var geoInsEl = document.getElementById("geoInsecureChk");
    if (geoInsEl) geoInsEl.checked = !!d.insecure;

    installedGeoSource = d.installed_geo_source || d.geo_source || "";
    var badgeEl = document.getElementById("geoSourceBadge");
    if (badgeEl) {
      var instKey = normalizeGeoPresetKey(installedGeoSource);
      var shortLbl = (instKey && GEO_PRESETS[instKey]) ? GEO_PRESETS[instKey].shortLabel : geoSourceLabel(instKey);
      badgeEl.innerHTML = "Installed: " + esc(shortLbl);
    }
    syncGeoSourceSelection();

    var assetDir = (d.assets && d.assets.asset_dir) || "";
    document.getElementById("geoAssetMeta").innerHTML =
      "Last updated: " + esc(d.last_geo_update || "Never") + (assetDir ? (" | Path: " + esc(assetDir)) : "");

    var ipBox = document.getElementById("geoipStatus");
    if (ipBox) {
      if (d.assets && d.assets.geoip && d.assets.geoip.exists) {
        ipBox.innerHTML = esc(d.assets.geoip.size_formatted) + "<br><span class=\"text-muted\">" + esc(d.assets.geoip.mod_time) + "</span>";
      } else {
        ipBox.innerHTML = "<span class=\"text-danger\">Not installed</span>";
      }
    }

    var siteBox = document.getElementById("geositeStatus");
    if (siteBox) {
      if (d.assets && d.assets.geosite && d.assets.geosite.exists) {
        siteBox.innerHTML = esc(d.assets.geosite.size_formatted) + "<br><span class=\"text-muted\">" + esc(d.assets.geosite.mod_time) + "</span>";
      } else {
        siteBox.innerHTML = "<span class=\"text-danger\">Not installed</span>";
      }
    }
    if (!geoviewTagsData) {
      loadGeoviewTags(false);
    }
  });
}

function parseLines(id) {
  var val = document.getElementById(id).value;
  var arr = val.split("\n");
  var out = [];
  for (var i = 0; i < arr.length; i++) {
    var s = arr[i].trim();
    if (s) { out.push(s); }
  }
  return out;
}

function saveGeo() {
  var selEl = document.getElementById("geoSourceSel");
  var body = {
    domain_strategy: document.getElementById("geoDomainStrategySel").value,
    domain_matcher: document.getElementById("geoDomainMatcherSel").value,
    bypass_iran: document.getElementById("geoBypassIranChk").checked,
    bypass_cn: document.getElementById("geoBypassCNChk").checked,
    block_ads: document.getElementById("geoBlockAdsChk").checked,
    direct_domains: parseLines("geoDirectDomains"),
    direct_ips: parseLines("geoDirectIPs"),
    proxy_domains: parseLines("geoProxyDomains"),
    proxy_ips: parseLines("geoProxyIPs"),
    block_domains: parseLines("geoBlockDomains"),
    block_ips: parseLines("geoBlockIPs"),
    geo_source: selEl ? selEl.value : "",
    geoip_url: document.getElementById("geoIpUrlInput").value.trim(),
    geosite_url: document.getElementById("geoSiteUrlInput").value.trim(),
    insecure: !!(document.getElementById("geoInsecureChk") && document.getElementById("geoInsecureChk").checked)
  };
  showMsg("Saving geo routing rules and updating engine...");
  req("POST", "/api/geo", body, function (code, text) {
    if (code === 200) {
      showMsg("Geo rules updated and proxy engine restarted.");
      loadGeo();
      refreshStatus();
    } else {
      var err = {};
      try { err = JSON.parse(text); } catch (e) { }
      showMsg("Geo rules error: " + (err.error || text));
    }
  });
}

function saveGeoSource() {
  var selEl = document.getElementById("geoSourceSel");
  var body = {
    geo_source: selEl ? selEl.value : "",
    geoip_url: document.getElementById("geoIpUrlInput").value.trim(),
    geosite_url: document.getElementById("geoSiteUrlInput").value.trim(),
    insecure: !!(document.getElementById("geoInsecureChk") && document.getElementById("geoInsecureChk").checked)
  };
  showMsg("Saving geo ruleset source URLs...");
  req("POST", "/api/geo", body, function (code, text) {
    if (code === 200) {
      showMsg("Geo source URLs saved.");
      loadGeo();
      refreshStatus();
    } else {
      var err = {};
      try { err = JSON.parse(text); } catch (e) { }
      showMsg("Geo source error: " + (err.error || text));
    }
  });
}

function updateGeoDatabases() {
  var btn = document.getElementById("btnUpdateGeo");
  if (btn) { btn.disabled = true; }
  var selEl = document.getElementById("geoSourceSel");
  var srcVal = selEl ? selEl.value : "";
  showMsg("Downloading GeoIP and GeoSite databases (" + geoSourceLabel(srcVal) + ") over direct WAN...");
  var body = {
    geo_source: srcVal,
    geoip_url: document.getElementById("geoIpUrlInput").value.trim(),
    geosite_url: document.getElementById("geoSiteUrlInput").value.trim(),
    insecure: !!(document.getElementById("geoInsecureChk") && document.getElementById("geoInsecureChk").checked)
  };
  req("POST", "/api/geo/update", body, function (code, text) {
    if (btn) { btn.disabled = false; }
    syncGeoSourceSelection();
    if (code === 200) {
      var res = {};
      try { res = JSON.parse(text); } catch (e) { }
      showMsg("Geo databases updated (" + geoSourceLabel(res.installed_geo_source || srcVal) + ").");
      geoviewTagsData = null;
      geoviewSelectedTag = "";
      geoviewSelectedAttr = "";
      geoviewBrowseData = null;
      geoviewOffset = 0;
      renderGeoviewEmptyEntries("Select a category on the left or run Lookup above.");
      loadGeo();
      refreshStatus();
    } else {
      var err = {};
      try { err = JSON.parse(text); } catch (e) { }
      showMsg("Geo update error: " + (err.error || text));
    }
  });
}

function onGeoSourceSelect(val) {
  if (val === "custom") {
    syncGeoSourceSelection();
    var ipEl = document.getElementById("geoIpUrlInput");
    if (ipEl) { ipEl.focus(); }
    return;
  }
  setGeoPreset(val);
}

function setGeoPreset(preset) {
  var key = normalizeGeoPresetKey(preset);
  if (key && GEO_PRESETS[key]) {
    document.getElementById("geoIpUrlInput").value = GEO_PRESETS[key].geoip;
    document.getElementById("geoSiteUrlInput").value = GEO_PRESETS[key].geosite;
  }
  syncGeoSourceSelection();
}

function checkConn() {
  if (checkingConn) { return; }
  checkingConn = true;
  var gEl = document.getElementById("connGoogle");
  var ghEl = document.getElementById("connGithub");
  var btn = document.getElementById("btnCheckConn");
  if (gEl) { gEl.className = "conn-pill conn-wait"; gEl.innerHTML = "Google: ..."; }
  if (ghEl) { ghEl.className = "conn-pill conn-wait"; ghEl.innerHTML = "GitHub: ..."; }
  if (btn) { btn.disabled = true; }

  req("GET", "/api/connectivity", null, function (code, text) {
    checkingConn = false;
    if (btn) { btn.disabled = false; }
    if (code !== 200) {
      if (gEl) { gEl.className = "conn-pill conn-err"; gEl.innerHTML = "Google: Fail"; }
      if (ghEl) { ghEl.className = "conn-pill conn-err"; ghEl.innerHTML = "GitHub: Fail"; }
      return;
    }
    var res = safeJSONParse(text);
    if (!res) {
      if (gEl) { gEl.className = "conn-pill conn-err"; gEl.innerHTML = "Google: Fail"; }
      if (ghEl) { ghEl.className = "conn-pill conn-err"; ghEl.innerHTML = "GitHub: Fail"; }
      return;
    }
    if (gEl) {
      if (res.google && res.google.reachable) {
        gEl.className = "conn-pill conn-ok";
        gEl.innerHTML = "Google: " + res.google.latency_ms + "ms";
      } else {
        gEl.className = "conn-pill conn-err";
        gEl.innerHTML = "Google: " + ((res.google && res.google.status) || "Fail");
      }
    }
    if (ghEl) {
      if (res.github && res.github.reachable) {
        ghEl.className = "conn-pill conn-ok";
        ghEl.innerHTML = "GitHub: " + res.github.latency_ms + "ms";
      } else {
        ghEl.className = "conn-pill conn-err";
        ghEl.innerHTML = "GitHub: " + ((res.github && res.github.status) || "Fail");
      }
    }
  });
}

function toggleLocalhostProxy(checked) {
  showMsg((checked ? "Enabling" : "Disabling") + " localhost proxy...");
  req("POST", "/api/localhost_proxy", { localhost_proxy: checked }, function (code, text) {
    if (code === 200) {
      showMsg("Localhost proxy " + (checked ? "enabled." : "disabled."));
    } else {
      showMsg("Error setting localhost proxy: " + parseErrMsg(text));
    }
    refreshStatus();
  });
}

function toggleAllowInsecureVless(checked) {
  showMsg((checked ? "Enabling" : "Disabling") + " VLESS without TLS/encryption bypass...");
  req("POST", "/api/vless_insecure", { allow_insecure_vless: !!checked }, function (code, text) {
    if (code === 200) {
      showMsg("VLESS without TLS/encryption bypass " + (checked ? "enabled." : "disabled."));
      refreshStatus();
    } else {
      var err = text;
      try { err = JSON.parse(text).error || text; } catch (e) { }
      showMsg("Error updating VLESS switcher: " + err);
      refreshStatus();
    }
  });
}

function setAllowInsecureVless(val) {
  var el = document.getElementById("allowInsecureVlessChk");
  if (el) { el.checked = !!val; }
  toggleAllowInsecureVless(!!val);
}

function refreshStatus() {
  req("GET", "/api/status", null, function (code, text) {
    if (code !== 200) { return; }
    var d = safeJSONParse(text);
    if (!d) { return; }
    var b = document.getElementById("statusBadge");
    b.innerHTML = d.running ? "RUNNING" : "STOPPED";
    b.className = d.running ? "badge on" : "badge off";
    document.getElementById("modVerBadge").innerHTML = esc(d.module_version || "v1.3.1");
    document.getElementById("metaLine").innerHTML =
      "Xray: " + esc(d.xray_version || "Unknown") + " | Netfilter: " + esc(d.net_mode) + " | PID: " + d.daemon_pid;

    // Battery & Resource Metrics
    var batText = (typeof d.battery_pct === "number" && d.battery_pct >= 0) ? (d.battery_pct + "%") : "N/A";
    var batStatus = d.battery_status ? (" (" + esc(d.battery_status) + ")") : "";
    var elBat = document.getElementById("statBattery");
    if (elBat) elBat.innerHTML = "Battery: " + batText + batStatus;
    var elCardBat = document.getElementById("statCardBattery");
    if (elCardBat) elCardBat.innerHTML = batText;
    var elCardBatSt = document.getElementById("statCardBatteryStatus");
    if (elCardBatSt) elCardBatSt.innerHTML = "Status: " + esc(d.battery_status || "Standard");

    var modCPU = (typeof d.module_cpu === "number") ? (d.module_cpu.toFixed(1) + "%") : "--";
    var modRAM = d.module_ram_str || "--";
    var elMod = document.getElementById("statModule");
    if (elMod) elMod.innerHTML = "Module: " + modCPU + " | " + modRAM;
    var elCardModCPU = document.getElementById("statCardModuleCPU");
    if (elCardModCPU) elCardModCPU.innerHTML = "CPU: " + modCPU;
    var elCardModRAM = document.getElementById("statCardModuleRAM");
    if (elCardModRAM) elCardModRAM.innerHTML = "RAM: " + modRAM + " (PID " + d.daemon_pid + ")";

    var xrayRunning = (d.xray_pid > 0);
    var xrayCPU = xrayRunning ? ((typeof d.xray_cpu === "number") ? (d.xray_cpu.toFixed(1) + "%") : "--") : "Stopped";
    var xrayRAM = xrayRunning ? (d.xray_ram_str || "--") : "0 B";
    var elXray = document.getElementById("statXray");
    if (elXray) elXray.innerHTML = "Xray: " + xrayCPU + " | " + xrayRAM;
    var elCardXrayCPU = document.getElementById("statCardXrayCPU");
    if (elCardXrayCPU) elCardXrayCPU.innerHTML = "CPU: " + xrayCPU;
    var elCardXrayRAM = document.getElementById("statCardXrayRAM");
    if (elCardXrayRAM) elCardXrayRAM.innerHTML = "RAM: " + xrayRAM + (xrayRunning ? (" (PID " + d.xray_pid + ")") : "");

    var elCardPIDs = document.getElementById("statCardPIDs");
    if (elCardPIDs) elCardPIDs.innerHTML = "M:" + d.daemon_pid + " | X:" + (d.xray_pid || "--");
    var elCardNet = document.getElementById("statCardNetMode");
    if (elCardNet) elCardNet.innerHTML = esc(d.net_mode || "--");

    var tr = d.traffic || {};
    var elNetIn = document.getElementById("statCardNetIn");
    var elNetInTot = document.getElementById("statCardNetInTotal");
    var elNetOut = document.getElementById("statCardNetOut");
    var elNetOutTot = document.getElementById("statCardNetOutTotal");
    var elNetIfs = document.getElementById("statCardNetIfs");
    if (elNetIn) elNetIn.innerHTML = esc(tr.rx_speed_str || "0 B/s");
    if (elNetInTot) elNetInTot.innerHTML = "Total: " + esc(tr.rx_total_str || "0 B");
    if (elNetOut) elNetOut.innerHTML = esc(tr.tx_speed_str || "0 B/s");
    if (elNetOutTot) elNetOutTot.innerHTML = "Total: " + esc(tr.tx_total_str || "0 B");
    if (elNetIfs) {
      var ifList = tr.interfaces || [];
      elNetIfs.innerHTML = ifList.length ? esc(ifList.join(", ")) : (tr.available ? "Idle" : "N/A");
    }

    var elCardNode = document.getElementById("statCardActiveNode");
    if (elCardNode) {
      var actNode = null;
      var nds = d.nodes || [];
      for (var ni = 0; ni < nds.length; ni++) {
        if (nds[ni].id === d.active_node) { actNode = nds[ni]; break; }
      }
      if (actNode) {
        var lat = (actNode.latency_ms > 0) ? (actNode.latency_ms + " ms") : "--";
        elCardNode.innerHTML = "<b>" + esc(actNode.name) + "</b> &bull; " +
          esc(actNode.protocol.toUpperCase()) + " &bull; " + esc(actNode.address) + ":" + actNode.port +
          " &bull; Latency: " + lat;
      } else {
        elCardNode.innerHTML = '<span class="text-warn">No proxy node currently active</span>';
      }
    }

    var chk = document.getElementById("localhostProxyChk");
    if (chk) {
      chk.checked = (d.localhost_proxy !== false);
    }

    var vlessChk = document.getElementById("allowInsecureVlessChk");
    if (vlessChk) {
      vlessChk.checked = !!d.allow_insecure_vless;
    }
    var vlessAlert = document.getElementById("vlessInsecureAlert");
    if (vlessAlert) {
      vlessAlert.className = (d.vless_insecure_needed && !d.allow_insecure_vless) ? "alert-warn" : "alert-warn hidden";
    }

    if (d.running && !connCheckedOnce) {
      connCheckedOnce = true;
      checkConn();
    } else if (!d.running) {
      connCheckedOnce = false;
      var gEl = document.getElementById("connGoogle");
      var ghEl = document.getElementById("connGithub");
      if (gEl) { gEl.className = "conn-pill"; gEl.innerHTML = "Google: Stopped"; }
      if (ghEl) { ghEl.className = "conn-pill"; ghEl.innerHTML = "GitHub: Stopped"; }
    }

    var modes = ["rule", "global", "direct"];
    for (var i = 0; i < modes.length; i++) {
      var m = modes[i];
      document.getElementById("mode-" + m).className = (d.proxy_mode === m) ? "btn-active" : "";
    }
    if (!dnsInitialized && d.dns) {
      applyDNSUI(d.dns);
      dnsInitialized = true;
    }
    if (!settingsInitialized) {
      if (d.delay) applyDelaySettingsUI(d.delay);
      if (d.forwarding) applyForwardingSettingsUI(d.forwarding);
      if (d.xray) applyXraySettingsUI(d.xray);
      if (d.delay || d.forwarding || d.xray) settingsInitialized = true;
    }
    cachedSubs = d.subscriptions || [];
    renderSubs(cachedSubs);
    var totalSubNodes = 0;
    for (var si = 0; si < cachedSubs.length; si++) {
      totalSubNodes += (cachedSubs[si].node_count || 0);
    }
    var metaEl = document.getElementById("subMeta");
    if (metaEl) {
      if (cachedSubs.length > 0) {
        metaEl.innerHTML = "Subscriptions: " + cachedSubs.length + " (" + totalSubNodes + " nodes) | Last updated: " + esc(d.last_sub_update || "Never");
      } else {
        metaEl.innerHTML = "No subscriptions configured | Last updated: " + esc(d.last_sub_update || "Never");
      }
    }

    cachedNodes = d.nodes || [];
    renderNodes(d.nodes || [], d.active_node || "");
  });
}

function renderSubs(subs) {
  var box = document.getElementById("subList");
  if (!box) return;
  if (!subs || !subs.length) {
    box.innerHTML = "";
    return;
  }
  var html = "";
  for (var i = 0; i < subs.length; i++) {
    var s = subs[i];
    var enabled = (s.enabled !== false);
    var autoTxt = (s.auto_update_hours > 0) ? ("Every " + s.auto_update_hours + "h") : "Manual";
    var cnt = s.node_count || 0;
    html += '<div class="node-item' + (enabled ? '' : ' node-disabled') + '">' +
      '<div class="node-info"><div class="node-head"><b>' + esc(s.name || 'Sub') + '</b>' +
      '<span class="badge-ver">' + cnt + ' nodes</span>' +
      '<span class="badge-ver">' + esc(autoTxt) + '</span>' +
      (enabled ? '' : '<span class="badge-ver badge-danger">Disabled</span>') +
      '</div><div class="node-sub">' + esc(s.url) + '</div>' +
      '<div class="node-sub">Last update: ' + esc(s.last_update || 'Never') + '</div></div>' +
      '<div class="row">' +
      '<button class="btn-blue btn-sm" type="button" onclick="fetchSub(\'' + escAttr(s.id) + '\')">Update</button>' +
      '<button class="btn-sm" type="button" onclick="editSub(\'' + escAttr(s.id) + '\')">Edit</button>' +
      '<button class="btn-sm" type="button" onclick="toggleSub(\'' + escAttr(s.id) + '\')">' + (enabled ? 'Disable' : 'Enable') + '</button>' +
      '<button class="btn-red btn-sm" type="button" title="Delete subscription" onclick="deleteSub(\'' + escAttr(s.id) + '\')">&times;</button>' +
      '</div></div>';
  }
  box.innerHTML = html;
}

function renderNodes(nodes, activeId) {
  var box = document.getElementById("nodeList");
  if (!nodes.length) {
    box.innerHTML = '<div class="notice-bar">No proxy nodes imported. Foreign sites (e.g. Google) require an active node to bypass censorship.</div>';
    return;
  }
  var subNameMap = {};
  for (var si = 0; si < cachedSubs.length; si++) {
    subNameMap[cachedSubs[si].id] = cachedSubs[si].name;
  }
  var html = "";
  if (!activeId) {
    html += '<div class="notice-bar">No node currently active. Click &quot;Use&quot; on a node below to route traffic through it.</div>';
  }
  for (var i = 0; i < nodes.length; i++) {
    var n = nodes[i];
    var sel = (n.id === activeId);
    var latHtml = "";
    if (n.latency_ms > 0) {
      var cls = n.latency_ms < 250 ? "lat lat-ok" : "lat lat-slow";
      latHtml = '<span class="' + cls + '">' + n.latency_ms + ' ms</span>';
    } else if (n.latency_ms < 0) {
      latHtml = '<span class="lat lat-err">Timeout</span>';
    }
    var srcLbl = n.sub_id ? (subNameMap[n.sub_id] || 'sub') : (n.group || 'manual');
    html += '<div class="node-item' + (sel ? ' selected' : '') + '">' +
      '<div class="node-info"><div class="node-head"><b>' + esc(n.name) + '</b>' +
      '<span class="badge-ver">' + esc(n.protocol.toUpperCase()) + '</span>' +
      '<span class="badge-ver">' + esc(srcLbl) + '</span>' +
      (sel ? '<span class="badge-ver badge-active">Active</span>' : '') +
      '</div><div class="node-sub">' + esc(n.address) + ':' + n.port + '</div></div>' +
      '<div class="row">' + latHtml +
      '<button class="btn-sm" type="button" onclick="pingOne(\'' + escAttr(n.id) + '\')">Ping</button>' +
      '<button class="btn-blue btn-sm" type="button" onclick="openEditNode(\'' + escAttr(n.id) + '\')">Edit</button>' +
      (sel ? '' : '<button class="btn-blue btn-sm" type="button" onclick="nodeAct(\'select\',\'' + escAttr(n.id) + '\')">Use</button>') +
      '<button class="btn-red btn-sm" type="button" title="Delete node" onclick="nodeAct(\'delete\',\'' + escAttr(n.id) + '\')">&times;</button>' +
      '</div></div>';
  }
  box.innerHTML = html;
}

function esc(s) {
  return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function escAttr(s) {
  return String(s).replace(/\\/g, "\\\\").replace(/'/g, "\\'").replace(/"/g, "&quot;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function ctrl(action) {
  showMsg("Executing " + action + "...");
  req("POST", "/api/control", { action: action }, function (code, text) {
    if (code === 200) {
      showMsg("Action " + action + " completed.");
      lastRenderedLogText = null;
      var logsPanel = document.getElementById("p-logs");
      if (logsPanel && logsPanel.className === "card") { loadLogs(); }
    } else {
      showMsg("Error: " + text);
    }
    refreshStatus();
  });
}

function setMode(mode) {
  var modes = ["rule", "global", "direct"];
  for (var i = 0; i < modes.length; i++) {
    var el = document.getElementById("mode-" + modes[i]);
    if (el) el.className = (modes[i] === mode ? "btn-active" : "");
  }
  showMsg("Switching to " + mode.toUpperCase() + " mode and restarting engine...");
  req("POST", "/api/mode", { proxy_mode: mode }, function (code, text) {
    if (code === 200) {
      showMsg("Active mode: " + mode.toUpperCase() + " (service restarted)");
    } else {
      showMsg("Mode update failed: " + text);
    }
    setTimeout(refreshStatus, 300);
  });
}

function resetSubForm() {
  var idEl = document.getElementById("subEditId");
  if (idEl) idEl.value = "";
  var nameEl = document.getElementById("subNameInput");
  if (nameEl) nameEl.value = "";
  var urlEl = document.getElementById("subUrlInput");
  if (urlEl) urlEl.value = "";
  var hrsEl = document.getElementById("subAutoSel");
  if (hrsEl) hrsEl.value = "0";
  var insEl = document.getElementById("subInsecureChk");
  if (insEl) insEl.checked = false;
  var titleEl = document.getElementById("subFormTitle");
  if (titleEl) titleEl.innerHTML = "Add Subscription";
  var btnFetch = document.getElementById("btnSaveSubFetch");
  if (btnFetch) btnFetch.innerHTML = "Add &amp; Fetch";
  var btnSave = document.getElementById("btnSaveSubOnly");
  if (btnSave) btnSave.innerHTML = "Save";
  var btnCancel = document.getElementById("btnCancelSubEdit");
  if (btnCancel) btnCancel.className = "btn-sm hidden";
}

function editSub(id) {
  var s = null;
  for (var i = 0; i < cachedSubs.length; i++) {
    if (cachedSubs[i].id === id) { s = cachedSubs[i]; break; }
  }
  if (!s) return;
  document.getElementById("subEditId").value = s.id || "";
  document.getElementById("subNameInput").value = s.name || "";
  document.getElementById("subUrlInput").value = s.url || "";
  document.getElementById("subAutoSel").value = String(s.auto_update_hours || 0);
  document.getElementById("subInsecureChk").checked = !!s.insecure;
  var titleEl = document.getElementById("subFormTitle");
  if (titleEl) titleEl.innerHTML = "Edit Subscription";
  var btnFetch = document.getElementById("btnSaveSubFetch");
  if (btnFetch) btnFetch.innerHTML = "Save &amp; Fetch";
  var btnSave = document.getElementById("btnSaveSubOnly");
  if (btnSave) btnSave.innerHTML = "Save Changes";
  var btnCancel = document.getElementById("btnCancelSubEdit");
  if (btnCancel) btnCancel.className = "btn-sm";
}

function saveSub(fetchNow) {
  var editId = document.getElementById("subEditId") ? document.getElementById("subEditId").value : "";
  var nameVal = document.getElementById("subNameInput") ? document.getElementById("subNameInput").value.trim() : "";
  var u = document.getElementById("subUrlInput").value.trim();
  if (!u) {
    showMsg("Enter a subscription URL first.");
    return;
  }
  var hrs = parseInt(document.getElementById("subAutoSel").value, 10) || 0;
  var insecure = document.getElementById("subInsecureChk").checked;
  if (fetchNow) { showMsg("Fetching subscription over direct WAN..."); }
  var btnFetch = document.getElementById("btnSaveSubFetch");
  var btnSave = document.getElementById("btnSaveSubOnly");
  if (btnFetch) btnFetch.disabled = true;
  if (btnSave) btnSave.disabled = true;
  var payload = {
    action: editId ? "edit" : "add",
    id: editId,
    name: nameVal,
    url: u,
    sub_url: u,
    auto_update_hours: hrs,
    insecure: insecure,
    sub_insecure: insecure,
    fetch_now: !!fetchNow
  };
  req("POST", "/api/sub", payload, function (code, text) {
    if (btnFetch) btnFetch.disabled = false;
    if (btnSave) btnSave.disabled = false;
    if (code === 200) {
      var res = safeJSONParse(text) || {};
      showMsg(fetchNow ? ("Imported " + (res.imported || 0) + " subscription nodes.") : (editId ? "Subscription updated." : "Subscription added."));
      resetSubForm();
      refreshStatus();
    } else {
      var err = safeJSONParse(text) || {};
      if (err.id && document.getElementById("subEditId")) {
        document.getElementById("subEditId").value = err.id;
        var tEl = document.getElementById("subFormTitle");
        if (tEl) tEl.innerHTML = "Edit Subscription";
        if (btnFetch) btnFetch.innerHTML = "Save &amp; Fetch";
        var bC = document.getElementById("btnCancelSubEdit");
        if (bC) bC.className = "btn-sm";
      }
      showMsg("Sub error: " + (err.error || text || ("HTTP " + code)));
      refreshStatus();
    }
  });
}

function fetchSub(id) {
  showMsg("Updating subscription over direct WAN...");
  req("POST", "/api/sub", { action: "fetch", id: id }, function (code, text) {
    if (code === 200) {
      var res = safeJSONParse(text) || {};
      showMsg("Updated subscription (" + (res.imported || 0) + " nodes). Active node preserved.");
      refreshStatus();
    } else {
      showMsg("Sub update error: " + parseErrMsg(text, "HTTP " + code));
    }
  });
}

function updateAllSubs() {
  var btn = document.getElementById("btnUpdateAllSubs");
  if (btn) btn.disabled = true;
  showMsg("Updating all enabled subscriptions over direct WAN...");
  req("POST", "/api/sub", { action: "fetch", id: "" }, function (code, text) {
    if (btn) btn.disabled = false;
    if (code === 200) {
      var res = safeJSONParse(text) || {};
      var msg = "Updated all subscriptions (" + (res.imported || 0) + " nodes).";
      if (res.warnings && res.warnings.length) {
        msg += " Warnings: " + res.warnings.join("; ");
      }
      showMsg(msg);
      refreshStatus();
    } else {
      showMsg("Sub update error: " + parseErrMsg(text, "HTTP " + code));
    }
  });
}

function toggleSub(id) {
  req("POST", "/api/sub", { action: "toggle", id: id }, function (code, text) {
    if (code === 200) {
      refreshStatus();
    } else {
      showMsg("Error toggling subscription: " + text);
    }
  });
}

function deleteSub(id) {
  if (!confirm("Delete this subscription and its imported nodes?")) return;
  if (document.getElementById("subEditId") && document.getElementById("subEditId").value === id) {
    resetSubForm();
  }
  req("POST", "/api/sub", { action: "delete", id: id }, function (code, text) {
    if (code === 200) {
      showMsg("Subscription deleted.");
      refreshStatus();
    } else {
      showMsg("Error deleting subscription: " + text);
    }
  });
}

function pingOne(id) {
  showMsg("Testing node latency...");
  req("POST", "/api/ping", { id: id, select_fastest: false }, function (code, text) {
    if (code === 200) {
      showMsg("Latency test complete.");
    } else {
      showMsg("Ping failed: " + parseErrMsg(text, "HTTP " + code));
    }
    refreshStatus();
  });
}

function pingAll(selectFastest) {
  showMsg(selectFastest ? "Testing all & selecting fastest..." : "Testing all nodes...");
  req("POST", "/api/ping", { id: "", select_fastest: selectFastest }, function (code, text) {
    if (code === 200) {
      showMsg(selectFastest ? "Switched to fastest reachable node." : "All node latencies updated.");
    } else {
      showMsg("Ping failed: " + parseErrMsg(text, "HTTP " + code));
    }
    refreshStatus();
  });
}

function importURI() {
  var uri = document.getElementById("uriInput").value;
  if (!uri) { return; }
  req("POST", "/api/nodes", { action: "import", uri: uri }, function (code, text) {
    if (code === 200) {
      var res = {};
      try { res = JSON.parse(text); } catch (e) { }
      document.getElementById("uriInput").value = "";
      showMsg((res && res.imported > 1) ? ("Imported " + res.imported + " nodes (first activated).") : "Node imported and activated.");
      refreshStatus();
    } else {
      var err = {};
      try { err = JSON.parse(text); } catch (e) { }
      showMsg("Import error: " + (err.error || text));
    }
  });
}

function nodeAct(action, id) {
  req("POST", "/api/nodes", { action: action, id: id }, function (code, text) {
    if (code !== 200) {
      showMsg("Node action failed: " + parseErrMsg(text, "HTTP " + code));
    }
    refreshStatus();
  });
}

function loadApps() {
  req("GET", "/api/apps", null, function (code, text) {
    var box = document.getElementById("appList");
    var d = (code === 200) ? safeJSONParse(text) : null;
    if (!d) {
      if (box) box.innerHTML = '<div class="meta text-danger">Failed to load installed apps.</div>';
      return;
    }
    cachedApps = d.apps || [];
    document.getElementById("appModeSel").value = d.app_filter_mode || "bypass";
    selectedUIDMap = {};
    var uids = d.selected_uids || [];
    for (var i = 0; i < uids.length; i++) { selectedUIDMap[uids[i]] = true; }
    renderApps();
  });
}

function renderApps() {
  var q = document.getElementById("appSearch").value.toLowerCase();
  var box = document.getElementById("appList");
  var html = "";
  for (var i = 0; i < cachedApps.length; i++) {
    var a = cachedApps[i];
    if (q && a.package.toLowerCase().indexOf(q) === -1) { continue; }
    var chk = selectedUIDMap[a.uid] ? " checked" : "";
    html += '<label class="app-row"><div><b>' + esc(a.package) + '</b> <span class="node-sub">(UID ' + a.uid + ')</span></div>' +
      '<input type="checkbox"' + chk + ' onchange="toggleUID(' + a.uid + ', this.checked)"></label>';
  }
  box.innerHTML = html || '<div class="meta">No matching apps found.</div>';
}

function toggleUID(uid, checked) {
  if (checked) { selectedUIDMap[uid] = true; }
  else { delete selectedUIDMap[uid]; }
}

function saveApps() {
  var uids = [];
  for (var k in selectedUIDMap) {
    if (selectedUIDMap.hasOwnProperty(k)) { uids.push(parseInt(k, 10)); }
  }
  var mode = document.getElementById("appModeSel").value;
  showMsg("Applying per-app iptables UID rules...");
  req("POST", "/api/apps", { app_filter_mode: mode, selected_uids: uids }, function (code, text) {
    if (code === 200) { showMsg("App split tunneling updated (" + uids.length + " apps)."); }
    else { showMsg("App rules error: " + parseErrMsg(text, "HTTP " + code)); }
  });
}

function loadConfig() {
  req("GET", "/api/config", null, function (code, text) {
    if (code === 200) { document.getElementById("cfgEditor").value = text; }
    else { showMsg("Failed to load config.json: " + parseErrMsg(text, "HTTP " + code)); }
  });
}

function saveConfig() {
  var raw = document.getElementById("cfgEditor").value;
  req("POST", "/api/config", { raw_json: raw }, function (code, text) {
    if (code === 200) { showMsg("Saved config.json and restarted Xray."); refreshStatus(); }
    else {
      var err = {};
      try { err = JSON.parse(text); } catch (e) { }
      showMsg(err.error || text || "Save failed");
    }
  });
}

function resetConfig() {
  if (!confirm("Are you sure you want to reset Xray base config (config.json) to factory default? Any custom modifications will be lost.")) return;
  req("POST", "/api/config/reset", {}, function (code, text) {
    if (code === 200) {
      showMsg("Config reset to default and restarted Xray.");
      loadConfig();
      refreshStatus();
    } else {
      showMsg("Reset failed: " + text);
    }
  });
}

function downloadBackup() {
  window.location.href = "/api/backup?download=1";
}

function viewBackupJSON() {
  var wrap = document.getElementById("backupJsonWrap");
  if (wrap) { wrap.className = ""; }
  showMsg("Generating backup JSON...");
  req("GET", "/api/backup", null, function (code, text) {
    if (code === 200) {
      var box = document.getElementById("backupJsonBox");
      if (box) {
        box.value = text;
        box.select();
      }
      copyTextSafe(text, "Backup JSON loaded and copied.");
      if (!(navigator.clipboard && navigator.clipboard.writeText)) {
        showMsg("Backup JSON loaded (ready to copy or restore).");
      }
    } else {
      showMsg("Backup error: " + text);
    }
  });
}

function toggleBackupPaste() {
  var wrap = document.getElementById("backupJsonWrap");
  if (!wrap) return;
  wrap.className = (wrap.className === "hidden") ? "" : "hidden";
}

function sendRestorePayload(rawText) {
  if (!confirm("Restore backup? Current nodes, settings, and base config.json will be replaced.")) return;
  showMsg("Restoring backup...");
  var xhr = new XMLHttpRequest();
  xhr.open("POST", "/api/restore", true);
  xhr.setRequestHeader("Content-Type", "application/json");
  xhr.onreadystatechange = function () {
    if (xhr.readyState === 4) {
      if (xhr.status === 200) {
        var res = {};
        try { res = JSON.parse(xhr.responseText); } catch (e) { }
        subInitialized = false;
        dnsInitialized = false;
        settingsInitialized = false;
        geoviewTagsData = null;
        geoviewSelectedTag = "";
        geoviewSelectedAttr = "";
        geoviewBrowseData = null;
        geoviewOffset = 0;
        var fi = document.getElementById("restoreFileInput");
        if (fi) { fi.value = ""; }
        showMsg("Backup restored (" + (res.nodes || 0) + " nodes).");
        loadConfig();
        refreshStatus();
      } else {
        var err = xhr.responseText;
        try { err = JSON.parse(xhr.responseText).error || xhr.responseText; } catch (e) { }
        showMsg("Restore failed: " + err);
      }
    }
  };
  xhr.send(rawText);
}

function restoreBackup() {
  var fi = document.getElementById("restoreFileInput");
  if (fi && fi.files && fi.files.length > 0) {
    var reader = new FileReader();
    reader.onload = function (ev) {
      sendRestorePayload(ev.target.result || "");
    };
    reader.onerror = function () {
      showMsg("Failed to read selected backup file.");
    };
    reader.readAsText(fi.files[0]);
    return;
  }
  var box = document.getElementById("backupJsonBox");
  var raw = box ? box.value : "";
  if (raw && raw.trim()) {
    sendRestorePayload(raw);
    return;
  }
  showMsg("Choose a backup .json file or paste backup JSON first.");
}

var lastRenderedLogText = null;
function loadLogs() {
  req("GET", "/api/logs", null, function (code, text) {
    var box = document.getElementById("logBox");
    var badge = document.getElementById("logLineBadge");
    if (code !== 200) {
      if (lastRenderedLogText === null && box) {
        box.textContent = "Failed to load logs (" + (code || "network error") + ").";
      }
      return;
    }
    if (text === lastRenderedLogText) return;
    var wasInitial = (lastRenderedLogText === null);
    var prevLen = lastRenderedLogText ? lastRenderedLogText.length : 0;
    var nearBottom = !box || (box.scrollHeight - box.scrollTop - box.clientHeight < 40);
    lastRenderedLogText = text;
    if (badge) {
      if (!text || text === "No logs yet.") {
        badge.textContent = "0 lines";
      } else {
        var trimmed = text.replace(/\n+$/, "");
        var count = trimmed ? trimmed.split("\n").length : 0;
        badge.textContent = count + " line" + (count === 1 ? "" : "s");
      }
    }
    if (box) {
      box.textContent = text;
      if (wasInitial || nearBottom || text.length < prevLen) {
        box.scrollTop = box.scrollHeight;
      }
    }
  });
}

function clearLogs() {
  lastRenderedLogText = null;
  req("DELETE", "/api/logs", null, function () { loadLogs(); });
}

function downloadLogs() {
  window.location.href = "/api/logs?download=1";
}

function showEditModalErr(msg) {
  var el = document.getElementById("editModalErr");
  if (!el) return;
  if (!msg) {
    el.innerHTML = "";
    el.className = "alert-warn hidden";
  } else {
    el.innerHTML = esc(msg);
    el.className = "alert-warn";
  }
}

function setSelectOrAdd(id, val, fallback) {
  var sel = document.getElementById(id);
  if (!sel) return;
  var v = (val !== undefined && val !== null) ? String(val) : "";
  if (!v && fallback !== undefined) { v = String(fallback); }
  var found = false;
  for (var i = 0; i < sel.options.length; i++) {
    if (sel.options[i].value === v) { found = true; break; }
  }
  if (!found && v) {
    var opt = document.createElement("option");
    opt.value = v;
    opt.text = v;
    sel.appendChild(opt);
  }
  sel.value = v;
}

function normProtoUI(p) {
  var s = String(p || "vless").toLowerCase();
  if (s === "hysteria" || s === "hy2") return "hysteria2";
  if (s === "ss") return "shadowsocks";
  if (s === "wg") return "wireguard";
  return s;
}

function normNetUI(n) {
  var s = String(n || "tcp").toLowerCase();
  if (s === "splithttp") return "xhttp";
  if (s === "raw") return "tcp";
  if (s === "websocket") return "ws";
  return s;
}

function onEditProtocolChange() {
  var proto = document.getElementById("editNodeProtocol").value;
  var isVless = (proto === "vless");
  var isVmess = (proto === "vmess");
  var isTrojan = (proto === "trojan");
  var isSS = (proto === "shadowsocks");
  var isHy = (proto === "hysteria2");
  var isWg = (proto === "wireguard");

  document.getElementById("editAuthUUIDRow").className = (isVless || isVmess) ? "" : "hidden";
  document.getElementById("editAuthVlessRow").className = isVless ? "field-grid" : "field-grid hidden";
  document.getElementById("editAuthVmessRow").className = isVmess ? "field-grid" : "field-grid hidden";
  document.getElementById("editAuthSSMethodRow").className = isSS ? "" : "hidden";
  document.getElementById("editAuthPasswordRow").className = (isTrojan || isSS || isHy) ? "" : "hidden";
  document.getElementById("editAuthHyRow").className = isHy ? "" : "hidden";
  document.getElementById("editAuthWgRow").className = isWg ? "" : "hidden";
  document.getElementById("editPasswordLbl").innerHTML = isHy ? "Auth Password / Secret" : "Password";

  document.getElementById("editSecTransport").className = (isHy || isWg) ? "section-box mb-8 hidden" : "section-box mb-8";
  document.getElementById("editSecSecurity").className = isWg ? "section-box mb-8 hidden" : "section-box mb-8";
  document.getElementById("editSecTypeRow").className = (isHy || isWg) ? "hidden" : "";
  if (isHy) {
    document.getElementById("editNodeSecurity").value = "tls";
  }
  onEditNetworkChange();
  onEditSecurityChange();
}

function onEditNetworkChange() {
  var proto = document.getElementById("editNodeProtocol").value;
  if (proto === "hysteria2" || proto === "wireguard") return;
  var net = document.getElementById("editNodeNetwork").value;
  var tcpHdr = document.getElementById("editNodeTcpHeaderType").value;

  document.getElementById("editTransTcp").className = (net === "tcp") ? "" : "hidden";
  var showHostPath = (net === "ws" || net === "xhttp" || net === "httpupgrade" || (net === "tcp" && tcpHdr === "http"));
  document.getElementById("editTransHostPath").className = showHostPath ? "field-grid" : "field-grid hidden";
  document.getElementById("editTransXhttp").className = (net === "xhttp") ? "" : "hidden";
  document.getElementById("editTransGrpc").className = (net === "grpc") ? "" : "hidden";
  document.getElementById("editTransKcp").className = (net === "kcp") ? "field-grid" : "field-grid hidden";
}

function onEditSecurityChange() {
  var proto = document.getElementById("editNodeProtocol").value;
  var sec = (proto === "hysteria2") ? "tls" : document.getElementById("editNodeSecurity").value;
  var hasSec = (sec === "tls" || sec === "reality");
  document.getElementById("editSecFields").className = hasSec ? "" : "hidden";
  document.getElementById("editSecTlsOnly").className = (sec === "tls") ? "" : "hidden";
  document.getElementById("editSecRealityOnly").className = (sec === "reality") ? "" : "hidden";
}

function cloneJsonObj(o) {
  if (!o) return {};
  try { return JSON.parse(JSON.stringify(o)); } catch (e) { return {}; }
}

function populateEditModalFromNode(node, isNew) {
  showEditModalErr("");
  document.getElementById("editNodeIsNew").value = isNew ? "1" : "0";
  document.getElementById("editNodeId").value = isNew ? "" : (node.id || "");
  document.getElementById("editModalTitle").innerHTML = isNew ? "Create Proxy Node" : "Edit Proxy Node";
  document.getElementById("btnSaveEditNode").innerHTML = isNew ? "Create Node" : "Save Changes";
  document.getElementById("btnDuplicateNode").className = isNew ? "btn-blue hidden" : "btn-blue";

  var ob = cloneJsonObj(node.outbound);
  editingBaseOutbound = ob;

  var proto = normProtoUI(node.protocol || ob.protocol || "vless");
  setSelectOrAdd("editNodeProtocol", proto, "vless");
  document.getElementById("editNodeName").value = node.name || "";
  document.getElementById("editNodeAddress").value = node.address || "";
  document.getElementById("editNodePort").value = node.port || (proto === "shadowsocks" ? 8388 : (proto === "wireguard" ? 51820 : 443));
  document.getElementById("editNodeURI").value = "";
  document.getElementById("editNodeExportURI").value = "";

  var stg = ob.settings || {};
  var vnext0 = (stg.vnext && stg.vnext[0]) ? stg.vnext[0] : null;
  var user0 = (vnext0 && vnext0.users && vnext0.users[0]) ? vnext0.users[0] : null;
  var srv0 = (stg.servers && stg.servers[0]) ? stg.servers[0] : null;
  var peer0 = (stg.peers && stg.peers[0]) ? stg.peers[0] : null;

  if (peer0 && peer0.endpoint) {
    var ep = String(peer0.endpoint);
    var colIdx = ep.lastIndexOf(":");
    if (colIdx > 0) {
      var epH = ep.substring(0, colIdx).replace(/^\[|\]$/g, "");
      var epP = parseInt(ep.substring(colIdx + 1), 10);
      if (!document.getElementById("editNodeAddress").value && epH) {
        document.getElementById("editNodeAddress").value = epH;
      }
      if (!node.port && epP > 0) {
        document.getElementById("editNodePort").value = epP;
      }
    }
  }
  if (!document.getElementById("editNodeAddress").value) {
    document.getElementById("editNodeAddress").value = (vnext0 && vnext0.address) || (srv0 && srv0.address) || (typeof stg.address === "string" ? stg.address : "") || "";
  }
  if (!node.port) {
    var p = (vnext0 && vnext0.port) || (srv0 && srv0.port) || stg.port;
    if (p) document.getElementById("editNodePort").value = p;
  }

  document.getElementById("editNodeWgSecretKey").value = stg.secretKey || "";
  document.getElementById("editNodeWgPublicKey").value = (peer0 && peer0.publicKey) || "";
  document.getElementById("editNodeWgPSK").value = (peer0 && peer0.preSharedKey) || "";
  document.getElementById("editNodeWgAddress").value = (stg.address && stg.address.join) ? stg.address.join(", ") : "";
  document.getElementById("editNodeWgAllowedIPs").value = (peer0 && peer0.allowedIPs && peer0.allowedIPs.join) ? peer0.allowedIPs.join(", ") : "";
  var wgResVal = "";
  if (stg.reserved && stg.reserved.join) { wgResVal = stg.reserved.join(","); }
  else if (typeof stg.reserved === "string") { wgResVal = stg.reserved; }
  document.getElementById("editNodeWgReserved").value = wgResVal;
  document.getElementById("editNodeWgMTU").value = stg.mtu || "";
  document.getElementById("editNodeWgKeepAlive").value = (peer0 && peer0.keepAlive) || "";
  document.getElementById("editNodeWgNoKernelTun").checked = (stg.noKernelTun !== false);

  document.getElementById("editNodeUUID").value = (user0 && user0.id) || stg.id || "";
  setSelectOrAdd("editNodeFlow", (user0 && user0.flow) || stg.flow || "", "");
  document.getElementById("editNodeVlessEncryption").value = (user0 && user0.encryption) || stg.encryption || "none";
  document.getElementById("editNodeAlterId").value = (user0 && typeof user0.alterId === "number") ? user0.alterId : ((typeof stg.alterId === "number") ? stg.alterId : 0);
  setSelectOrAdd("editNodeVmessSecurity", (user0 && user0.security) || stg.security || "auto", "auto");
  setSelectOrAdd("editNodeSSMethod", (srv0 && srv0.method) || stg.method || "aes-256-gcm", "aes-256-gcm");

  var ss = ob.streamSettings || {};
  var hySet = ss.hysteriaSettings || {};
  document.getElementById("editNodePassword").value = (proto === "hysteria2") ? (hySet.auth || "") : ((srv0 && srv0.password) || stg.password || "");
  document.getElementById("editNodeHyUp").value = hySet.up || "";
  document.getElementById("editNodeHyDown").value = hySet.down || "";

  var obfsType = "";
  var obfsPass = "";
  if (ss.finalmask && ss.finalmask.udp && ss.finalmask.udp[0]) {
    obfsType = ss.finalmask.udp[0].type || "";
    if (ss.finalmask.udp[0].settings) obfsPass = ss.finalmask.udp[0].settings.password || "";
  }
  setSelectOrAdd("editNodeHyObfsType", obfsType, "");
  document.getElementById("editNodeHyObfsPass").value = obfsPass;

  var netType = normNetUI(ss.network || "tcp");
  if (proto === "hysteria2") netType = "tcp";
  setSelectOrAdd("editNodeNetwork", netType, "tcp");

  var host = "";
  var path = "/";
  var tcpHdr = "none";
  setSelectOrAdd("editNodeXhttpMode", "", "");
  document.getElementById("editNodeGrpcService").value = "";
  document.getElementById("editNodeGrpcAuthority").value = "";
  document.getElementById("editNodeGrpcMulti").checked = false;
  setSelectOrAdd("editNodeKcpHeader", "none", "none");
  document.getElementById("editNodeKcpSeed").value = "";
  if (netType === "tcp") {
    if (ss.tcpSettings && ss.tcpSettings.header && ss.tcpSettings.header.type === "http") {
      tcpHdr = "http";
      var reqObj = ss.tcpSettings.header.request || {};
      if (reqObj.path && reqObj.path.length) path = reqObj.path[0];
      if (reqObj.headers && reqObj.headers.Host && reqObj.headers.Host.length) host = reqObj.headers.Host[0];
    }
  } else if (netType === "ws") {
    var ws = ss.wsSettings || {};
    path = ws.path || "/";
    host = ws.host || (ws.headers && ws.headers.Host) || "";
  } else if (netType === "xhttp") {
    var xh = ss.xhttpSettings || ss.splithttpSettings || {};
    path = xh.path || "/";
    host = xh.host || "";
    setSelectOrAdd("editNodeXhttpMode", xh.mode || "", "");
  } else if (netType === "httpupgrade") {
    var hu = ss.httpupgradeSettings || {};
    path = hu.path || "/";
    host = hu.host || "";
  } else if (netType === "grpc") {
    var gs = ss.grpcSettings || {};
    document.getElementById("editNodeGrpcService").value = gs.serviceName || "";
    document.getElementById("editNodeGrpcAuthority").value = gs.authority || "";
    document.getElementById("editNodeGrpcMulti").checked = !!gs.multiMode;
  } else if (netType === "kcp") {
    var ks = ss.kcpSettings || {};
    setSelectOrAdd("editNodeKcpHeader", (ks.header && ks.header.type) || "none", "none");
    document.getElementById("editNodeKcpSeed").value = ks.seed || "";
  }
  setSelectOrAdd("editNodeTcpHeaderType", tcpHdr, "none");
  document.getElementById("editNodeHost").value = host;
  document.getElementById("editNodePath").value = path;

  var sec = (ss.security || "none").toLowerCase();
  if (proto === "hysteria2") sec = "tls";
  if (sec !== "tls" && sec !== "reality") sec = "none";
  setSelectOrAdd("editNodeSecurity", sec, "none");

  var sni = "";
  var fp = "";
  var alpn = "";
  var allowInsec = false;
  var pin = "";
  var pbk = "";
  var sid = "";
  var spx = "";

  if (sec === "tls") {
    var ts = ss.tlsSettings || {};
    sni = ts.serverName || "";
    fp = ts.fingerprint || "";
    if (ts.alpn && ts.alpn.length) alpn = ts.alpn.join(",");
    allowInsec = !!ts.allowInsecure;
    pin = ts.pinnedPeerCertSha256 || ts.pinnedPeerCertificateSha256 || "";
  } else if (sec === "reality") {
    var rs = ss.realitySettings || {};
    sni = rs.serverName || "";
    fp = rs.fingerprint || "chrome";
    pbk = rs.publicKey || "";
    sid = rs.shortId || "";
    spx = rs.spiderX || "";
  }

  document.getElementById("editNodeSNI").value = sni;
  setSelectOrAdd("editNodeFP", fp, "");
  document.getElementById("editNodeALPN").value = alpn;
  document.getElementById("editNodeAllowInsecure").checked = allowInsec;
  document.getElementById("editNodePinnedSha256").value = pin;
  document.getElementById("editNodeRealityPBK").value = pbk;
  document.getElementById("editNodeRealitySID").value = sid;
  document.getElementById("editNodeRealitySPX").value = spx;
  var sockopt = ss.sockopt || {};
  setSelectOrAdd("editNodeDomainStrategy", sockopt.domainStrategy || "", "");

  document.getElementById("editNodeRawJSON").value = JSON.stringify(ob, null, 2);
  onEditProtocolChange();
}

function collectEditFormPayload(actionName, targetId) {
  return {
    action: actionName,
    full_edit: true,
    id: targetId || "",
    name: document.getElementById("editNodeName").value,
    protocol: document.getElementById("editNodeProtocol").value,
    address: document.getElementById("editNodeAddress").value,
    port: parseInt(document.getElementById("editNodePort").value, 10) || 0,
    uuid: document.getElementById("editNodeUUID").value,
    flow: document.getElementById("editNodeFlow").value,
    encryption: document.getElementById("editNodeVlessEncryption").value,
    alter_id: parseInt(document.getElementById("editNodeAlterId").value, 10) || 0,
    vmess_security: document.getElementById("editNodeVmessSecurity").value,
    password: document.getElementById("editNodePassword").value,
    ss_method: document.getElementById("editNodeSSMethod").value,
    network: document.getElementById("editNodeNetwork").value,
    tcp_header_type: document.getElementById("editNodeTcpHeaderType").value,
    host: document.getElementById("editNodeHost").value,
    path: document.getElementById("editNodePath").value,
    xhttp_mode: document.getElementById("editNodeXhttpMode").value,
    service_name: document.getElementById("editNodeGrpcService").value,
    grpc_authority: document.getElementById("editNodeGrpcAuthority").value,
    grpc_multi_mode: document.getElementById("editNodeGrpcMulti").checked,
    kcp_header_type: document.getElementById("editNodeKcpHeader").value,
    kcp_seed: document.getElementById("editNodeKcpSeed").value,
    security: document.getElementById("editNodeSecurity").value,
    sni: document.getElementById("editNodeSNI").value,
    fp: document.getElementById("editNodeFP").value,
    alpn: document.getElementById("editNodeALPN").value,
    allow_insecure: document.getElementById("editNodeAllowInsecure").checked,
    pinned_sha256: document.getElementById("editNodePinnedSha256").value,
    pbk: document.getElementById("editNodeRealityPBK").value,
    sid: document.getElementById("editNodeRealitySID").value,
    spx: document.getElementById("editNodeRealitySPX").value,
    hy_up: document.getElementById("editNodeHyUp").value,
    hy_down: document.getElementById("editNodeHyDown").value,
    obfs_type: document.getElementById("editNodeHyObfsType").value,
    obfs_password: document.getElementById("editNodeHyObfsPass").value,
    wg_secret_key: document.getElementById("editNodeWgSecretKey").value.trim(),
    wg_public_key: document.getElementById("editNodeWgPublicKey").value.trim(),
    wg_pre_shared_key: document.getElementById("editNodeWgPSK").value.trim(),
    wg_local_address: document.getElementById("editNodeWgAddress").value.trim(),
    wg_allowed_ips: document.getElementById("editNodeWgAllowedIPs").value.trim(),
    wg_reserved: document.getElementById("editNodeWgReserved").value.trim(),
    wg_mtu: parseInt(document.getElementById("editNodeWgMTU").value, 10) || 0,
    wg_keep_alive: parseInt(document.getElementById("editNodeWgKeepAlive").value, 10) || 0,
    wg_no_kernel_tun: document.getElementById("editNodeWgNoKernelTun").checked,
    sockopt_domain_strategy: document.getElementById("editNodeDomainStrategy").value
  };
}

function parseSplitListJS(raw) {
  var arr = String(raw || "").split(",");
  var out = [];
  for (var i = 0; i < arr.length; i++) {
    var s = arr[i].trim();
    if (s) out.push(s);
  }
  return out;
}

function syncVisualToRawJSON() {
  var p = collectEditFormPayload("edit", "");
  var ob = cloneJsonObj(editingBaseOutbound);
  ob.tag = "proxy";
  ob.protocol = (p.protocol === "hysteria2") ? "hysteria" : p.protocol;
  if (!ob.settings) ob.settings = {};
  if (p.protocol === "vless") {
    ob.settings = { address: p.address, port: p.port, id: p.uuid, encryption: p.encryption || "none" };
    if (p.flow) ob.settings.flow = p.flow;
  } else if (p.protocol === "vmess") {
    ob.settings = { address: p.address, port: p.port, id: p.uuid, security: p.vmess_security || "auto" };
    if (p.alter_id > 0) ob.settings.alterId = p.alter_id;
  } else if (p.protocol === "trojan") {
    ob.settings = { address: p.address, port: p.port, password: p.password };
  } else if (p.protocol === "shadowsocks") {
    ob.settings = { address: p.address, port: p.port, method: p.ss_method || "aes-256-gcm", password: p.password };
  } else if (p.protocol === "hysteria2") {
    ob.settings = { version: 2, address: p.address, port: p.port };
  } else if (p.protocol === "wireguard") {
    var epHost = (p.address && p.address.indexOf(":") !== -1 && p.address.charAt(0) !== "[") ? ("[" + p.address + "]") : p.address;
    var wgPeer = { endpoint: epHost + ":" + p.port, publicKey: p.wg_public_key };
    if (p.wg_pre_shared_key) wgPeer.preSharedKey = p.wg_pre_shared_key;
    var wgAllowed = parseSplitListJS(p.wg_allowed_ips);
    if (wgAllowed.length) wgPeer.allowedIPs = wgAllowed;
    if (p.wg_keep_alive > 0) wgPeer.keepAlive = p.wg_keep_alive;
    var wgSet = { secretKey: p.wg_secret_key, noKernelTun: !!p.wg_no_kernel_tun, peers: [wgPeer] };
    var wgAddrs = parseSplitListJS(p.wg_local_address);
    if (wgAddrs.length) wgSet.address = wgAddrs;
    if (p.wg_mtu > 0) wgSet.mtu = p.wg_mtu;
    if (p.wg_reserved) {
      var resParts = parseSplitListJS(p.wg_reserved);
      if (resParts.length === 3) {
        wgSet.reserved = [parseInt(resParts[0], 10) || 0, parseInt(resParts[1], 10) || 0, parseInt(resParts[2], 10) || 0];
      } else if (/^[0-9a-fA-F]{6}$/.test(p.wg_reserved)) {
        wgSet.reserved = [
          parseInt(p.wg_reserved.substring(0, 2), 16),
          parseInt(p.wg_reserved.substring(2, 4), 16),
          parseInt(p.wg_reserved.substring(4, 6), 16)
        ];
      }
    }
    ob.settings = wgSet;
  }
  var origSS = ob.streamSettings || {};
  var ss = {};
  if (origSS.sockopt) ss.sockopt = origSS.sockopt;
  if (p.protocol === "wireguard") {
    if (ss.sockopt) { ob.streamSettings = ss; } else { delete ob.streamSettings; }
  } else if (p.protocol === "hysteria2") {
    ss.network = "hysteria";
    ss.security = "tls";
    var alpnRaw = p.alpn ? p.alpn.split(",") : ["h3"];
    var alpnArr = [];
    for (var i = 0; i < alpnRaw.length; i++) {
      var trimmedAlpn = alpnRaw[i].trim();
      if (trimmedAlpn) alpnArr.push(trimmedAlpn);
    }
    if (!alpnArr.length) alpnArr = ["h3"];
    ss.tlsSettings = { serverName: p.sni || p.address, alpn: alpnArr, allowInsecure: !!p.allow_insecure, fingerprint: p.fp || "chrome" };
    if (p.pinned_sha256) ss.tlsSettings.pinnedPeerCertificateSha256 = p.pinned_sha256;
    ss.hysteriaSettings = { version: 2, auth: p.password, udpIdleTimeout: 60 };
    if (p.hy_up) ss.hysteriaSettings.up = p.hy_up;
    if (p.hy_down) ss.hysteriaSettings.down = p.hy_down;
    if (p.obfs_type && p.obfs_password) {
      var mObj = [{ type: p.obfs_type, settings: { password: p.obfs_password } }];
      ss.finalmask = { udp: mObj };
      ss.udpmasks = mObj;
    }
    ob.streamSettings = ss;
  } else if (!(p.protocol === "shadowsocks" && p.network === "tcp" && p.security === "none" && p.tcp_header_type !== "http")) {
    ss.network = p.network || "tcp";
    if (ss.network === "tcp" && p.tcp_header_type === "http") {
      var reqHdr = { version: "1.1", method: "GET", path: [p.path || "/"] };
      if (p.host) reqHdr.headers = { Host: [p.host] };
      ss.tcpSettings = { header: { type: "http", request: reqHdr } };
    } else if (p.network === "ws") {
      ss.wsSettings = { path: p.path || "/" };
      if (p.host) { ss.wsSettings.host = p.host; ss.wsSettings.headers = { Host: p.host }; }
    } else if (p.network === "xhttp") {
      ss.xhttpSettings = (origSS.xhttpSettings && typeof origSS.xhttpSettings === "object") ? cloneJsonObj(origSS.xhttpSettings) : {};
      ss.xhttpSettings.path = p.path || "/";
      if (p.host) { ss.xhttpSettings.host = p.host; } else { delete ss.xhttpSettings.host; }
      if (p.xhttp_mode) { ss.xhttpSettings.mode = p.xhttp_mode; } else { delete ss.xhttpSettings.mode; }
    } else if (p.network === "httpupgrade") {
      ss.httpupgradeSettings = { path: p.path || "/" };
      if (p.host) ss.httpupgradeSettings.host = p.host;
    } else if (p.network === "grpc") {
      ss.grpcSettings = { serviceName: p.service_name || "" };
      if (p.grpc_multi_mode) ss.grpcSettings.multiMode = true;
      if (p.grpc_authority) ss.grpcSettings.authority = p.grpc_authority;
    } else if (p.network === "kcp") {
      ss.kcpSettings = {};
      if (p.kcp_header_type && p.kcp_header_type !== "none") ss.kcpSettings.header = { type: p.kcp_header_type };
      if (p.kcp_seed) ss.kcpSettings.seed = p.kcp_seed;
    }
    if (p.security === "tls") {
      ss.security = "tls";
      ss.tlsSettings = {};
      if (p.sni) ss.tlsSettings.serverName = p.sni;
      if (p.fp) ss.tlsSettings.fingerprint = p.fp;
      if (p.alpn) {
        var alRaw = p.alpn.split(",");
        var al = [];
        for (var j = 0; j < alRaw.length; j++) {
          var tAl = alRaw[j].trim();
          if (tAl) al.push(tAl);
        }
        if (al.length) ss.tlsSettings.alpn = al;
      }
      if (p.allow_insecure) ss.tlsSettings.allowInsecure = true;
      if (p.pinned_sha256) ss.tlsSettings.pinnedPeerCertificateSha256 = p.pinned_sha256;
    } else if (p.security === "reality") {
      ss.security = "reality";
      ss.realitySettings = { serverName: p.sni, fingerprint: p.fp || "chrome", publicKey: p.pbk, shortId: p.sid, spiderX: p.spx };
    }
    ob.streamSettings = ss;
  } else {
    delete ob.streamSettings;
  }
  var dsSock = p.sockopt_domain_strategy || "";
  if (dsSock) {
    if (!ob.streamSettings || typeof ob.streamSettings !== "object") ob.streamSettings = {};
    if (!ob.streamSettings.sockopt || typeof ob.streamSettings.sockopt !== "object") ob.streamSettings.sockopt = {};
    ob.streamSettings.sockopt.domainStrategy = dsSock;
  } else if (ob.streamSettings && ob.streamSettings.sockopt) {
    delete ob.streamSettings.sockopt.domainStrategy;
    var hasSockKeys = false;
    for (var sk in ob.streamSettings.sockopt) {
      if (ob.streamSettings.sockopt.hasOwnProperty(sk)) { hasSockKeys = true; break; }
    }
    if (!hasSockKeys) delete ob.streamSettings.sockopt;
    var hasSSKeys = false;
    for (var ssk in ob.streamSettings) {
      if (ob.streamSettings.hasOwnProperty(ssk)) { hasSSKeys = true; break; }
    }
    if (!hasSSKeys) delete ob.streamSettings;
  }
  document.getElementById("editNodeRawJSON").value = JSON.stringify(ob, null, 2);
}

function setEditTab(tab) {
  showEditModalErr("");
  if (currentEditTab === "visual" && tab === "json") {
    syncVisualToRawJSON();
  } else if (currentEditTab === "json" && tab !== "json") {
    try {
      var parsedOb = JSON.parse(document.getElementById("editNodeRawJSON").value);
      var tmpNode = {
        id: document.getElementById("editNodeId").value,
        name: document.getElementById("editNodeName").value,
        protocol: normProtoUI(parsedOb.protocol),
        outbound: parsedOb
      };
      populateEditModalFromNode(tmpNode, document.getElementById("editNodeIsNew").value === "1");
    } catch (e) {
      showEditModalErr("Invalid Raw Outbound JSON: " + e.message);
      return;
    }
  }
  currentEditTab = tab;
  var names = ["visual", "json", "uri"];
  for (var i = 0; i < names.length; i++) {
    var k = names[i];
    var tEl = document.getElementById("editTab-" + k);
    if (tEl) tEl.className = (k === tab) ? "sub-tab active" : "sub-tab";
  }
  document.getElementById("editPaneVisual").className = (tab === "visual") ? "" : "hidden";
  document.getElementById("editPaneJson").className = (tab === "json") ? "" : "hidden";
  document.getElementById("editPaneUri").className = (tab === "uri") ? "" : "hidden";
}

function formatEditRawJSON() {
  showEditModalErr("");
  try {
    var obj = JSON.parse(document.getElementById("editNodeRawJSON").value);
    document.getElementById("editNodeRawJSON").value = JSON.stringify(obj, null, 2);
  } catch (e) {
    showEditModalErr("Invalid JSON: " + e.message);
  }
}

function loadEditURIIntoForm() {
  var uri = document.getElementById("editNodeURI").value;
  if (!uri || !uri.trim()) {
    showEditModalErr("Paste a share URI first.");
    return;
  }
  showEditModalErr("");
  req("POST", "/api/nodes", { action: "parse_uri", uri: uri }, function (code, text) {
    if (code === 200) {
      var res = safeJSONParse(text);
      if (!res || !res.node) {
        showEditModalErr("Invalid response from server");
        return;
      }
      var parsed = res.node;
      var curId = document.getElementById("editNodeId").value;
      var isNew = (document.getElementById("editNodeIsNew").value === "1");
      parsed.id = curId;
      populateEditModalFromNode(parsed, isNew);
      setEditTab("visual");
      showMsg("URI loaded into editor.");
    } else {
      var err = text;
      try { err = JSON.parse(text).error || text; } catch (e) { }
      showEditModalErr("URI parse error: " + err);
    }
  });
}

function copyTextFallback(val, okMsg) {
  var ta = document.createElement("textarea");
  ta.value = val;
  ta.style.position = "fixed";
  ta.style.opacity = "0";
  document.body.appendChild(ta);
  ta.focus();
  ta.select();
  try {
    if (document.execCommand("copy")) {
      showMsg(okMsg || ("Copied " + val));
    }
  } catch (e) { }
  document.body.removeChild(ta);
}

function copyTextSafe(val, okMsg) {
  if (!val) return;
  if (navigator.clipboard && navigator.clipboard.writeText) {
    try {
      var p = navigator.clipboard.writeText(val);
      if (p && typeof p.then === "function") {
        p.then(function () { showMsg(okMsg || ("Copied " + val)); }, function () { copyTextFallback(val, okMsg); });
        return;
      }
      showMsg(okMsg || ("Copied " + val));
      return;
    } catch (e) { }
  }
  copyTextFallback(val, okMsg);
}

function generateExportURI(onDone) {
  showEditModalErr("");
  var id = document.getElementById("editNodeId").value;
  var payload = { action: "export_uri", id: id };
  if (currentEditTab === "json") {
    try {
      payload.outbound = JSON.parse(document.getElementById("editNodeRawJSON").value);
      payload.name = document.getElementById("editNodeName").value;
      payload.protocol = document.getElementById("editNodeProtocol").value;
      delete payload.id;
    } catch (e) {
      showEditModalErr("Invalid JSON: " + e.message);
      return;
    }
  } else {
    syncVisualToRawJSON();
    try {
      payload.outbound = JSON.parse(document.getElementById("editNodeRawJSON").value);
      payload.name = document.getElementById("editNodeName").value;
      payload.protocol = document.getElementById("editNodeProtocol").value;
    } catch (e) { }
  }
  req("POST", "/api/nodes", payload, function (code, text) {
    if (code === 200) {
      var res = {};
      try { res = JSON.parse(text); } catch (e) { }
      var exported = res.uri || "";
      document.getElementById("editNodeExportURI").value = exported;
      if (onDone && exported) { onDone(exported); }
    } else {
      var err = text;
      try { err = JSON.parse(text).error || text; } catch (e) { }
      showEditModalErr("Export URI error: " + err);
    }
  });
}

function copyExportURI() {
  var inp = document.getElementById("editNodeExportURI");
  if (!inp || !inp.value) {
    generateExportURI(function (exported) {
      copyTextSafe(exported, "Share URI copied.");
    });
    return;
  }
  copyTextSafe(inp.value, "Share URI copied.");
}

function openCreateNode() {
  var blank = {
    id: "",
    name: "",
    protocol: "vless",
    address: "",
    port: 443,
    outbound: {
      tag: "proxy",
      protocol: "vless",
      settings: { address: "", port: 443, id: "", encryption: "none" },
      streamSettings: { network: "tcp" }
    }
  };
  currentEditTab = "visual";
  populateEditModalFromNode(blank, true);
  setEditTab("visual");
  var m = document.getElementById("nodeEditModal");
  m.className = "modal-bg";
  m.style.display = "flex";
  document.body.style.overflow = "hidden";
}

function openEditNode(id) {
  var node = null;
  for (var i = 0; i < cachedNodes.length; i++) {
    if (cachedNodes[i].id === id) { node = cachedNodes[i]; break; }
  }
  if (!node) return;
  currentEditTab = "visual";
  populateEditModalFromNode(node, false);
  setEditTab("visual");
  var m = document.getElementById("nodeEditModal");
  m.className = "modal-bg";
  m.style.display = "flex";
  document.body.style.overflow = "hidden";
}

function closeEditNode() {
  var m = document.getElementById("nodeEditModal");
  if (!m) return;
  m.className = "modal-bg hidden";
  m.style.display = "none";
  document.body.style.overflow = "";
}

function saveEditNode() {
  showEditModalErr("");
  var id = document.getElementById("editNodeId").value;
  var isNew = (document.getElementById("editNodeIsNew").value === "1");
  var uri = document.getElementById("editNodeURI").value;
  var name = document.getElementById("editNodeName").value;
  var actionName = isNew ? "create" : "edit";
  var body;

  if (uri && uri.trim()) {
    body = { action: actionName, id: id, name: name, uri: uri.trim() };
  } else if (currentEditTab === "json") {
    var parsedOb;
    try {
      parsedOb = JSON.parse(document.getElementById("editNodeRawJSON").value);
    } catch (e) {
      showEditModalErr("Invalid Raw Outbound JSON: " + e.message);
      return;
    }
    body = { action: actionName, id: id, name: name, outbound: parsedOb };
  } else {
    body = collectEditFormPayload(actionName, id);
  }

  showMsg(isNew ? "Creating node..." : "Saving node changes...");
  req("POST", "/api/nodes", body, function (code, text) {
    if (code === 200) {
      closeEditNode();
      showMsg(isNew ? "Node created successfully." : "Node updated successfully.");
      refreshStatus();
    } else {
      var err = text;
      try { err = JSON.parse(text).error || text; } catch (e) { }
      showEditModalErr(err);
      showMsg("Error: " + err);
    }
  });
}

function duplicateEditNode() {
  showEditModalErr("");
  var name = document.getElementById("editNodeName").value || "Node";
  var body;
  if (currentEditTab === "json") {
    try {
      body = { action: "create", name: name + " (Copy)", outbound: JSON.parse(document.getElementById("editNodeRawJSON").value) };
    } catch (e) {
      showEditModalErr("Invalid Raw Outbound JSON: " + e.message);
      return;
    }
  } else {
    body = collectEditFormPayload("create", "");
    body.name = name + " (Copy)";
  }
  req("POST", "/api/nodes", body, function (code, text) {
    if (code === 200) {
      closeEditNode();
      showMsg("Duplicated node created.");
      refreshStatus();
    } else {
      var err = text;
      try { err = JSON.parse(text).error || text; } catch (e) { }
      showEditModalErr(err);
    }
  });
}

function resetTrafficCounters() {
  req("POST", "/api/traffic", { action: "reset" }, function (code, text) {
    if (code === 200) {
      showMsg("Traffic session counters reset.");
      refreshStatus();
    } else {
      showMsg("Traffic reset failed: " + parseErrMsg(text, "HTTP " + code));
    }
  });
}

var pollTimer = null;
function schedulePoll() {
  if (pollTimer) clearTimeout(pollTimer);
  var statusVisible = document.getElementById("p-status") && document.getElementById("p-status").className === "card";
  var delay = document.hidden ? 30000 : (statusVisible ? 2000 : 4000);
  pollTimer = setTimeout(function () {
    refreshStatus();
    if (document.getElementById("p-clients") && document.getElementById("p-clients").className === "card") { loadClients(); }
    if (document.getElementById("p-logs").className === "card") { loadLogs(); }
    schedulePoll();
  }, delay);
}
document.addEventListener("visibilitychange", function () {
  if (!document.hidden) {
    refreshStatus();
    if (document.getElementById("p-clients") && document.getElementById("p-clients").className === "card") { loadClients(); }
    if (document.getElementById("p-logs").className === "card") { loadLogs(); }
  }
  schedulePoll();
});

function setClientFilter(kind) {
  clientFilterType = kind || "all";
  var kinds = ["all", "hotspot", "usb"];
  for (var i = 0; i < kinds.length; i++) {
    var btn = document.getElementById("clientFilter-" + kinds[i]);
    if (btn) btn.className = (kinds[i] === clientFilterType) ? "btn-active" : "";
  }
  renderClients();
}

function copyClientIP(val) {
  copyTextSafe(val, "Copied " + val);
}

function formatClientSourceTag(src) {
  if (src === "arp") return "ARP";
  if (src === "ip_neigh") return "Neigh";
  if (src === "dhcp_lease") return "DHCP";
  if (src === "hostapd") return "Hostapd";
  return src;
}

function loadClients() {
  if (flushingClients) { return; }
  var seq = ++clientsReqSeq;
  req("GET", "/api/clients", null, function (code, text) {
    if (seq !== clientsReqSeq || flushingClients) { return; }
    if (code !== 200) {
      if (!cachedClientsData) {
        var box = document.getElementById("clientsList");
        if (box) box.innerHTML = '<div class="notice-bar">Failed to scan tethered clients (HTTP ' + code + ').</div>';
      }
      return;
    }
    var parsed = safeJSONParse(text);
    if (!parsed) { return; }
    cachedClientsData = parsed;
    renderClients();
  });
}

function flushClients() {
  if (flushingClients) { return; }
  flushingClients = true;
  clientsReqSeq++;
  var btn = document.getElementById("btnFlushClients");
  if (btn) {
    btn.disabled = true;
    btn.innerHTML = "Flushing...";
  }
  req("POST", "/api/clients/flush", {}, function (code, text) {
    flushingClients = false;
    if (btn) {
      btn.disabled = false;
      btn.innerHTML = "Flush Not Connected";
    }
    if (code !== 200) {
      var errMsg = text;
      try { errMsg = JSON.parse(text).error || text; } catch (e) { }
      showMsg("Flush failed: " + (errMsg || ("HTTP " + code)));
      return;
    }
    var d = {};
    try {
      d = JSON.parse(text);
    } catch (e) {
      showMsg("Invalid response from server");
      return;
    }
    if (d.snapshot) {
      cachedClientsData = d.snapshot;
      renderClients();
    } else {
      loadClients();
    }
    var removed = d.removed_count || 0;
    var activeKept = d.active_kept || 0;
    if (d.errors && d.errors.length) {
      showMsg("Flushed " + removed + " client(s) with warnings: " + d.errors.join("; "));
      return;
    }
    if (removed > 0 || (d.flushed_neighbors || 0) > 0 || (d.flushed_leases || 0) > 0) {
      var countMsg = removed > 0
        ? (removed + " not-connected client" + (removed === 1 ? "" : "s"))
        : ((d.flushed_neighbors || 0) + " stale neighbor entry(s)");
      showMsg("Flushed " + countMsg + (activeKept > 0 ? (" (" + activeKept + " active kept)") : "") + ".");
    } else {
      showMsg("No not-connected clients to flush.");
    }
  });
}

function renderClients() {
  var d = cachedClientsData || {};
  var elTot = document.getElementById("clientsTotalCount");
  var elHot = document.getElementById("clientsHotspotCount");
  var elUsb = document.getElementById("clientsUsbCount");
  var elScan = document.getElementById("clientsScannedAt");
  if (elTot) elTot.innerHTML = String(d.total_count || 0);
  if (elHot) elHot.innerHTML = String(d.hotspot_count || 0);
  if (elUsb) elUsb.innerHTML = String(d.usb_count || 0);
  if (elScan && d.scanned_at) elScan.innerHTML = esc(d.scanned_at);

  var ifBar = document.getElementById("tetherIfBar");
  var ifaces = d.interfaces || [];
  if (ifBar) {
    if (!ifaces.length) {
      ifBar.innerHTML = '<span class="badge-ver">No active hotspot or USB tethering interfaces detected</span>';
    } else {
      var ifHtml = "";
      for (var ii = 0; ii < ifaces.length; ii++) {
        var inf = ifaces[ii];
        var tCls = (inf.type === "usb") ? "badge-ver badge-usb" : "badge-ver badge-active";
        var lbl = inf.name + " (" + (inf.type === "usb" ? "USB" : "Hotspot") + (inf.ip ? (" • " + inf.ip) : "") + ")";
        ifHtml += '<span class="' + tCls + '">' + esc(lbl) + '</span>';
      }
      ifBar.innerHTML = ifHtml;
    }
  }

  var box = document.getElementById("clientsList");
  if (!box) return;
  var qEl = document.getElementById("clientSearch");
  var q = qEl ? qEl.value.toLowerCase().trim() : "";
  var list = d.clients || [];
  var filtered = [];
  for (var i = 0; i < list.length; i++) {
    var c = list[i];
    if (clientFilterType !== "all" && c.type !== clientFilterType) { continue; }
    if (q) {
      var hay = ((c.hostname || "") + " " + (c.ip || "") + " " + (c.ipv6 || "") + " " + (c.mac || "") + " " + (c.interface || "")).toLowerCase();
      if (hay.indexOf(q) === -1) { continue; }
    }
    filtered.push(c);
  }

  if (!filtered.length) {
    box.innerHTML = '<div class="notice-bar">' +
      (list.length ? "No tethered clients match the active filter." : "No connected hotspot or USB tethering clients detected.") +
      '</div>';
    return;
  }

  var html = "";
  for (var ci = 0; ci < filtered.length; ci++) {
    var cl = filtered[ci];
    var isUsb = (cl.type === "usb");
    var typeCls = isUsb ? "badge-ver badge-usb" : "badge-ver badge-active";
    var typeLbl = isUsb ? "USB" : "Hotspot";
    var stCls = "badge-ver";
    if (cl.status === "Active") stCls = "badge-ver badge-active";
    else if (cl.status === "Idle") stCls = "badge-ver badge-warn";

    var srcs = cl.sources || [];
    var srcTags = "";
    for (var si = 0; si < srcs.length; si++) {
      srcTags += '<span class="badge-ver">' + esc(formatClientSourceTag(srcs[si])) + '</span>';
    }
    var primaryIP = cl.ip || cl.ipv6 || "-";
    var subParts = [];
    if (cl.ip) subParts.push("IP: " + cl.ip);
    if (cl.ipv6) subParts.push("IPv6: " + cl.ipv6);
    if (cl.mac) subParts.push("MAC: " + cl.mac);
    if (cl.lease_expires) subParts.push("Lease: " + cl.lease_expires);

    html += '<div class="node-item client-row' + (cl.status === "Active" ? ' selected' : '') + '">' +
      '<div class="node-info"><div class="node-head"><b>' + esc(cl.hostname || "Unnamed Device") + '</b>' +
      '<span class="' + typeCls + '">' + typeLbl + '</span>' +
      '<span class="badge-ver">' + esc(cl.interface) + '</span>' +
      '<span class="' + stCls + '">' + esc(cl.status || "Idle") + '</span>' +
      '</div><div class="node-sub">' + esc(subParts.join(" • ") || primaryIP) + '</div>' +
      (srcTags ? '<div class="row mt-6">' + srcTags + '</div>' : '') +
      '</div>' +
      '<div class="row">' +
      '<span class="badge-ver">' + esc(cl.state || "UNKNOWN") + '</span>' +
      (primaryIP !== "-" ? '<button class="btn-sm" type="button" onclick="copyClientIP(\'' + escAttr(primaryIP) + '\')">Copy IP</button>' : '') +
      '</div></div>';
  }
  box.innerHTML = html;
}
window.addEventListener("keydown", function (e) {
  if (e.key === "Escape") {
    var m = document.getElementById("nodeEditModal");
    if (m && m.style.display !== "none" && m.className.indexOf("hidden") === -1) {
      closeEditNode();
    }
  }
});

(function () {
  var modalMouseDownTarget = null;
  var m = document.getElementById("nodeEditModal");
  if (!m) return;
  m.addEventListener("mousedown", function (e) { modalMouseDownTarget = e.target; });
  m.addEventListener("click", function (e) {
    if (e.target === m && modalMouseDownTarget === m) { closeEditNode(); }
    modalMouseDownTarget = null;
  });
})();

function applyThemeUI() {
  var isLight = document.documentElement.getAttribute("data-theme") === "light";
  var tm = document.querySelector('meta[name="theme-color"]');
  if (tm) tm.setAttribute("content", isLight ? "#f2f3f5" : "#0b0c0e");
  var btn = document.getElementById("themeToggleBtn");
  if (!btn) return;
  if (isLight) {
    btn.innerHTML = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>';
    btn.title = "Switch to Dark Theme";
  } else {
    btn.innerHTML = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/></svg>';
    btn.title = "Switch to Light Theme";
  }
}

function toggleTheme() {
  var isLight = document.documentElement.getAttribute("data-theme") === "light";
  var next = isLight ? "dark" : "light";
  if (next === "light") {
    document.documentElement.setAttribute("data-theme", "light");
  } else {
    document.documentElement.removeAttribute("data-theme");
  }
  try { localStorage.setItem("pw_theme", next); } catch (e) { }
  applyThemeUI();
}

var delayOptionsPopulated = false;
function populateDelaySelectOptions() {
  if (delayOptionsPopulated) return;
  delayOptionsPopulated = true;
  var timeIds = ["delayStopTimeSel", "delayStartTimeSel", "delayRestartTimeSel"];
  for (var ti = 0; ti < timeIds.length; ti++) {
    var sel = document.getElementById(timeIds[ti]);
    if (!sel) continue;
    sel.innerHTML = "";
    for (var h = 0; h < 24; h++) {
      var opt = document.createElement("option");
      opt.value = h + ":00";
      opt.text = h + ":00";
      sel.appendChild(opt);
    }
  }
  var intSel = document.getElementById("delayRestartIntervalSel");
  if (intSel) {
    intSel.innerHTML = "";
    for (var ih = 1; ih <= 24; ih++) {
      var iopt = document.createElement("option");
      iopt.value = String(ih);
      iopt.text = ih + " Hour";
      intSel.appendChild(iopt);
    }
    intSel.value = "2";
  }
}

function setDelayTimeSelectValue(id, val) {
  var sel = document.getElementById(id);
  if (!sel) return;
  var target = val || "0:00";
  var found = false;
  for (var i = 0; i < sel.options.length; i++) {
    if (sel.options[i].value === target) {
      found = true;
      break;
    }
  }
  if (!found) {
    var opt = document.createElement("option");
    opt.value = target;
    opt.text = target;
    sel.appendChild(opt);
  }
  sel.value = target;
}

function syncDelaySettingsVisibility() {
  var stopW = document.getElementById("delayStopWeekSel") ? document.getElementById("delayStopWeekSel").value : "";
  var startW = document.getElementById("delayStartWeekSel") ? document.getElementById("delayStartWeekSel").value : "";
  var restW = document.getElementById("delayRestartWeekSel") ? document.getElementById("delayRestartWeekSel").value : "";

  var stopRow = document.getElementById("delayStopTimeRow");
  if (stopRow) stopRow.className = (stopW !== "") ? "" : "hidden";

  var startRow = document.getElementById("delayStartTimeRow");
  if (startRow) startRow.className = (startW !== "") ? "" : "hidden";

  var restTimeRow = document.getElementById("delayRestartTimeRow");
  if (restTimeRow) restTimeRow.className = (restW !== "" && restW !== "8") ? "" : "hidden";

  var restIntRow = document.getElementById("delayRestartIntervalRow");
  if (restIntRow) restIntRow.className = (restW === "8") ? "" : "hidden";
}

function applyDelaySettingsUI(d) {
  populateDelaySelectOptions();
  if (!d) d = {};
  var daemonChk = document.getElementById("delayStartDaemonChk");
  if (daemonChk) daemonChk.checked = (d.start_daemon !== false);
  var delayInput = document.getElementById("delayStartInput");
  if (delayInput) delayInput.value = String(typeof d.start_delay === "number" ? d.start_delay : 0);

  var stopWeek = document.getElementById("delayStopWeekSel");
  if (stopWeek) stopWeek.value = d.stop_week_mode || "";
  setDelayTimeSelectValue("delayStopTimeSel", d.stop_time_mode || "0:00");

  var startWeek = document.getElementById("delayStartWeekSel");
  if (startWeek) startWeek.value = d.start_week_mode || "";
  setDelayTimeSelectValue("delayStartTimeSel", d.start_time_mode || "0:00");

  var restWeek = document.getElementById("delayRestartWeekSel");
  if (restWeek) restWeek.value = d.restart_week_mode || "";
  setDelayTimeSelectValue("delayRestartTimeSel", d.restart_time_mode || "0:00");

  var restInt = document.getElementById("delayRestartIntervalSel");
  if (restInt) restInt.value = String((d.restart_interval_mode && d.restart_interval_mode >= 1) ? d.restart_interval_mode : 2);

  syncDelaySettingsVisibility();
}

function setSettingField(id, val) {
  var el = document.getElementById(id);
  if (el) el.value = val;
}

function syncXraySettingsVisibility() {
  var sniffOn = document.getElementById("xraySniffingChk") ? document.getElementById("xraySniffingChk").checked : true;
  var ovChk = document.getElementById("xrayOverrideDestChk");
  if (ovChk) ovChk.disabled = !sniffOn;
  var exclWrap = document.getElementById("xrayExcludedDomainsWrap");
  if (exclWrap) exclWrap.className = (sniffOn && ovChk && ovChk.checked) ? "mt-6" : "hidden mt-6";

  var fragOn = document.getElementById("xrayFragmentChk") ? document.getElementById("xrayFragmentChk").checked : false;
  var fragWrap = document.getElementById("xrayFragmentFields");
  if (fragWrap) fragWrap.className = fragOn ? "mt-8" : "hidden mt-8";
}

function applyForwardingSettingsUI(d) {
  if (!d) d = {};
  var pm = document.getElementById("fwdProxyMethodSel");
  if (pm) pm.value = d.proxy_method || "auto";
  var tn = document.getElementById("fwdTcpNoRedirInput");
  if (tn) tn.value = d.tcp_no_redir_ports || "disable";
  var un = document.getElementById("fwdUdpNoRedirInput");
  if (un) un.value = d.udp_no_redir_ports || "disable";
  var td = document.getElementById("fwdTcpDropInput");
  if (td) td.value = d.tcp_proxy_drop_ports || "disable";
  var ud = document.getElementById("fwdUdpDropInput");
  if (ud) ud.value = d.udp_proxy_drop_ports || "443";
  var b6 = document.getElementById("fwdBlockIpv6Chk");
  if (b6) b6.checked = (d.block_ipv6 !== false);
  var bd = document.getElementById("fwdBlockDotChk");
  if (bd) bd.checked = (d.block_dot !== false);
  var bo = document.getElementById("fwdDisableOffloadChk");
  if (bo) bo.checked = (d.disable_tether_offload !== false);
}

function applyXraySettingsUI(d) {
  if (!d) d = {};
  var ll = document.getElementById("xrayLogLevelSel");
  if (ll) ll.value = d.log_level || "";
  var bs = document.getElementById("xrayBufferSizeInput");
  if (bs) bs.value = String(typeof d.buffer_size === "number" ? d.buffer_size : 0);
  var sn = document.getElementById("xraySniffingChk");
  if (sn) sn.checked = (d.sniffing_enabled !== false);
  var ov = document.getElementById("xrayOverrideDestChk");
  if (ov) ov.checked = !!d.sniffing_override_dest;
  var ex = document.getElementById("xrayExcludedDomainsBox");
  if (ex) ex.value = (d.excluded_domains || []).join("\n");
  var fr = document.getElementById("xrayFragmentChk");
  if (fr) fr.checked = !!d.fragment;
  setDelayTimeSelectValue("xrayFragPacketsSel", d.fragment_packets || "tlshello");
  var ms = document.getElementById("xrayFragMaxSplitInput");
  if (ms) ms.value = d.fragment_max_split || "3-6";
  var fl = document.getElementById("xrayFragLengthsInput");
  if (fl) fl.value = d.fragment_lengths || "3-5,6-8,10-20";
  var fd = document.getElementById("xrayFragDelaysInput");
  if (fd) fd.value = d.fragment_delays || "10-20";
  syncXraySettingsVisibility();
}

function loadSettings() {
  populateDelaySelectOptions();
  req("GET", "/api/settings/delay", null, function (code, text) {
    if (code !== 200) return;
    try {
      applyDelaySettingsUI(JSON.parse(text));
      settingsInitialized = true;
    } catch (e) { }
  });
  req("GET", "/api/settings/forwarding", null, function (code, text) {
    if (code !== 200) return;
    try { applyForwardingSettingsUI(JSON.parse(text)); } catch (e) { }
  });
  req("GET", "/api/settings/xray", null, function (code, text) {
    if (code !== 200) return;
    try { applyXraySettingsUI(JSON.parse(text)); } catch (e) { }
  });
  loadNotifySettings(true);
  checkForUpdates(false);
}

function isSafeExternalURL(u) {
  return typeof u === "string" && /^https?:\/\//i.test(u);
}

function escHTMLAttr(s) {
  return String(s).replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/'/g, "&#39;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function applyInlineMarkdownStyles(s) {
  s = s.replace(/\*\*\*([^*\n]+?)\*\*\*/g, "<strong><em>$1</em></strong>");
  s = s.replace(/\*\*([^*\n]+?)\*\*/g, "<strong>$1</strong>");
  s = s.replace(/(^|[^a-zA-Z0-9])__([^_\n]+?)__(?=$|[^a-zA-Z0-9])/g, "$1<strong>$2</strong>");
  s = s.replace(/~~([^~\n]+?)~~/g, "<del>$1</del>");
  s = s.replace(/\*([^*\n]+?)\*/g, "<em>$1</em>");
  s = s.replace(/(^|[^a-zA-Z0-9])_([^_\n]+?)_(?=$|[^a-zA-Z0-9])/g, "$1<em>$2</em>");
  return s;
}

function renderMarkdownInline(text) {
  var tokens = [];
  function pushToken(html) {
    var idx = tokens.length;
    tokens.push(html);
    return "\x00" + idx + "\x00";
  }

  var s = esc(String(text || "").replace(/\x00/g, ""));

  s = s.replace(/`([^`\n]+)`/g, function (_, code) {
    return pushToken("<code>" + code + "</code>");
  });

  s = s.replace(/\[([^\]]+)\]\((https?:\/\/(?:(?!&lt;|&gt;)[^\s()])+)\)/g, function (full, label, mUrl) {
    var rawUrl = mUrl.replace(/&amp;/g, "&");
    if (!isSafeExternalURL(rawUrl)) return full;
    return pushToken('<a href="' + escHTMLAttr(rawUrl) + '" target="_blank" rel="noopener noreferrer">' + applyInlineMarkdownStyles(label) + "</a>");
  });

  s = s.replace(/(https?:\/\/(?:(?!&lt;|&gt;)[^\s()])+)/g, function (mUrl) {
    var trail = "";
    while (/[.,;:!?]$/.test(mUrl)) {
      trail = mUrl.charAt(mUrl.length - 1) + trail;
      mUrl = mUrl.slice(0, -1);
    }
    var rawUrl = mUrl.replace(/&amp;/g, "&");
    if (!isSafeExternalURL(rawUrl)) return mUrl + trail;
    return pushToken('<a href="' + escHTMLAttr(rawUrl) + '" target="_blank" rel="noopener noreferrer">' + esc(rawUrl) + "</a>") + trail;
  });

  s = applyInlineMarkdownStyles(s);

  for (var pass = 0; pass < 4 && s.indexOf("\x00") !== -1; pass++) {
    s = s.replace(/\x00(\d+)\x00/g, function (_, idx) {
      var n = parseInt(idx, 10);
      return (n >= 0 && n < tokens.length) ? tokens[n] : "";
    });
  }
  return s;
}

function renderMarkdown(src) {
  var lines = String(src || "").replace(/\r\n/g, "\n").replace(/\r/g, "\n").replace(/\x00/g, "").split("\n");
  var out = [];
  var inCode = false;
  var codeLines = [];
  var listTag = "";
  var paraLines = [];
  var quoteLines = [];

  function closePara() {
    if (!paraLines.length) return;
    var parts = [];
    for (var p = 0; p < paraLines.length; p++) {
      parts.push(renderMarkdownInline(paraLines[p]));
    }
    out.push("<p>" + parts.join("<br>") + "</p>");
    paraLines = [];
  }

  function closeList() {
    if (!listTag) return;
    out.push("</" + listTag + ">");
    listTag = "";
  }

  function closeQuote() {
    if (!quoteLines.length) return;
    var parts = [];
    for (var q = 0; q < quoteLines.length; q++) {
      parts.push(renderMarkdownInline(quoteLines[q]));
    }
    out.push("<blockquote>" + parts.join("<br>") + "</blockquote>");
    quoteLines = [];
  }

  for (var i = 0; i < lines.length; i++) {
    var line = lines[i];

    if (inCode) {
      if (/^\s*```/.test(line)) {
        out.push("<pre><code>" + esc(codeLines.join("\n")) + "</code></pre>");
        inCode = false;
        codeLines = [];
      } else {
        codeLines.push(line);
      }
      continue;
    }

    if (/^\s*```/.test(line)) {
      closePara();
      closeList();
      closeQuote();
      inCode = true;
      codeLines = [];
      continue;
    }

    if (/^\s*$/.test(line)) {
      closePara();
      closeList();
      closeQuote();
      continue;
    }

    var hm = /^(#{1,6})\s+(.+?)\s*#*$/.exec(line);
    if (hm) {
      closePara();
      closeList();
      closeQuote();
      var lvl = hm[1].length;
      out.push("<h" + lvl + ">" + renderMarkdownInline(hm[2]) + "</h" + lvl + ">");
      continue;
    }

    if (/^(?:\s*[-*_]){3,}\s*$/.test(line)) {
      closePara();
      closeList();
      closeQuote();
      out.push("<hr>");
      continue;
    }

    var qm = /^\s*>\s?(.*)$/.exec(line);
    if (qm) {
      closePara();
      closeList();
      quoteLines.push(qm[1]);
      continue;
    }

    var ulm = /^\s*[-*+]\s+(.+)$/.exec(line);
    if (ulm) {
      closePara();
      closeQuote();
      if (listTag !== "ul") {
        closeList();
        out.push("<ul>");
        listTag = "ul";
      }
      out.push("<li>" + renderMarkdownInline(ulm[1]) + "</li>");
      continue;
    }

    var olm = /^\s*\d+[.)]\s+(.+)$/.exec(line);
    if (olm) {
      closePara();
      closeQuote();
      if (listTag !== "ol") {
        closeList();
        out.push("<ol>");
        listTag = "ol";
      }
      out.push("<li>" + renderMarkdownInline(olm[1]) + "</li>");
      continue;
    }

    closeList();
    closeQuote();
    paraLines.push(line);
  }

  if (inCode) {
    out.push("<pre><code>" + esc(codeLines.join("\n")) + "</code></pre>");
  }
  closePara();
  closeList();
  closeQuote();

  return out.join("");
}

function formatAssetSizeShort(bytes) {
  var b = Number(bytes) || 0;
  if (b >= 1048576) return (b / 1048576).toFixed(1) + " MB";
  if (b >= 1024) return Math.round(b / 1024) + " KB";
  return b + " B";
}

function applyUpdateUI(d) {
  if (!d) return;
  var hdrBadge = document.getElementById("updateAvailBadge");
  var badge = document.getElementById("updateStatusBadge");
  var meta = document.getElementById("updateMeta");
  var details = document.getElementById("updateDetailsWrap");
  var assetsEl = document.getElementById("updateAssetsList");
  var notesEl = document.getElementById("updateNotesBox");
  var relLink = document.getElementById("updateReleaseLink");

  var curVer = d.current_version || "--";
  var latestVer = d.latest_version || "";
  var avail = !!d.update_available;
  var safeRelUrl = isSafeExternalURL(d.release_url) ? d.release_url : "https://github.com/Incognito-Coder/passwall-android/releases/latest";

  if (relLink) {
    relLink.href = safeRelUrl;
  }
  if (hdrBadge) {
    if (avail && latestVer) {
      hdrBadge.className = "badge on";
      hdrBadge.textContent = "Update " + latestVer;
    } else {
      hdrBadge.className = "badge on hidden";
    }
  }
  if (d.error) {
    if (badge) {
      badge.className = "badge off";
      badge.textContent = "CHECK FAILED";
    }
    if (meta) {
      meta.textContent = "Current: " + curVer + " | Error: " + d.error;
    }
    if (details) details.className = "hidden mb-10";
    return;
  }
  if (badge) {
    if (avail) {
      badge.className = "badge on";
      badge.textContent = "UPDATE AVAILABLE";
    } else if (latestVer) {
      badge.className = "badge-ver";
      badge.textContent = "UP TO DATE";
    } else {
      badge.className = "badge-ver";
      badge.textContent = "Not checked";
    }
  }
  if (meta) {
    var parts = ["Current: " + curVer];
    if (latestVer) parts.push("Latest: " + latestVer);
    if (d.published_at) parts.push("Published: " + d.published_at);
    if (d.checked_at) parts.push("Checked: " + d.checked_at);
    if (d.source) parts.push("via " + d.source);
    meta.textContent = parts.join(" | ");
  }
  var hasAssets = d.assets && d.assets.length > 0;
  var hasNotes = d.release_notes && String(d.release_notes).trim() !== "";
  if (details) {
    if (avail && (hasAssets || hasNotes)) {
      details.className = "mb-10";
    } else if (hasNotes && !avail) {
      details.className = "mb-10";
    } else {
      details.className = "hidden mb-10";
    }
  }
  if (assetsEl) {
    if (avail && hasAssets) {
      var html = "";
      for (var i = 0; i < d.assets.length; i++) {
        var a = d.assets[i];
        if (!a || !isSafeExternalURL(a.url)) continue;
        html += '<a class="btn-sm btn-link" href="' + escAttr(a.url) + '" target="_blank" rel="noopener noreferrer">' +
          esc(a.name) + " (" + esc(formatAssetSizeShort(a.size)) + ")</a>";
      }
      assetsEl.innerHTML = html;
      assetsEl.className = html ? "update-assets mb-8" : "hidden";
    } else {
      assetsEl.innerHTML = "";
      assetsEl.className = "hidden";
    }
  }
  if (notesEl) {
    if (hasNotes) {
      notesEl.innerHTML = renderMarkdown(d.release_notes);
      notesEl.className = "update-notes";
    } else {
      notesEl.innerHTML = "";
      notesEl.className = "update-notes hidden";
    }
  }
}

function checkForUpdates(force) {
  var btn = document.getElementById("btnCheckUpdate");
  if (force && btn) {
    btn.disabled = true;
    btn.textContent = "Checking...";
  }
  var url = force ? "/api/update?refresh=1" : "/api/update";
  req("GET", url, null, function (code, text) {
    if (force && btn) {
      btn.disabled = false;
      btn.textContent = "Check for Updates";
    }
    var d = safeJSONParse(text);
    if (d) {
      applyUpdateUI(d);
    }
    if (force) {
      if (code === 200 && d) {
        if (d.update_available) {
          showMsg("Update available: " + d.latest_version + " (current " + d.current_version + ").");
        } else {
          showMsg("Passwall is up to date (" + (d.current_version || "--") + ").");
        }
      } else {
        showMsg("Update check failed: " + parseErrMsg(text, "HTTP " + code));
      }
    }
  });
}

function applyNotifySettingsUI(d) {
  if (!d) d = {};
  var chk = document.getElementById("notifyEnabledChk");
  if (chk) chk.checked = (d.enabled !== false);
  var badge = document.getElementById("notifyHelperBadge");
  var meta = document.getElementById("notifyHelperMeta");
  var installed = !!d.helper_installed;
  if (badge) {
    badge.className = installed ? "badge on" : "badge-ver";
    badge.innerHTML = installed ? "HELPER INSTALLED" : "NOT INSTALLED";
  }
  if (meta) {
    var pkg = d.helper_package || "com.incognito.notificationhelper";
    if (installed) {
      meta.innerHTML = "Package: " + esc(pkg);
    } else {
      meta.innerHTML = "Not installed: " + esc(pkg);
    }
  }
}

function loadNotifySettings(refresh) {
  var q = refresh ? "?refresh=1" : "";
  req("GET", "/api/settings/notify" + q, null, function (code, text) {
    if (code !== 200) return;
    try { applyNotifySettingsUI(JSON.parse(text)); } catch (e) { }
  });
}

function saveNotifySettings(enabled) {
  req("POST", "/api/settings/notify", { enabled: !!enabled }, function (code, text) {
    if (code === 200) {
      try { applyNotifySettingsUI(JSON.parse(text)); } catch (e) { }
      showMsg("Android notifications " + (enabled ? "enabled." : "disabled."));
      refreshStatus();
    } else {
      showMsg("Notification settings error: " + parseErrMsg(text, "HTTP " + code));
      loadNotifySettings(true);
    }
  });
}

function sendTestNotification() {
  var btn = document.getElementById("btnSendTestNotify");
  if (btn) btn.disabled = true;
  showMsg("Sending test notification to Passwall Helper...");
  req("POST", "/api/notify/test", {
    title: "Passwall Helper",
    message: "Test notification from Passwall Android WebUI.",
    type: "success",
    tag: "passwall-test"
  }, function (code, text) {
    if (btn) btn.disabled = false;
    loadNotifySettings(true);
    if (code === 200) {
      showMsg("Test notification sent.");
    } else {
      var err = {};
      try { err = JSON.parse(text); } catch (e) { }
      showMsg("Notify error: " + (err.error || text));
    }
  });
}

function saveForwardingSettings() {
  var payload = {
    proxy_method: document.getElementById("fwdProxyMethodSel") ? document.getElementById("fwdProxyMethodSel").value : "auto",
    tcp_no_redir_ports: document.getElementById("fwdTcpNoRedirInput") ? document.getElementById("fwdTcpNoRedirInput").value : "disable",
    udp_no_redir_ports: document.getElementById("fwdUdpNoRedirInput") ? document.getElementById("fwdUdpNoRedirInput").value : "disable",
    tcp_proxy_drop_ports: document.getElementById("fwdTcpDropInput") ? document.getElementById("fwdTcpDropInput").value : "disable",
    udp_proxy_drop_ports: document.getElementById("fwdUdpDropInput") ? document.getElementById("fwdUdpDropInput").value : "443",
    block_ipv6: document.getElementById("fwdBlockIpv6Chk") ? document.getElementById("fwdBlockIpv6Chk").checked : true,
    block_dot: document.getElementById("fwdBlockDotChk") ? document.getElementById("fwdBlockDotChk").checked : true,
    disable_tether_offload: document.getElementById("fwdDisableOffloadChk") ? document.getElementById("fwdDisableOffloadChk").checked : true
  };
  showMsg("Applying forwarding settings...");
  req("POST", "/api/settings/forwarding", payload, function (code, text) {
    if (code === 200) {
      try { applyForwardingSettingsUI(JSON.parse(text)); } catch (e) { }
      settingsInitialized = true;
      showMsg("Forwarding settings updated.");
      refreshStatus();
    } else {
      var err = {};
      try { err = JSON.parse(text); } catch (e) { }
      showMsg("Forwarding error: " + (err.error || text));
    }
  });
}

function saveXraySettings() {
  var rawBuf = document.getElementById("xrayBufferSizeInput") ? document.getElementById("xrayBufferSizeInput").value.trim() : "0";
  var bufSize = /^\d+$/.test(rawBuf) ? parseInt(rawBuf, 10) : NaN;
  if (isNaN(bufSize) || bufSize < 0 || bufSize > 65536) {
    showMsg("Buffer Size must be between 0 and 65536 KiB.");
    return;
  }
  var rawExcl = document.getElementById("xrayExcludedDomainsBox") ? document.getElementById("xrayExcludedDomainsBox").value : "";
  var exclLines = rawExcl.split(/[\r\n,]+/);
  var cleanExcl = [];
  for (var i = 0; i < exclLines.length; i++) {
    var trimmed = exclLines[i].trim();
    if (trimmed) cleanExcl.push(trimmed);
  }
  var payload = {
    log_level: document.getElementById("xrayLogLevelSel") ? document.getElementById("xrayLogLevelSel").value : "",
    buffer_size: bufSize,
    sniffing_enabled: document.getElementById("xraySniffingChk") ? document.getElementById("xraySniffingChk").checked : true,
    sniffing_override_dest: document.getElementById("xrayOverrideDestChk") ? document.getElementById("xrayOverrideDestChk").checked : false,
    excluded_domains: cleanExcl,
    fragment: document.getElementById("xrayFragmentChk") ? document.getElementById("xrayFragmentChk").checked : false,
    fragment_packets: document.getElementById("xrayFragPacketsSel") ? document.getElementById("xrayFragPacketsSel").value : "tlshello",
    fragment_max_split: document.getElementById("xrayFragMaxSplitInput") ? document.getElementById("xrayFragMaxSplitInput").value : "3-6",
    fragment_lengths: document.getElementById("xrayFragLengthsInput") ? document.getElementById("xrayFragLengthsInput").value : "3-5,6-8,10-20",
    fragment_delays: document.getElementById("xrayFragDelaysInput") ? document.getElementById("xrayFragDelaysInput").value : "10-20"
  };
  showMsg("Applying Xray settings...");
  req("POST", "/api/settings/xray", payload, function (code, text) {
    if (code === 200) {
      try { applyXraySettingsUI(JSON.parse(text)); } catch (e) { }
      settingsInitialized = true;
      showMsg("Xray settings updated.");
      refreshStatus();
    } else {
      var err = {};
      try { err = JSON.parse(text); } catch (e) { }
      showMsg("Xray settings error: " + (err.error || text));
    }
  });
}

function saveDelaySettings() {
  var rawDelay = document.getElementById("delayStartInput") ? document.getElementById("delayStartInput").value.trim() : "0";
  var startDelay = /^\d+$/.test(rawDelay) ? parseInt(rawDelay, 10) : NaN;
  if (isNaN(startDelay) || startDelay < 0 || startDelay > 86400) {
    showMsg("Delay Start must be between 0 and 86400 seconds.");
    return;
  }
  var payload = {
    start_daemon: document.getElementById("delayStartDaemonChk") ? document.getElementById("delayStartDaemonChk").checked : true,
    start_delay: startDelay,
    stop_week_mode: document.getElementById("delayStopWeekSel") ? document.getElementById("delayStopWeekSel").value : "",
    stop_time_mode: document.getElementById("delayStopTimeSel") ? document.getElementById("delayStopTimeSel").value : "0:00",
    start_week_mode: document.getElementById("delayStartWeekSel") ? document.getElementById("delayStartWeekSel").value : "",
    start_time_mode: document.getElementById("delayStartTimeSel") ? document.getElementById("delayStartTimeSel").value : "0:00",
    restart_week_mode: document.getElementById("delayRestartWeekSel") ? document.getElementById("delayRestartWeekSel").value : "",
    restart_time_mode: document.getElementById("delayRestartTimeSel") ? document.getElementById("delayRestartTimeSel").value : "0:00",
    restart_interval_mode: parseInt(document.getElementById("delayRestartIntervalSel") ? document.getElementById("delayRestartIntervalSel").value : "2", 10) || 2
  };
  showMsg("Saving delay & scheduler settings...");
  req("POST", "/api/settings/delay", payload, function (code, text) {
    if (code === 200) {
      try { applyDelaySettingsUI(JSON.parse(text)); } catch (e) { }
      settingsInitialized = true;
      showMsg("Delay & scheduler settings saved.");
      refreshStatus();
    } else {
      var err = {};
      try { err = JSON.parse(text); } catch (e) { }
      showMsg("Settings error: " + (err.error || text));
    }
  });
}

applyThemeUI();
refreshStatus();
checkForUpdates(false);
schedulePoll();

function openGeoview(fileKind) {
  selectGeoviewFile(fileKind);
  var sec = document.getElementById("geoviewSection");
  if (sec && sec.scrollIntoView) {
    sec.scrollIntoView({ behavior: "smooth", block: "start" });
  }
}

function selectGeoviewFile(fileKind) {
  geoviewFile = (fileKind === "geoip") ? "geoip" : "geosite";
  geoviewSelectedTag = "";
  geoviewSelectedAttr = "";
  geoviewBrowseData = null;
  geoviewOffset = 0;
  var gsBtn = document.getElementById("geoviewFile-geosite");
  var giBtn = document.getElementById("geoviewFile-geoip");
  if (gsBtn) gsBtn.className = (geoviewFile === "geosite") ? "btn-active" : "";
  if (giBtn) giBtn.className = (geoviewFile === "geoip") ? "btn-active" : "";
  loadGeoviewTags(true);
}

function loadGeoviewTags(resetEntryHint) {
  var seq = ++geoviewTagsReqSeq;
  var listEl = document.getElementById("geoviewTagList");
  var badgeEl = document.getElementById("geoviewMetaBadge");
  if (listEl) listEl.innerHTML = "<div class=\"meta\" style=\"padding:10px\">Loading " + esc(geoviewFile) + ".dat tags...</div>";
  if (resetEntryHint) {
    renderGeoviewEmptyEntries("Select a category on the left or run Lookup above.");
  }
  req("GET", "/api/geo/view/tags?file=" + encodeURIComponent(geoviewFile), null, function (code, text) {
    if (seq !== geoviewTagsReqSeq) return;
    if (code !== 200) {
      if (badgeEl) badgeEl.innerHTML = "Error";
      if (listEl) listEl.innerHTML = "<div class=\"meta text-danger\" style=\"padding:10px\">Failed loading tags</div>";
      return;
    }
    var data = safeJSONParse(text);
    if (!data) {
      if (badgeEl) badgeEl.innerHTML = "Error";
      if (listEl) listEl.innerHTML = "<div class=\"meta text-danger\" style=\"padding:10px\">Invalid server response</div>";
      return;
    }
    geoviewTagsData = data;
    if (!data.exists) {
      if (badgeEl) badgeEl.innerHTML = "Missing file";
      if (listEl) listEl.innerHTML = "<div class=\"meta text-danger\" style=\"padding:10px\">" + esc(data.file) + ".dat is not installed.</div>";
      return;
    }
    if (badgeEl) {
      badgeEl.innerHTML = esc(data.file) + ": " + data.tag_count + " tags · " + Number(data.total_rules || 0).toLocaleString() + " rules";
    }
    renderGeoviewTags();
  });
}

function renderGeoviewTags() {
  var listEl = document.getElementById("geoviewTagList");
  if (!listEl) return;
  if (!geoviewTagsData || !geoviewTagsData.exists) return;

  var q = "";
  var searchEl = document.getElementById("geoviewTagSearch");
  if (searchEl) q = searchEl.value.trim().toLowerCase();
  var qNoAt = q.replace(/^@/, "");

  var tags = geoviewTagsData.tags || [];
  var filtered = [];
  for (var i = 0; i < tags.length; i++) {
    var t = tags[i];
    if (q) {
      var tagHit = (t.tag || "").toLowerCase().indexOf(q) !== -1;
      var attrHit = false;
      var attrs = t.attributes || [];
      for (var j = 0; j < attrs.length; j++) {
        if (attrs[j].toLowerCase().indexOf(qNoAt) !== -1) { attrHit = true; break; }
      }
      if (q.charAt(0) === "@" ? !attrHit : (!tagHit && !attrHit)) continue;
    }
    filtered.push(t);
  }

  if (filtered.length === 0) {
    listEl.innerHTML = "<div class=\"meta\" style=\"padding:10px\">No matching categories found.</div>";
    return;
  }

  var html = "";
  var renderCap = Math.min(filtered.length, 400);
  for (var i = 0; i < renderCap; i++) {
    var item = filtered[i];
    var activeCls = (item.tag === geoviewSelectedTag) ? " active" : "";
    var attrTxt = (item.attributes && item.attributes.length > 0)
      ? ("<div class=\"node-sub\">@" + esc(item.attributes.slice(0, 4).join(" @")) + (item.attributes.length > 4 ? " ..." : "") + "</div>")
      : "";
    html += "<div class=\"geoview-tag-row" + activeCls + "\" data-tag=\"" + escAttr(item.tag) + "\" onclick=\"selectGeoviewTagFromRow(this)\">" +
      "<div class=\"geoview-row-main\"><div class=\"geoview-rule-text\">" + esc(item.rule_tag) + "</div>" + attrTxt + "</div>" +
      "<span class=\"badge-ver\">" + item.count + "</span>" +
      "</div>";
  }
  if (filtered.length > renderCap) {
    html += "<div class=\"meta\" style=\"padding:8px 10px\">Showing first " + renderCap + " of " + filtered.length + " matching tags — narrow your filter to see more.</div>";
  }
  listEl.innerHTML = html;
}

function selectGeoviewTagFromRow(el) {
  if (!el) return;
  selectGeoviewTag(el.getAttribute("data-tag") || "", "");
}

function selectGeoviewTag(tag, attr, fileOverride) {
  var switchedFile = !!(fileOverride && fileOverride !== geoviewFile);
  if (switchedFile) {
    geoviewFile = (fileOverride === "geoip") ? "geoip" : "geosite";
    geoviewTagsData = null;
    geoviewBrowseData = null;
    var gsBtn = document.getElementById("geoviewFile-geosite");
    var giBtn = document.getElementById("geoviewFile-geoip");
    if (gsBtn) gsBtn.className = (geoviewFile === "geosite") ? "btn-active" : "";
    if (giBtn) giBtn.className = (geoviewFile === "geoip") ? "btn-active" : "";
    loadGeoviewTags(false);
  }
  geoviewSelectedTag = tag || "";
  geoviewSelectedAttr = attr || "";
  geoviewOffset = 0;
  var entrySearchEl = document.getElementById("geoviewEntrySearch");
  if (entrySearchEl) entrySearchEl.value = "";
  if (!switchedFile) renderGeoviewTags();
  loadGeoviewEntries(0);
}

function renderGeoviewEmptyEntries(message) {
  var lblEl = document.getElementById("geoviewActiveTagLabel");
  var addEl = document.getElementById("geoviewTagAddBtns");
  var chipsEl = document.getElementById("geoviewAttrChips");
  var listEl = document.getElementById("geoviewEntryList");
  var pagerEl = document.getElementById("geoviewPager");
  if (lblEl) lblEl.innerHTML = "Select a category tag";
  if (addEl) addEl.className = "row hidden";
  if (chipsEl) { chipsEl.innerHTML = ""; chipsEl.className = "chip-row hidden"; }
  if (listEl) listEl.innerHTML = "<div class=\"meta\" style=\"padding:10px\">" + esc(message) + "</div>";
  if (pagerEl) pagerEl.className = "geoview-pager hidden";
}

function loadGeoviewEntries(offset) {
  if (!geoviewSelectedTag) {
    renderGeoviewEmptyEntries("Select a category on the left or run Lookup above.");
    return;
  }
  geoviewOffset = Math.max(0, offset || 0);
  var seq = ++geoviewBrowseReqSeq;
  var qEl = document.getElementById("geoviewEntrySearch");
  var q = qEl ? qEl.value.trim() : "";
  var listEl = document.getElementById("geoviewEntryList");
  if (listEl) listEl.innerHTML = "<div class=\"meta\" style=\"padding:10px\">Decoding rules...</div>";

  var url = "/api/geo/view/entries?file=" + encodeURIComponent(geoviewFile) +
    "&tag=" + encodeURIComponent(geoviewSelectedTag) +
    "&attr=" + encodeURIComponent(geoviewSelectedAttr) +
    "&q=" + encodeURIComponent(q) +
    "&offset=" + geoviewOffset +
    "&limit=" + geoviewLimit;

  req("GET", url, null, function (code, text) {
    if (seq !== geoviewBrowseReqSeq) return;
    if (code !== 200) {
      var err = {};
      try { err = JSON.parse(text); } catch (e) { }
      renderGeoviewEmptyEntries("Error: " + (err.error || text));
      return;
    }
    var parsed = safeJSONParse(text);
    if (!parsed) {
      renderGeoviewEmptyEntries("Error: Invalid JSON response");
      return;
    }
    geoviewBrowseData = parsed;
    renderGeoviewEntries();
  });
}

function pageGeoviewEntries(dir) {
  var nextOffset = Math.max(0, geoviewOffset + (dir * geoviewLimit));
  loadGeoviewEntries(nextOffset);
}

function setGeoviewAttrFilter(btn) {
  geoviewSelectedAttr = btn ? (btn.getAttribute("data-attr") || "") : "";
  loadGeoviewEntries(0);
}

function renderGeoviewEntries() {
  var d = geoviewBrowseData;
  if (!d) return;
  var lblEl = document.getElementById("geoviewActiveTagLabel");
  var addEl = document.getElementById("geoviewTagAddBtns");
  var chipsEl = document.getElementById("geoviewAttrChips");
  var listEl = document.getElementById("geoviewEntryList");
  var pagerEl = document.getElementById("geoviewPager");
  var pageInfoEl = document.getElementById("geoviewPageInfo");
  var prevBtn = document.getElementById("btnGeoviewPrev");
  var nextBtn = document.getElementById("btnGeoviewNext");

  if (lblEl) {
    lblEl.innerHTML = esc(d.rule_tag) + " <span class=\"text-muted\" style=\"font-weight:500\">(" + d.filtered + (d.filtered !== d.total ? " / " + d.total : "") + ")</span>" +
      (d.inverse_match ? " <span class=\"badge-ver badge-warn\">inverse</span>" : "");
  }
  if (addEl) addEl.className = "row";

  if (chipsEl) {
    var attrKeys = d.attributes ? Object.keys(d.attributes).sort() : [];
    if (attrKeys.length > 0) {
      var chipsHtml = "<button class=\"btn-sm" + (geoviewSelectedAttr === "" ? " btn-active" : "") + "\" type=\"button\" data-attr=\"\" onclick=\"setGeoviewAttrFilter(this)\">All (" + d.total + ")</button>";
      for (var k = 0; k < attrKeys.length; k++) {
        var ak = attrKeys[k];
        var cls = (geoviewSelectedAttr === ak) ? "btn-sm btn-active" : "btn-sm";
        chipsHtml += "<button class=\"" + cls + "\" type=\"button\" data-attr=\"" + escAttr(ak) + "\" onclick=\"setGeoviewAttrFilter(this)\">@" + esc(ak) + " (" + d.attributes[ak] + ")</button>";
      }
      chipsEl.innerHTML = chipsHtml;
      chipsEl.className = "chip-row";
    } else {
      chipsEl.innerHTML = "";
      chipsEl.className = "chip-row hidden";
    }
  }

  var items = d.items || [];
  if (listEl) {
    if (items.length === 0) {
      listEl.innerHTML = "<div class=\"meta\" style=\"padding:10px\">No entries match this filter.</div>";
    } else {
      var html = "";
      for (var i = 0; i < items.length; i++) {
        var it = items[i];
        var metaParts = [];
        if (it.family) metaParts.push(it.family);
        else if (it.type) metaParts.push(it.type);
        if (it.attributes && it.attributes.length > 0) metaParts.push("@" + it.attributes.join(" @"));
        var subHtml = metaParts.length > 0 ? ("<div class=\"node-sub\">" + esc(metaParts.join(" · ")) + "</div>") : "";
        html += "<div class=\"geoview-entry-row\">" +
          "<div class=\"geoview-row-main\"><div class=\"geoview-rule-text\">" + esc(it.rule) + "</div>" + subHtml + "</div>" +
          "<div class=\"row\">" +
          "<button class=\"btn-sm\" type=\"button\" data-rule=\"" + escAttr(it.rule) + "\" onclick=\"addGeoviewRuleFromBtn(this,'direct')\">+ Direct</button>" +
          "<button class=\"btn-sm btn-blue\" type=\"button\" data-rule=\"" + escAttr(it.rule) + "\" onclick=\"addGeoviewRuleFromBtn(this,'proxy')\">+ Proxy</button>" +
          "<button class=\"btn-sm btn-red\" type=\"button\" data-rule=\"" + escAttr(it.rule) + "\" onclick=\"addGeoviewRuleFromBtn(this,'block')\">+ Block</button>" +
          "</div></div>";
      }
      listEl.innerHTML = html;
    }
  }

  if (pagerEl && pageInfoEl) {
    if (d.filtered > 0) {
      pagerEl.className = "geoview-pager";
      var startNum = d.offset + 1;
      var endNum = d.offset + items.length;
      pageInfoEl.innerHTML = "Showing " + startNum + "–" + endNum + " of " + d.filtered;
      if (prevBtn) prevBtn.disabled = (d.offset <= 0);
      if (nextBtn) nextBtn.disabled = !d.has_more;
    } else {
      pagerEl.className = "geoview-pager hidden";
    }
  }
}

function runGeoviewLookup() {
  var inpEl = document.getElementById("geoviewLookupInput");
  var modeEl = document.getElementById("geoviewLookupMode");
  var resEl = document.getElementById("geoviewLookupResults");
  var q = inpEl ? inpEl.value.trim() : "";
  if (!q) {
    if (resEl) { resEl.innerHTML = ""; resEl.className = "hidden mb-10"; }
    showMsg("Enter a domain, IP, CIDR, or search keyword.");
    return;
  }
  var mode = modeEl ? modeEl.value : "auto";
  var seq = ++geoviewLookupReqSeq;
  if (resEl) {
    resEl.className = "section-box mb-10";
    resEl.innerHTML = "<div class=\"meta\" style=\"margin:0\">Scanning installed .dat files for <b>" + esc(q) + "</b>...</div>";
  }

  req("GET", "/api/geo/view/lookup?file=all&mode=" + encodeURIComponent(mode) + "&q=" + encodeURIComponent(q), null, function (code, text) {
    if (seq !== geoviewLookupReqSeq) return;
    if (!resEl) return;
    if (code !== 200) {
      var err = {};
      try { err = JSON.parse(text); } catch (e) { }
      resEl.className = "notice-bar mb-10";
      resEl.innerHTML = esc(err.error || text);
      return;
    }
    var data = safeJSONParse(text);
    if (!data) {
      resEl.className = "notice-bar mb-10";
      resEl.innerHTML = "Invalid server response.";
      return;
    }
    renderGeoviewLookupResults(data);
  });
}

function renderGeoviewLookupResults(data) {
  var resEl = document.getElementById("geoviewLookupResults");
  if (!resEl) return;
  var matches = data.matches || [];
  var head = "<div class=\"header\" style=\"margin-bottom:6px\">" +
    "<div class=\"section-heading\" style=\"margin-bottom:0\">Lookup (" + esc(data.kind) + "): <code>" + esc(data.query) + "</code> · " + data.total_matches + " match" + (data.total_matches === 1 ? "" : "es") + "</div>" +
    "<button class=\"btn-sm\" type=\"button\" onclick=\"clearGeoviewLookup()\">Close</button>" +
    "</div>";

  if (matches.length === 0) {
    resEl.className = "section-box mb-10";
    resEl.innerHTML = head + "<div class=\"meta\" style=\"margin:0\">No matching categories or rules found in " + esc((data.scanned_files || []).join(", ") || "installed .dat files") + ".</div>";
    return;
  }

  var html = head + "<div class=\"geoview-list\" style=\"max-height:240px\">";
  for (var i = 0; i < matches.length; i++) {
    var m = matches[i];
    var attrTxt = (m.attributes && m.attributes.length > 0) ? (" · @" + esc(m.attributes.join(" @"))) : "";
    var countTxt = (m.total_matched > 1) ? (" (" + m.total_matched + " matches)") : "";
    html += "<div class=\"geoview-entry-row\">" +
      "<div class=\"geoview-row-main\">" +
      "<div class=\"geoview-rule-text\"><b>" + esc(m.rule_tag) + "</b> <span class=\"text-muted\">→ " + esc(m.matched_rule) + esc(countTxt) + attrTxt + "</span></div>" +
      "</div>" +
      "<div class=\"row\">" +
      "<button class=\"btn-sm\" type=\"button\" data-file=\"" + escAttr(m.file) + "\" data-tag=\"" + escAttr(m.tag) + "\" onclick=\"browseLookupMatch(this)\">Browse</button>" +
      "<button class=\"btn-sm\" type=\"button\" data-rule=\"" + escAttr(m.rule_tag) + "\" onclick=\"addGeoviewRuleFromBtn(this,'direct')\">+ Direct</button>" +
      "<button class=\"btn-sm btn-blue\" type=\"button\" data-rule=\"" + escAttr(m.rule_tag) + "\" onclick=\"addGeoviewRuleFromBtn(this,'proxy')\">+ Proxy</button>" +
      "<button class=\"btn-sm btn-red\" type=\"button\" data-rule=\"" + escAttr(m.rule_tag) + "\" onclick=\"addGeoviewRuleFromBtn(this,'block')\">+ Block</button>" +
      "</div></div>";
  }
  html += "</div>";
  resEl.className = "section-box mb-10";
  resEl.innerHTML = html;
}

function clearGeoviewLookup() {
  var resEl = document.getElementById("geoviewLookupResults");
  if (resEl) { resEl.innerHTML = ""; resEl.className = "hidden mb-10"; }
}

function browseLookupMatch(btn) {
  if (!btn) return;
  selectGeoviewTag(btn.getAttribute("data-tag") || "", "", btn.getAttribute("data-file") || "geosite");
}

function addSelectedGeoviewTag(target) {
  if (!geoviewBrowseData || !geoviewBrowseData.rule_tag) return;
  addGeoviewRule(target, geoviewBrowseData.rule_tag);
}

function addGeoviewRuleFromBtn(btn, target) {
  if (!btn) return;
  addGeoviewRule(target, btn.getAttribute("data-rule") || "");
}

function addGeoviewRule(target, ruleText) {
  var rule = String(ruleText || "").trim();
  if (!rule) return;
  var lower = rule.toLowerCase();
  var isIPRule = lower.indexOf("geoip:") === 0 ||
    /^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(rule) ||
    (rule.indexOf(":") !== -1 && lower.indexOf("domain:") !== 0 && lower.indexOf("full:") !== 0 && lower.indexOf("keyword:") !== 0 && lower.indexOf("regexp:") !== 0 && lower.indexOf("geosite:") !== 0);
  var boxMap = {
    direct: isIPRule ? "geoDirectIPs" : "geoDirectDomains",
    proxy: isIPRule ? "geoProxyIPs" : "geoProxyDomains",
    block: isIPRule ? "geoBlockIPs" : "geoBlockDomains"
  };
  var labelMap = { direct: "Direct / Bypass", proxy: "Force Proxy", block: "Block" };
  var boxId = boxMap[target];
  var box = boxId ? document.getElementById(boxId) : null;
  if (!box) return;

  var lines = box.value.split("\n");
  var cleaned = [];
  for (var i = 0; i < lines.length; i++) {
    var line = lines[i].trim();
    if (!line) continue;
    if (line.toLowerCase() === lower) {
      showMsg("\"" + rule + "\" is already in " + labelMap[target] + " list.");
      return;
    }
    cleaned.push(line);
  }
  cleaned.push(rule);
  box.value = cleaned.join("\n");
  showMsg("Added \"" + rule + "\" to " + labelMap[target] + " (" + (isIPRule ? "IPs" : "Domains") + "). Tap Save & Apply Geo Rules to apply.");
}
