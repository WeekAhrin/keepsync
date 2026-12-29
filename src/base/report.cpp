#include "keepsync/base/report.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include <nlohmann/json.hpp>

#include "keepsync/base/differ.hpp"

namespace keepsync {
  namespace {

    using json = nlohmann::json;

    // Safely escapes JSON embedded inside a `<script>` tag so `</script>` can never break out.
    std::string escapeJsonForScriptTag(std::string dumped) {
      std::string out;
      out.reserve(dumped.size() + 16);
      for (std::size_t i = 0; i < dumped.size(); ++i) {
        if (dumped[i] == '<' && i + 1 < dumped.size() &&
            (dumped[i + 1] == '/' || dumped[i + 1] == '!')) {
          out.append("\\u003c");
        } else {
          out.push_back(dumped[i]);
        }
      }
      return out;
    }

    // Minimal Itanium C++ nested-name parser: `_ZN3app8Renderer...` -> `app::Renderer`.
    std::string extractItaniumPrefix(std::string_view name) {
      if (!name.starts_with("_ZN") && !name.starts_with("_ZNK")) {
        return {};
      }
      std::size_t i = name.starts_with("_ZNK") ? 4 : 3;
      std::vector<std::string_view> parts;
      while (i < name.size() && parts.size() < 2) {
        if (name[i] == 'N' || name[i] == 'S') {
          break;
        }
        if (std::isdigit(static_cast<unsigned char>(name[i])) == 0) {
          break;
        }
        std::size_t len = 0;
        while (i < name.size() && std::isdigit(static_cast<unsigned char>(name[i])) != 0) {
          len = len * 10 + static_cast<std::size_t>(name[i] - '0');
          ++i;
          if (len > 256) {
            return {};
          }
        }
        if (len == 0 || i + len > name.size()) {
          break;
        }
        parts.push_back(name.substr(i, len));
        i += len;
      }
      if (parts.empty()) {
        return {};
      }
      if (parts[0] == "std") {
        return "std";
      }
      std::string out(parts[0]);
      if (parts.size() >= 2) {
        out.append("::");
        out.append(parts[1]);
      }
      return out;
    }

    json buildReportJsonObject(const ScanResult& scan,
                               const BinaryImage* image,
                               const DexImage* dex,
                               const BudgetReport* budgets) {
      json root;
      root["tool"] = "keepsync";
#ifndef KEEPSYNC_VERSION
#define KEEPSYNC_VERSION "0.2.0"
#endif
      root["version"] = KEEPSYNC_VERSION;
      root["schema_version"] = 1;

      // Scan metadata
      json jscan;
      jscan["digest"] = scan.digest;
      jscan["total_bytes"] = scan.total_bytes;
      jscan["scanned_bytes"] = scan.scanned_bytes;
      jscan["elapsed_ms"] = scan.elapsed_ms;
      jscan["throughput_gbps"] = scan.throughput_gbps;
      jscan["simd_target"] = scan.simd_target;
      jscan["warnings"] = scan.warnings;

      json jfiles = json::array();
      for (const auto& f : scan.files) {
        json jf;
        jf["path"] = f.path;
        jf["format"] = binaryFormatName(f.format);
        jf["size"] = f.size;
        jf["scanned_bytes"] = f.scanned_bytes;
        jf["marker_count"] = f.marker_count;
        jf["digest"] = f.digest;
        jf["section_scan"] = f.section_scan;
        if (!f.error.empty()) {
          jf["error"] = f.error;
        }
        if (!f.parse_error.empty()) {
          jf["parse_error"] = f.parse_error;
        }
        jfiles.push_back(std::move(jf));
      }
      jscan["files"] = std::move(jfiles);
      root["scan"] = std::move(jscan);

      // Markers
      json jmarkers = json::array();
      for (std::size_t i = 0; i < scan.markers.size(); ++i) {
        const auto& m = scan.markers[i];
        json jm;
        jm["schema"] = markerSchemaName(m.schema);
        jm["domain"] = m.domainString();
        jm["target"] = m.target;
        jm["symbol"] = m.symbol;
        jm["meta"] = m.meta;
        jm["canonical_key"] = m.canonicalKey();
        jm["provenance"] = {
            {"file", m.provenance.file},
            {"section", m.provenance.section},
            {"file_offset", m.provenance.file_offset},
            {"vaddr", m.provenance.vaddr},
            {"owner_symbol", m.provenance.owner_symbol},
        };
        if (i < scan.provenances.size()) {
          json jprovs = json::array();
          for (const auto& p : scan.provenances[i]) {
            jprovs.push_back({
                {"file", p.file},
                {"section", p.section},
                {"file_offset", p.file_offset},
                {"vaddr", p.vaddr},
                {"owner_symbol", p.owner_symbol},
            });
          }
          jm["occurrences"] = std::move(jprovs);
        }
        jmarkers.push_back(std::move(jm));
      }
      root["markers"] = std::move(jmarkers);

      // Binary image
      if (image != nullptr) {
        json jbin;
        jbin["path"] = image->path;
        jbin["format"] = binaryFormatName(image->format);
        jbin["arch"] = image->arch;
        jbin["is_64bit"] = image->is_64bit;
        jbin["is_little_endian"] = image->is_little_endian;
        jbin["entry_point"] = image->entry_point;
        jbin["export_count"] = image->exports.size();
        jbin["import_count"] = image->imports.size();
        jbin["symbol_count"] = image->symbols.size();

        json jsecs = json::array();
        for (const auto& s : image->sections) {
          const std::uint64_t sz = sectionBytes(s);
          if (s.name.empty() || sz == 0) {
            continue;
          }
          jsecs.push_back({
              {"name", s.name},
              {"segment", s.segment},
              {"size", sz},
              {"file_size", s.file_size},
              {"vaddr_size", s.vaddr_size},
              {"vaddr", s.vaddr},
              {"is_exec", s.is_exec},
              {"is_writable", s.is_writable},
          });
        }
        jbin["sections"] = std::move(jsecs);

        // Top defined symbols (up to 120 largest) for treemap & summary.
        struct SymItem {
          const SymbolInfo* sym = nullptr;
          std::string subsystem;
        };
        std::vector<SymItem> syms;
        syms.reserve(image->symbols.size());
        for (const auto& sym : image->symbols) {
          if (!sym.is_defined || sym.name.empty() || sym.size == 0) {
            continue;
          }
          syms.push_back(SymItem{&sym, symbolSubsystem(sym.name)});
        }
        std::sort(syms.begin(), syms.end(),
                  [](const SymItem& a, const SymItem& b) { return a.sym->size > b.sym->size; });
        json jsubsystems;
        std::unordered_map<std::string, std::uint64_t> sub_totals;
        for (const auto& it : syms) {
          sub_totals[it.subsystem] += it.sym->size;
        }
        std::vector<std::pair<std::string, std::uint64_t>> sub_vec(sub_totals.begin(),
                                                                   sub_totals.end());
        std::sort(sub_vec.begin(), sub_vec.end(),
                  [](const auto& a, const auto& b) { return a.second > b.second; });
        jsubsystems = json::array();
        for (std::size_t i = 0; i < sub_vec.size() && i < 40; ++i) {
          jsubsystems.push_back({
              {"name", sub_vec[i].first},
              {"size", sub_vec[i].second},
          });
        }
        jbin["subsystems"] = std::move(jsubsystems);

        json jtop = json::array();
        for (std::size_t i = 0; i < syms.size() && i < 120; ++i) {
          jtop.push_back({
              {"name", syms[i].sym->name},
              {"size", syms[i].sym->size},
              {"subsystem", syms[i].subsystem},
              {"is_function", syms[i].sym->is_function},
          });
        }
        jbin["top_symbols"] = std::move(jtop);
        root["binary"] = std::move(jbin);
      } else {
        root["binary"] = nullptr;
      }

      // DEX summary
      if (dex != nullptr) {
        std::size_t total_methods = 0;
        std::size_t native_methods = 0;
        for (const auto& cls : dex->classes) {
          total_methods += cls.methods.size();
          for (const auto& m : cls.methods) {
            native_methods += m.is_native ? 1 : 0;
          }
        }
        root["dex"] = {
            {"path", dex->path},
            {"version", dex->version},
            {"string_count", dex->strings.size()},
            {"class_count", dex->classes.size()},
            {"method_count", total_methods},
            {"native_method_count", native_methods},
        };
      } else {
        root["dex"] = nullptr;
      }

      // Budgets
      if (budgets != nullptr) {
        json jchecks = json::array();
        for (const auto& c : budgets->checks) {
          jchecks.push_back({
              {"name", c.name},
              {"kind", c.kind},
              {"passed", c.passed},
              {"skipped", c.skipped},
              {"actual", c.actual},
              {"limit", c.limit},
              {"detail", c.detail},
          });
        }
        root["budgets"] = {
            {"passed", budgets->passed},
            {"failures", budgets->failures()},
            {"checks", std::move(jchecks)},
        };
      } else {
        root["budgets"] = nullptr;
      }

      return root;
    }

  }  // namespace

  std::string symbolSubsystem(std::string_view name) {
    if (name.starts_with("Java_")) {
      return "jni";
    }
    if (auto it = extractItaniumPrefix(name); !it.empty()) {
      return it;
    }
    if (const std::size_t ns = name.find("::"); ns != std::string_view::npos && ns > 0) {
      const std::size_t ns2 = name.find("::", ns + 2);
      if (ns2 != std::string_view::npos && ns2 < 48) {
        return std::string(name.substr(0, ns2));
      }
      return std::string(name.substr(0, ns));
    }
    if (name.starts_with("FT_") || name.starts_with("TT_") || name.starts_with("cf2_")) {
      return "freetype";
    }
    if (name.starts_with("hb_")) {
      return "harfbuzz";
    }
    if (name.starts_with("bgfx") || name.starts_with("bx")) {
      return "bgfx";
    }
    if (name.starts_with("std::") || name.starts_with("__cxx")) {
      return "std";
    }
    return "(c)";
  }

  std::string renderJsonReport(const ScanResult& scan,
                               const BinaryImage* image,
                               const DexImage* dex,
                               const BudgetReport* budgets) {
    return buildReportJsonObject(scan, image, dex, budgets).dump(2) + "\n";
  }

  std::string renderHtmlReport(const ScanResult& scan,
                               const BinaryImage* image,
                               const DexImage* dex,
                               const BudgetReport* budgets) {
    const std::string payload =
        escapeJsonForScriptTag(buildReportJsonObject(scan, image, dex, budgets).dump());

    std::string html;
    html.reserve(payload.size() + 12288);
    html.append(R"HTML(<!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>KeepSync Report</title>
<style>
:root{
  --bg:#0d1117;--surface:#161b22;--surface2:#1f2630;--border:#30363d;
  --text:#e6edf3;--muted:#8b949e;--accent:#58a6ff;--ok:#3fb950;--fail:#f85149;--skip:#8b949e;
  --chip:#21262d;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  --sans:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
}
html[data-theme="light"]{
  --bg:#f6f8fa;--surface:#ffffff;--surface2:#f0f3f6;--border:#d0d7de;
  --text:#1f2328;--muted:#656d76;--accent:#0969da;--ok:#1a7f37;--fail:#cf222e;--skip:#656d76;
  --chip:#eaeef2;
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font-family:var(--sans);font-size:14px;line-height:1.45}
header{display:flex;align-items:center;justify-content:space-between;padding:14px 24px;border-bottom:1px solid var(--border);background:var(--surface);position:sticky;top:0;z-index:10}
header h1{margin:0;font-size:16px;font-weight:600;letter-spacing:.2px}
header .sub{color:var(--muted);font-family:var(--mono);font-size:12px;margin-left:10px}
button.toggle{background:var(--surface2);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:5px 12px;cursor:pointer;font-size:12px}
button.toggle:hover{border-color:var(--accent)}
main{max-width:1320px;margin:0 auto;padding:20px 24px 48px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(165px,1fr));gap:12px;margin-bottom:20px}
.kpi{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:12px 14px}
.kpi .label{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.6px}
.kpi .val{font-size:20px;font-weight:600;margin-top:4px;font-variant-numeric:tabular-nums}
.kpi .hint{color:var(--muted);font-size:11px;margin-top:2px;font-family:var(--mono);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
section{background:var(--surface);border:1px solid var(--border);border-radius:8px;margin-bottom:20px;overflow:hidden}
section .hd{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px;padding:12px 16px;border-bottom:1px solid var(--border);background:var(--surface2)}
section .hd h2{margin:0;font-size:13px;font-weight:600;text-transform:uppercase;letter-spacing:.5px}
.tabs{display:flex;gap:6px}
.tab{background:transparent;color:var(--muted);border:1px solid var(--border);border-radius:5px;padding:3px 10px;font-size:12px;cursor:pointer}
.tab.active{background:var(--accent);color:#fff;border-color:var(--accent)}
.treemap-wrap{position:relative;padding:12px}
svg#treemap{width:100%;height:380px;display:block;border-radius:4px;background:var(--bg)}
svg#treemap rect{stroke:var(--bg);stroke-width:1.5;cursor:pointer;transition:opacity .12s}
svg#treemap rect:hover{opacity:.82;stroke:var(--text);stroke-width:1.8}
svg#treemap text{fill:#fff;font-family:var(--mono);font-size:11px;pointer-events:none;text-shadow:0 1px 2px rgba(0,0,0,.65)}
#tt{position:fixed;pointer-events:none;background:var(--surface);border:1px solid var(--border);color:var(--text);padding:6px 10px;border-radius:6px;font-size:12px;font-family:var(--mono);box-shadow:0 4px 16px rgba(0,0,0,.35);display:none;z-index:50;max-width:440px;word-break:break-all}
.controls{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
input[type="search"],select{background:var(--bg);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:5px 10px;font-size:12px}
input[type="search"]{min-width:220px}
table{width:100%;border-collapse:collapse;font-size:12px}
th,td{padding:8px 12px;border-bottom:1px solid var(--border);text-align:left;vertical-align:top}
th{color:var(--muted);font-weight:600;font-size:11px;text-transform:uppercase;letter-spacing:.4px;background:var(--surface2);position:sticky;top:0}
tr:last-child td{border-bottom:none}
td.mono{font-family:var(--mono);word-break:break-all}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:600;text-transform:uppercase}
.badge.pass{background:rgba(63,185,80,.18);color:var(--ok)}
.badge.fail{background:rgba(248,81,73,.18);color:var(--fail)}
.badge.skip{background:var(--chip);color:var(--skip)}
.badge.dom{background:var(--chip);color:var(--accent);font-family:var(--mono)}
.scroll{max-height:480px;overflow:auto}
.empty{padding:20px;color:var(--muted);text-align:center;font-size:13px}
footer{text-align:center;color:var(--muted);font-size:11px;margin-top:16px}
</style>
</head>
<body>
<header>
  <div><h1>KeepSync Report<span class="sub" id="hdr-sub"></span></h1></div>
  <button class="toggle" id="theme-btn" type="button">Light theme</button>
</header>
<main>
  <div class="kpis" id="kpis"></div>
  <section id="budget-sec" style="display:none">
    <div class="hd"><h2>Budgets</h2><span id="budget-summary"></span></div>
    <div class="scroll"><table id="budget-tbl"><thead><tr><th>Status</th><th>Check</th><th>Kind</th><th>Detail</th></tr></thead><tbody></tbody></table></div>
  </section>
  <section id="treemap-sec">
    <div class="hd">
      <h2>Binary Size Treemap</h2>
      <div class="tabs">
        <button class="tab active" data-mode="sections" type="button">Sections</button>
        <button class="tab" data-mode="subsystems" type="button">Subsystems</button>
        <button class="tab" data-mode="symbols" type="button">Top Symbols</button>
      </div>
    </div>
    <div class="treemap-wrap">
      <svg id="treemap" viewBox="0 0 1000 380" preserveAspectRatio="none"></svg>
    </div>
  </section>
  <section>
    <div class="hd">
      <h2>Surviving Markers (<span id="mk-count">0</span>)</h2>
      <div class="controls">
        <input id="mk-search" type="search" placeholder="Filter target, symbol, meta, file...">
        <select id="mk-domain"><option value="">All domains</option></select>
      </div>
    </div>
    <div class="scroll"><table id="mk-tbl"><thead><tr><th>Domain</th><th>Target</th><th>Symbol</th><th>Meta</th><th>Provenance</th></tr></thead><tbody></tbody></table></div>
  </section>
  <footer>Generated by KeepSync &middot; Self-contained offline report</footer>
</main>
<div id="tt"></div>
<script id="ks-data" type="application/json">)HTML");
    html.append(payload);
    html.append(R"HTML(</script>
<script>
(function(){
  const DATA = JSON.parse(document.getElementById('ks-data').textContent);
  const PALETTE = ['#2563eb','#0891b2','#059669','#ca8a04','#dc2626','#7c3aed','#db2777','#4f46e5','#0d9488','#d97706'];
  function fmtBytes(n){
    if(n==null) return '—';
    if(n<1024) return n+' B';
    if(n<1048576) return (n/1024).toFixed(1)+' KiB';
    if(n<1073741824) return (n/1048576).toFixed(2)+' MiB';
    return (n/1073741824).toFixed(2)+' GiB';
  }
  function el(tag,attrs,text){
    const e = document.createElement(tag);
    if(attrs) for(const [k,v] of Object.entries(attrs)) e.setAttribute(k,v);
    if(text!=null) e.textContent = text;
    return e;
  }
  function colorFor(str){
    let h = 2166136261;
    for(let i=0;i<str.length;i++){ h ^= str.charCodeAt(i); h = Math.imul(h, 16777619); }
    return PALETTE[(h>>>0)%PALETTE.length];
  }

  // Theme toggle
  const tbtn = document.getElementById('theme-btn');
  tbtn.addEventListener('click',()=>{
    const cur = document.documentElement.getAttribute('data-theme');
    const nxt = cur==='dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', nxt);
    tbtn.textContent = nxt==='dark' ? 'Light theme' : 'Dark theme';
  });

  // Header
  const sub = document.getElementById('hdr-sub');
  if(DATA.binary && DATA.binary.path) sub.textContent = DATA.binary.path;
  else if(DATA.scan.files.length) sub.textContent = DATA.scan.files.map(f=>f.path).join(', ');

  // KPIs
  const kpis = document.getElementById('kpis');
  function addKpi(label,val,hint){
    const d = el('div',{class:'kpi'});
    d.appendChild(el('div',{class:'label'},label));
    d.appendChild(el('div',{class:'val'},val));
    if(hint) d.appendChild(el('div',{class:'hint',title:hint},hint));
    kpis.appendChild(d);
  }
  addKpi('Scanned Bytes', fmtBytes(DATA.scan.scanned_bytes), 'total '+fmtBytes(DATA.scan.total_bytes));
  addKpi('Markers', String(DATA.markers.length), 'digest '+DATA.scan.digest.slice(0,12));
  addKpi('Scan Speed', DATA.scan.throughput_gbps.toFixed(2)+' GB/s', DATA.scan.elapsed_ms.toFixed(2)+' ms · '+DATA.scan.simd_target);
  if(DATA.binary) addKpi('Binary', DATA.binary.format, (DATA.binary.arch||'')+' · '+DATA.binary.symbol_count+' syms');
  if(DATA.dex) addKpi('DEX', DATA.dex.class_count+' cls', DATA.dex.method_count+' methods ('+DATA.dex.native_method_count+' native)');
  if(DATA.budgets) addKpi('Budgets', DATA.budgets.passed?'PASS':'FAIL', DATA.budgets.failures+' failure(s) of '+DATA.budgets.checks.length);

  // Budgets
  if(DATA.budgets && DATA.budgets.checks.length){
    document.getElementById('budget-sec').style.display='';
    const sum = document.getElementById('budget-summary');
    sum.appendChild(el('span',{class:'badge '+(DATA.budgets.passed?'pass':'fail')}, DATA.budgets.passed?'PASSED':'FAILED'));
    const tb = document.querySelector('#budget-tbl tbody');
    for(const c of DATA.budgets.checks){
      const tr = el('tr');
      const st = c.skipped?'skip':(c.passed?'pass':'fail');
      const td0 = el('td');
      td0.appendChild(el('span',{class:'badge '+st}, c.skipped?'SKIP':(c.passed?'PASS':'FAIL')));
      tr.appendChild(td0);
      tr.appendChild(el('td',{class:'mono'},c.name));
      tr.appendChild(el('td',null,c.kind));
      tr.appendChild(el('td',{class:'mono'},c.detail));
      tb.appendChild(tr);
    }
  }

  // Squarified-style slice-and-dice treemap layout
  function layoutTreemap(items,x,y,w,h){
    const filtered = items.filter(it=>it.size>0).sort((a,b)=>b.size-a.size);
    const total = filtered.reduce((s,it)=>s+it.size,0);
    const rects = [];
    if(total<=0) return rects;
    function split(arr,rx,ry,rw,rh,sum){
      if(!arr.length || rw<=0 || rh<=0) return;
      if(arr.length===1){
        rects.push({item:arr[0],x:rx,y:ry,w:rw,h:rh});
        return;
      }
      let half = 0, idx = 0;
      while(idx < arr.length-1 && half + arr[idx].size <= sum/2){
        half += arr[idx].size;
        idx++;
      }
      if(half===0){ half = arr[0].size; idx = 1; }
      const frac = half / sum;
      if(rw >= rh){
        const w1 = rw * frac;
        split(arr.slice(0,idx), rx, ry, w1, rh, half);
        split(arr.slice(idx), rx+w1, ry, rw-w1, rh, sum-half);
      } else {
        const h1 = rh * frac;
        split(arr.slice(0,idx), rx, ry, rw, h1, half);
        split(arr.slice(idx), rx, ry+h1, rw, rh-h1, sum-half);
      }
    }
    split(filtered,x,y,w,h,total);
    return rects;
  }

  const svg = document.getElementById('treemap');
  const tt = document.getElementById('tt');
  function renderTreemap(mode){
    while(svg.firstChild) svg.removeChild(svg.firstChild);
    let items = [];
    if(DATA.binary){
      if(mode==='sections') items = DATA.binary.sections.map(s=>({label:s.name,size:s.size,group:s.segment||s.name,info:(s.is_exec?'exec ':'')+(s.is_writable?'rw':'ro')}));
      else if(mode==='subsystems') items = DATA.binary.subsystems.map(s=>({label:s.name,size:s.size,group:s.name,info:'subsystem'}));
      else items = DATA.binary.top_symbols.map(s=>({label:s.name,size:s.size,group:s.subsystem,info:s.subsystem}));
    }
    if(!items.length){
      const t = document.createElementNS('http://www.w3.org/2000/svg','text');
      t.setAttribute('x','500'); t.setAttribute('y','190'); t.setAttribute('text-anchor','middle');
      t.textContent = 'No binary section/symbol data available.';
      svg.appendChild(t);
      return;
    }
    const total = items.reduce((s,it)=>s+it.size,0);
    const rects = layoutTreemap(items,0,0,1000,380);
    for(const r of rects){
      const g = document.createElementNS('http://www.w3.org/2000/svg','g');
      const rect = document.createElementNS('http://www.w3.org/2000/svg','rect');
      rect.setAttribute('x',r.x.toFixed(1));
      rect.setAttribute('y',r.y.toFixed(1));
      rect.setAttribute('width',Math.max(0,r.w).toFixed(1));
      rect.setAttribute('height',Math.max(0,r.h).toFixed(1));
      rect.setAttribute('fill',colorFor(r.item.group));
      rect.addEventListener('mousemove',(ev)=>{
        tt.style.display='block';
        tt.style.left=(ev.clientX+14)+'px';
        tt.style.top=(ev.clientY+14)+'px';
        const pct = ((r.item.size/total)*100).toFixed(2);
        tt.textContent = r.item.label+' — '+fmtBytes(r.item.size)+' ('+pct+'%)'+(r.item.info?' · '+r.item.info:'');
      });
      rect.addEventListener('mouseleave',()=>{ tt.style.display='none'; });
      g.appendChild(rect);
      if(r.w>54 && r.h>20){
        const text = document.createElementNS('http://www.w3.org/2000/svg','text');
        text.setAttribute('x',(r.x+6).toFixed(1));
        text.setAttribute('y',(r.y+15).toFixed(1));
        const maxCh = Math.max(3, Math.floor((r.w-10)/6.8));
        const lbl = r.item.label.length>maxCh ? r.item.label.slice(0,maxCh-1)+'…' : r.item.label;
        text.textContent = lbl;
        g.appendChild(text);
        if(r.h>34){
          const subT = document.createElementNS('http://www.w3.org/2000/svg','text');
          subT.setAttribute('x',(r.x+6).toFixed(1));
          subT.setAttribute('y',(r.y+30).toFixed(1));
          subT.setAttribute('opacity','0.82');
          subT.textContent = fmtBytes(r.item.size);
          g.appendChild(subT);
        }
      }
      svg.appendChild(g);
    }
  }
  document.querySelectorAll('.tab').forEach(btn=>{
    btn.addEventListener('click',()=>{
      document.querySelectorAll('.tab').forEach(b=>b.classList.remove('active'));
      btn.classList.add('active');
      renderTreemap(btn.getAttribute('data-mode'));
    });
  });
  renderTreemap('sections');

  // Markers table
  const domSel = document.getElementById('mk-domain');
  const search = document.getElementById('mk-search');
  const doms = [...new Set(DATA.markers.map(m=>m.domain))].sort();
  for(const d of doms) domSel.appendChild(el('option',{value:d},d));
  function renderMarkers(){
    const q = search.value.trim().toLowerCase();
    const dom = domSel.value;
    const tb = document.querySelector('#mk-tbl tbody');
    while(tb.firstChild) tb.removeChild(tb.firstChild);
    let shown = 0;
    for(const m of DATA.markers){
      if(dom && m.domain!==dom) continue;
      if(q){
        const hay = (m.domain+' '+m.target+' '+m.symbol+' '+m.meta+' '+m.provenance.file+' '+m.provenance.section).toLowerCase();
        if(!hay.includes(q)) continue;
      }
      shown++;
      const tr = el('tr');
      const tdD = el('td');
      tdD.appendChild(el('span',{class:'badge dom'},m.domain));
      tr.appendChild(tdD);
      tr.appendChild(el('td',{class:'mono'},m.target));
      tr.appendChild(el('td',{class:'mono'},m.symbol));
      tr.appendChild(el('td',{class:'mono'},m.meta));
      const prov = m.provenance.file+':'+m.provenance.section+'+0x'+m.provenance.file_offset.toString(16);
      tr.appendChild(el('td',{class:'mono'},prov));
      tb.appendChild(tr);
    }
    document.getElementById('mk-count').textContent = String(shown);
    if(shown===0){
      const tr = el('tr');
      const td = el('td',{colspan:'5',class:'empty'},'No matching markers.');
      tr.appendChild(td);
      tb.appendChild(tr);
    }
  }
  search.addEventListener('input',renderMarkers);
  domSel.addEventListener('change',renderMarkers);
  renderMarkers();
})();
</script>
</body>
</html>
)HTML");
    return html;
  }

}  // namespace keepsync
