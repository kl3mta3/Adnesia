"use strict";

const $ = (id) => document.getElementById(id);

async function getJSON(u){ const r=await fetch(u,{cache:"no-store"}); if(!r.ok) throw new Error(r.status); return r.json(); }
async function postJSON(u,b){ const r=await fetch(u,{method:"POST",headers:{"Content-Type":"application/json"},body:b?JSON.stringify(b):undefined}); if(!r.ok) throw new Error(r.status); return r.json(); }
const fmt = (n)=> (n||0).toLocaleString();
function ago(ts){ const s=Math.max(0,(Date.now()-new Date(ts).getTime())/1000);
  if(s<60) return Math.floor(s)+"s ago"; if(s<3600) return Math.floor(s/60)+"m ago"; return Math.floor(s/3600)+"h ago"; }

const FEATURES = [
  ["ad_blocking",        "🛑","Ad Blocking",        "Ad servers, ad scripts and banners"],
  ["privacy_protection", "🕵️","Privacy Protection", "Trackers and analytics (EasyPrivacy)"],
  ["web_protection",     "🛡️","Web Protection",     "Known malware & phishing domains"],
  ["annoyances_blocking","🧹","Annoyances Blocking","Cookie notices, nags, social widgets"],
  ["ghost_mode",         "👻","Ghost Mode",         "Strip referrers, send DNT, drop tracking params"],
  ["cosmetic_generic",   "✂️","Generic Cosmetics",  "Extra element hiding on every site (heavier)"],
  ["transparent",        "🧬","Kernel Mode",        "Intercept at the network driver level so apps and games that ignore the system proxy are filtered too — experimental, needs admin + WinDivert"],
  ["autostart",          "🚀","Start with Windows", "Launch Adnesia automatically when you sign in"],
];

function buildFeatures(){
  const box=$("features"); box.innerHTML="";
  for(const [key,ic,lbl,hint] of FEATURES){
    const row=document.createElement("div"); row.className="feat"; row.id="feat-"+key;
    row.innerHTML =
      `<div class="ic">${ic}</div>`+
      `<div class="t"><div class="lbl">${lbl}</div><div class="hint" id="hint-${key}">${hint}</div></div>`+
      `<label class="sw"><input type="checkbox" data-feature="${key}"><span class="tr"></span></label>`;
    box.appendChild(row);
  }
  box.querySelectorAll('input[data-feature]').forEach(cb=>{
    cb.addEventListener("change", async ()=>{
      try{ await postJSON("/api/feature",{name:cb.dataset.feature, on:cb.checked}); }
      catch(e){ cb.checked=!cb.checked; }
      refreshStatus();
    });
  });
}

function renderStatus(st){
  const on=!!st.enabled;
  const hero=$("hero"); hero.className="hero "+(on?"on":"off");
  $("heroIcon").textContent = on?"✓":"✕";
  $("heroState").textContent = on?"Protected":"Disabled";
  const android = st.platform==="android";
  $("heroDesc").textContent = !st.ca_trusted
    ? (android
      ? "Ad and tracker domains are blocked in every app, but browsers are not filtered yet: install Adnesia's certificate from the app's menu so HTTPS pages can be cleaned."
      : "Not active: Windows doesn't trust Adnesia's certificate, so the system proxy is left off to keep your internet working. Restart Adnesia and click Yes when Windows asks to install the certificate.")
    : on
    ? (android
      ? `Filtering is active: ad domains blocked in every app, pages cleaned in browsers. ${fmt(st.network_rules)} block rules, ${fmt(st.cosmetic_rules)} cosmetic rules loaded.`
      : `Filtering is active across your system. ${fmt(st.network_rules)} block rules, ${fmt(st.cosmetic_rules)} cosmetic rules loaded.`)
    : "Protection is off — ads and trackers are not blocked, and your traffic goes direct.";
  if (!st.ca_trusted && !android) { $("heroState").textContent = "Certificate not trusted"; hero.className = "hero off"; $("heroIcon").textContent = "!"; }
  const m=$("master");
  m.textContent = on?"Turn off":"Turn on";
  m.className = "bigbtn "+(on?"turnoff":"turnon");
  document.body.classList.toggle("masteroff", !on);

  const f=st.features||{};
  document.querySelectorAll('input[data-feature]').forEach(cb=>{ cb.checked=!!f[cb.dataset.feature]; });

  const th=$("hint-transparent");
  if(th && st.transparent_status){ th.textContent = FEATURES.find(f=>f[0]==="transparent")[3]+" · currently "+st.transparent_status; }

  $("b-chrome").textContent = on?"protected":"unprotected";
  $("b-chrome").className = "st "+(on?"ok":"warn");
  $("b-edge").textContent = on?"protected":"unprotected";
  $("b-edge").className = "st "+(on?"ok":"warn");

  $("foot").textContent = (st.version ? "Adnesia v"+st.version+"  ·  " : "")+"proxy "+(st.proxy_addr||"")+(st.build ? "  ·  build "+st.build : "");
}

function renderStats(s){
  $("s-ads").textContent = fmt(s.ads);
  $("s-trackers").textContent = fmt(s.trackers);
  $("s-annoy").textContent = fmt(s.annoyances);
  $("s-threats").textContent = fmt(s.threats);
  $("s-mb").textContent = (s.saved_mb||0).toFixed(1)+" MB";
  $("s-time").textContent = fmt(s.saved_minutes)+" min";

  recentAll = s.recent||[];
  renderLog();
}

// Recently-blocked panel: client-side pages over the server's ring buffer.
let recentAll = [], logPage = 0;
function logSize(){ return parseInt($("logsize").value,10)||25; }
function renderLog(){
  const log=$("log"), size=logSize();
  const pages=Math.max(1, Math.ceil(recentAll.length/size));
  if(logPage>pages-1) logPage=pages-1;
  $("logempty").style.display = recentAll.length?"none":"block";
  $("logpage").textContent = (logPage+1)+" / "+pages;
  $("logprev").disabled = logPage<=0;
  $("lognext").disabled = logPage>=pages-1;
  $("logclear").disabled = recentAll.length===0;
  log.innerHTML="";
  for(const e of recentAll.slice(logPage*size, (logPage+1)*size)){
    const tr=document.createElement("tr");
    const h=document.createElement("td"); h.className="host"; h.textContent=e.host;
    const u=document.createElement("td"); u.className="url"; u.textContent=e.url;
    const t=document.createElement("td"); t.className="time"; t.textContent=ago(e.time);
    tr.append(h,u,t); log.appendChild(tr);
  }
}

function renderBypass(b){
  const list=$("bplist"); list.innerHTML="";
  const sec=(items,tag,rm)=>{ for(const p of items||[]){
    const row=document.createElement("div"); row.className="bprow";
    const n=document.createElement("span"); n.textContent=p;
    const t=document.createElement("span"); t.className="tag"; t.textContent=tag;
    row.append(n,t);
    if(rm){ const x=document.createElement("button"); x.className="x"; x.textContent="remove";
      x.onclick=async()=>{ await postJSON("/api/bypass/remove",{pattern:p}); refreshBypass(); }; row.appendChild(x); }
    list.appendChild(row);
  }};
  sec(b.added,"added",true); sec(b.user,"config",false); sec(b.defaults,"default",false);
}

async function refreshStatus(){ try{ renderStatus(await getJSON("/api/status")); }catch(e){} }
async function refreshStats(){ try{ renderStats(await getJSON("/api/stats")); }catch(e){} }
async function refreshBypass(){ try{ renderBypass(await getJSON("/api/bypass")); }catch(e){} }

$("master").onclick = async ()=>{ try{ await postJSON("/api/toggle"); }catch(e){} refreshStatus(); };
$("bpadd").onclick = async ()=>{ const v=$("bpin").value.trim(); if(!v) return;
  await postJSON("/api/bypass/add",{pattern:v}); $("bpin").value=""; refreshBypass(); };
$("bpin").addEventListener("keydown",(e)=>{ if(e.key==="Enter") $("bpadd").click(); });
$("logsize").onchange = ()=>{ logPage=0; try{ localStorage.setItem("adnesia.logsize", $("logsize").value); }catch(e){} renderLog(); };
$("logprev").onclick = ()=>{ logPage=Math.max(0,logPage-1); renderLog(); };
$("lognext").onclick = ()=>{ logPage++; renderLog(); };
$("logclear").onclick = async ()=>{ try{ await postJSON("/api/stats/clear"); }catch(e){} logPage=0; refreshStats(); };
try{ const v=localStorage.getItem("adnesia.logsize"); if(v) $("logsize").value=v; }catch(e){}

(async function init(){
  buildFeatures();
  await refreshStatus(); await refreshBypass(); await refreshStats();
  setInterval(refreshStats, 2000);
  setInterval(refreshStatus, 10000);
})();

// Updates card: shows the running version and the latest GitHub release, and
// drives the self-update (download → verify → install → restart).
let updBusy = false;
function renderUpdate(u){
  if(updBusy) return;
  $("upd-ver").textContent = u.current ? "v"+u.current : "";
  const msg=$("upd-msg"), link=$("upd-link"), btn=$("upd-check"), inst=$("upd-install");
  msg.className="hint";
  btn.disabled = !!u.checking;
  btn.textContent = u.checking ? "Checking…" : "Check for updates";
  const when = u.last_checked && !u.last_checked.startsWith("0001") ? " · checked "+ago(u.last_checked) : "";
  inst.hidden = true; link.hidden = true;
  if(u.stage==="failed" && u.error){
    msg.textContent = "Update failed: "+u.error; msg.classList.add("err");
    if(u.installable){ inst.hidden=false; inst.textContent="Retry update to v"+u.latest; }
    return;
  }
  if(u.available){
    msg.textContent = "Update available: v"+u.latest+when; msg.classList.add("avail");
    link.href = u.url || "https://github.com/kl3mta3/Adnesia/releases"; link.hidden=false;
    if(u.installable){ inst.hidden=false; inst.textContent="Update to v"+u.latest; }
    else { msg.textContent += " (no adnesia.exe attached to the release — download it from GitHub)"; }
  } else if(u.error) {
    msg.textContent = (u.error.startsWith("GitHub answered 404") ? "Can't see a release: the GitHub repo is private or has none yet" : "Check failed: "+u.error)+when;
    if(!u.error.startsWith("GitHub answered 404")) msg.classList.add("err");
  } else if(u.latest) msg.textContent = "You're up to date (latest v"+u.latest+")"+when;
  else msg.textContent = "Checks GitHub once a day for a new release.";
}
async function refreshUpdate(){ try{ renderUpdate(await getJSON("/api/update")); }catch(e){} }
$("upd-check").onclick = async ()=>{
  const btn=$("upd-check"); btn.disabled=true; btn.textContent="Checking…";
  try{ renderUpdate(await postJSON("/api/update/check")); }catch(e){ btn.disabled=false; btn.textContent="Check for updates"; }
};
$("upd-install").onclick = async ()=>{
  const msg=$("upd-msg"), inst=$("upd-install"), btn=$("upd-check");
  try{ await postJSON("/api/update/apply"); }catch(e){ msg.textContent="Could not start the update ("+e.message+")"; msg.className="hint err"; return; }
  updBusy = true; inst.disabled=true; btn.disabled=true; msg.className="hint avail";
  const stageText = {downloading:"Downloading", verifying:"Verifying download", installing:"Installing", restarting:"Restarting Adnesia"};
  let gone = 0;
  const startVer = $("upd-ver").textContent; // "v0.9.0"
  const poll = setInterval(async ()=>{
    let u=null;
    try{ u = await getJSON("/api/update"); }catch(e){ gone++; }
    if(u && u.current && "v"+u.current !== startVer){ clearInterval(poll); location.reload(); return; } // the new copy is up
    if(u){
      if(u.stage==="failed"){ clearInterval(poll); updBusy=false; inst.disabled=false; btn.disabled=false; renderUpdate(u); return; }
      const st = stageText[u.stage] || "Working";
      msg.textContent = u.stage==="downloading" ? st+" v"+u.latest+"… "+(u.progress||0)+"%" : st+"…";
      if(u.stage==="restarting") gone = Math.max(gone, 1);
      return;
    }
    // The old copy has exited; wait for the new one to come up, then reload.
    msg.textContent = "Restarting Adnesia…";
    if(gone>=2){
      try{ const s = await getJSON("/api/status"); if(s && s.version){ clearInterval(poll); location.reload(); } }catch(e){}
    }
    if(gone>90){ clearInterval(poll); msg.textContent="Adnesia didn't come back within 90 s — start it from the Start menu."; msg.className="hint err"; updBusy=false; }
  }, 1000);
};
refreshUpdate();
setInterval(refreshUpdate, 60000);
