namespace KidGuard;

/// Phone web UI page. Visual design: the "KidGuard Redesign" canvas (ring, steppers, hours bar, chips, toasts).
static class WebUi
{
    public const string Html = """
<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="color-scheme" content="light"><meta name="theme-color" content="#4F46E5"><title>KidGuard</title>
<link rel="manifest" href="/manifest.webmanifest">
<link rel="apple-touch-icon" href="/icon-180.png">
<link rel="icon" type="image/png" href="/icon-192.png">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-title" content="KidGuard">
<meta name="apple-mobile-web-app-status-bar-style" content="default">
<style>
:root{--ac:#4F46E5}
body{margin:0;font-family:Inter,system-ui,-apple-system,"Segoe UI",sans-serif;background:#F6F7FB;color:#12131A;font-size:15px;line-height:1.4}
html{-webkit-tap-highlight-color:transparent;-webkit-text-size-adjust:100%}
*{box-sizing:border-box}
[hidden]{display:none!important}
button{font-family:inherit;cursor:pointer;touch-action:manipulation;-webkit-user-select:none;user-select:none;transition:transform 140ms cubic-bezier(.23,1,.32,1),filter 140ms,background-color 140ms}
button:active:not(:disabled){transform:scale(.97)}
button:disabled{opacity:.5;cursor:not-allowed}
:focus-visible{outline:2px solid #4F46E5;outline-offset:2px}
input,select{font:inherit;font-size:16px;height:48px;border:1px solid #D0D5E2;border-radius:12px;padding:0 14px;background:#fff;color:#12131A;min-width:0;width:100%;transition:border-color 140ms,box-shadow 140ms}
input:focus{outline:none;border-color:#4F46E5;box-shadow:0 0 0 3px rgba(79,70,229,.18)}
@media (hover:hover) and (pointer:fine){button:hover:not(:disabled){filter:brightness(.96)}.btn-p:hover:not(:disabled){filter:brightness(1.1)}}
.ring{transition:stroke-dashoffset 600ms cubic-bezier(.23,1,.32,1),stroke 300ms}
.card{background:#fff;border:1px solid #E6E8F0;border-radius:20px;padding:20px;display:flex;flex-direction:column;gap:14px;box-shadow:0 1px 2px rgba(16,24,40,.04);animation:rise 300ms cubic-bezier(.23,1,.32,1)}
@keyframes rise{from{opacity:0;transform:translateY(8px)}}
h2{margin:0;font-size:16px;font-weight:600}
.sub{margin:2px 0 0;font-size:13px;color:#5B6070}
.eyebrow{margin:0;font-size:13px;font-weight:600;color:#5B6070;text-transform:uppercase;letter-spacing:.06em}
input[type=range]{-webkit-appearance:none;appearance:none;height:32px;padding:0;border:0;border-radius:0;background:transparent;box-shadow:none}
input[type=range]:focus{box-shadow:none}
input[type=range]::-webkit-slider-runnable-track{height:8px;border-radius:99px;background:linear-gradient(90deg,var(--ac) var(--p),#E3E6EF var(--p))}
input[type=range]::-webkit-slider-thumb{-webkit-appearance:none;width:28px;height:28px;margin-top:-10px;border:0;border-radius:50%;background:#fff;box-shadow:0 0 0 1px rgba(16,24,40,.08),0 2px 6px rgba(16,24,40,.28)}
input[type=range]::-moz-range-track{height:8px;border-radius:99px;background:#E3E6EF}
input[type=range]::-moz-range-progress{height:8px;border-radius:99px;background:var(--ac)}
input[type=range]::-moz-range-thumb{width:28px;height:28px;border:0;border-radius:50%;background:#fff;box-shadow:0 0 0 1px rgba(16,24,40,.08),0 2px 6px rgba(16,24,40,.28)}
input[type=range]:disabled{opacity:.4}
.field{display:flex;align-items:center;gap:8px;height:56px;padding:4px 4px 4px 16px;border:1px solid #D0D5E2;border-radius:16px;background:#fff;transition:border-color 140ms,box-shadow 140ms}
.field:focus-within{border-color:#4F46E5;box-shadow:0 0 0 3px rgba(79,70,229,.18)}
.field input,.field input:focus{flex:1;height:100%;padding:0;border:0;border-radius:0;background:transparent;box-shadow:none}
.field button{flex:none;height:44px;padding:0 18px;border:0;border-radius:12px;background:var(--ac);color:#fff;font-size:15px;font-weight:600}
.seg{position:relative;display:grid;padding:4px;border-radius:14px;background:#EEF0F6}
.seg button{position:relative;z-index:1;height:40px;border:0;border-radius:10px;background:transparent;font-size:14px;font-weight:600}
.seg i{position:absolute;top:4px;bottom:4px;left:4px;border-radius:10px;background:#fff;box-shadow:0 1px 2px rgba(16,24,40,.12),0 0 0 1px rgba(16,24,40,.04);transition:transform 260ms cubic-bezier(.77,0,.175,1)}
.step{width:48px;height:48px;border:0;border-radius:50%;background:#F0F1F6;color:#12131A;display:grid;place-items:center;padding:0}
.tm{height:48px;font-variant-numeric:tabular-nums}
.mini{height:40px;padding:0 14px;border:1px solid #D0D5E2;border-radius:999px;background:#fff;color:#12131A;font-size:13px;font-weight:600}
.chip{display:inline-flex;align-items:center;height:40px;padding:0 4px 0 14px;border-radius:999px;background:#F0F1F6;font-size:14px;font-weight:500}
.chip button{width:36px;height:36px;margin-left:2px;border:0;border-radius:50%;background:transparent;color:#B42318;display:grid;place-items:center;padding:0}
.count{min-width:28px;height:28px;padding:0 8px;border-radius:999px;background:#F0F1F6;display:grid;place-items:center;font-size:13px;font-weight:600;font-variant-numeric:tabular-nums}
.stat{background:#F6F7FB;border-radius:12px;padding:12px}.stat b{display:block;font-size:18px;font-weight:600;font-variant-numeric:tabular-nums}.stat span{font-size:12px;color:#5B6070}
.stat small{font-size:13px;font-weight:500;color:#5B6070}
.row{display:flex;align-items:center;justify-content:space-between;gap:8px}
.chips{display:flex;flex-wrap:wrap;gap:8px}
.empty{border:1.5px dashed #D0D5E2;border-radius:12px;padding:16px;text-align:center;font-size:14px;color:#5B6070}
.toast{position:fixed;left:16px;right:16px;bottom:calc(16px + env(safe-area-inset-bottom));margin:0 auto;width:fit-content;max-width:calc(100% - 32px);padding:12px 18px;border-radius:12px;background:#12131A;color:#fff;font-size:14px;font-weight:500;box-shadow:0 8px 24px rgba(16,24,40,.25);opacity:0;transform:translateY(8px);pointer-events:none;transition:opacity 200ms cubic-bezier(.23,1,.32,1),transform 200ms cubic-bezier(.23,1,.32,1)}
.toast.on{opacity:1;transform:none}
@media (prefers-reduced-motion:reduce){.card{animation:none}button,.ring,.toast,.seg i{transition:none}}
.wrap{max-width:1040px;margin:0 auto;padding:20px max(16px,env(safe-area-inset-right)) calc(90px + env(safe-area-inset-bottom)) max(16px,env(safe-area-inset-left));display:flex;flex-direction:column;gap:16px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,440px),1fr));gap:16px}
.logo{width:40px;height:40px;border-radius:12px;background:var(--ac);display:grid;place-items:center;flex:none}
</style></head><body>

<main id="login" class="wrap" style="max-width:420px;padding-top:12vh">
<div style="display:flex;align-items:center;gap:12px"><div class="logo"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3l7 3v5c0 4.5-3 8.2-7 10-4-1.8-7-5.5-7-10V6l7-3z"/><path d="M9 12l2 2 4-4"/></svg></div><h1 style="margin:0;font-size:20px;font-weight:700">KidGuard</h1></div>
<form class="card" onsubmit="return login(event)">
<div><h2>Sign in</h2><p class="sub">Parent web password</p></div>
<input id="pw" type="password" autocomplete="current-password" placeholder="Web password" aria-label="Web password">
<div id="lerr" role="alert" style="min-height:18px;font-size:13px;color:#B42318"></div>
<button class="btn-p" type="submit" style="height:48px;border:0;border-radius:12px;background:var(--ac);color:#fff;font-size:15px;font-weight:600">Log in</button>
</form>
<div id="a2hs" class="card" hidden><div><h2>Install as an app</h2><p class="sub">In Safari tap Share, then &ldquo;Add to Home Screen&rdquo;. Open KidGuard from the new icon to get notifications. If the page shows a certificate warning, install the CA profile from <a href="/ca.mobileconfig">/ca.mobileconfig</a> first (see the README).</p></div></div>
</main>

<div id="app" class="wrap" hidden>
<header class="row" style="flex-wrap:wrap;gap:12px">
<div style="display:flex;align-items:center;gap:12px"><div class="logo"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3l7 3v5c0 4.5-3 8.2-7 10-4-1.8-7-5.5-7-10V6l7-3z"/><path d="M9 12l2 2 4-4"/></svg></div>
<div><h1 style="margin:0;font-size:20px;font-weight:700;letter-spacing:-.01em">KidGuard</h1><div style="font-size:13px;color:#5B6070">Managing <strong id="kids" style="color:#12131A;font-weight:600"></strong></div></div></div>
<button type="button" onclick="logout()" style="display:inline-flex;align-items:center;gap:8px;height:44px;padding:0 16px;border-radius:12px;border:1px solid #D0D5E2;background:#fff;color:#12131A;font-size:14px;font-weight:600"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 21H5a2 2 0 01-2-2V5a2 2 0 012-2h4"/><path d="M16 17l5-5-5-5"/><path d="M21 12H9"/></svg>Log out</button>
</header>

<div class="grid">
<section class="card" aria-labelledby="h-now" style="grid-column:1/-1;flex-direction:row;flex-wrap:wrap;justify-content:center;align-items:center;gap:24px">
<div style="position:relative;width:176px;height:176px;flex:none">
<svg width="176" height="176" viewBox="0 0 176 176" aria-hidden="true"><circle cx="88" cy="88" r="76" fill="none" stroke="#EEF0F6" stroke-width="12"/><circle id="arc" class="ring" cx="88" cy="88" r="76" fill="none" stroke="#4F46E5" stroke-width="12" stroke-linecap="round" stroke-dasharray="477.52" stroke-dashoffset="0" transform="rotate(-90 88 88)"/></svg>
<div style="position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center"><div id="left" style="font-size:44px;font-weight:700;letter-spacing:-.03em;line-height:1;font-variant-numeric:tabular-nums"></div><div style="margin-top:4px;font-size:13px;color:#5B6070">min left</div></div>
</div>
<div style="flex:1 1 280px;min-width:0;display:flex;flex-direction:column;gap:16px">
<div style="display:flex;flex-wrap:wrap;align-items:center;gap:10px"><h2 id="h-now" class="eyebrow">Now</h2>
<span id="pill" style="display:inline-flex;align-items:center;gap:8px;height:28px;padding:0 12px;border-radius:999px;font-size:13px;font-weight:600"><span id="dot" style="width:8px;height:8px;border-radius:50%"></span><span id="pilltx"></span></span>
<span id="daynote" style="font-size:13px;color:#5B6070"></span></div>
<div style="display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px">
<div class="stat"><span>Used today</span><b><i id="used" style="font-style:normal"></i> <small>min</small></b></div>
<div class="stat"><span>Granted</span><b>+<i id="granted" style="font-style:normal"></i> <small>min</small></b></div>
<div class="stat"><span>Limit</span><b id="tlimit"></b></div></div>
<button id="lockbtn" type="button" onclick="toggleLock()" style="display:inline-flex;align-items:center;justify-content:center;gap:8px;height:48px;border-radius:12px;border:0;background:#D92D20;color:#fff;font-size:15px;font-weight:600;padding:0 20px"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="11" width="16" height="10" rx="2"/><path id="lockic" d="M8 11V7a4 4 0 018 0v4"/></svg><span id="locktx">Lock now</span></button>
</div></section>

<section class="card" aria-labelledby="h-req">
<div class="row"><div><h2 id="h-req">Requests</h2><p class="sub">Children asking for more time.</p></div><span class="count" id="rcount"></span></div>
<div class="empty" id="noreq">No requests waiting</div>
<div id="reqs" style="display:flex;flex-direction:column;gap:10px"></div>
</section>

<section class="card" aria-labelledby="h-notif">
<div class="row"><div><h2 id="h-notif">Notifications</h2><p class="sub" id="ntxt"></p></div><button class="mini" id="ntest" type="button" onclick="testNotif()">Send test</button></div>
<button class="mini" id="penable" type="button" onclick="pushEnable()" hidden style="align-self:flex-start;height:44px">Enable on this iPhone</button>
<div id="devs" style="display:flex;flex-direction:column;gap:8px"></div>
</section>

<section class="card" aria-labelledby="h-extra">
<div><h2 id="h-extra">Extra time today</h2><p class="sub">Adds to today only, resets at midnight.</p></div>
<div style="display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px">
<button type="button" onclick="grant(15)" style="height:48px;border:0;border-radius:12px;background:#EEF0FF;color:#3F37C9;font-size:16px;font-weight:600">+15</button>
<button type="button" onclick="grant(30)" style="height:48px;border:0;border-radius:12px;background:#EEF0FF;color:#3F37C9;font-size:16px;font-weight:600">+30</button>
<button type="button" onclick="grant(60)" style="height:48px;border:0;border-radius:12px;background:#EEF0FF;color:#3F37C9;font-size:16px;font-weight:600">+60</button></div>
<form class="field" onsubmit="return grantCustom(event)"><input id="cmin" type="text" inputmode="numeric" enterkeyhint="done" autocomplete="off" placeholder="Custom minutes" aria-label="Custom minutes"><button class="btn-p" type="submit">Grant</button></form>
</section>

<section class="card" aria-labelledby="h-limit" style="gap:16px">
<div><h2 id="h-limit">Daily limit</h2><p class="sub">Screen time per day. Changes apply instantly.</p></div>
<div class="seg" id="limseg" role="tablist" aria-label="Which days" style="grid-template-columns:repeat(2,minmax(0,1fr))"></div>
<div class="row" style="gap:12px">
<button id="lmin" class="step" type="button" aria-label="5 minutes less" onclick="limStep(-5)"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" aria-hidden="true"><path d="M5 12h14"/></svg></button>
<div style="text-align:center;min-width:0"><div id="lbig" style="font-size:34px;font-weight:700;letter-spacing:-.02em;line-height:1.1;font-variant-numeric:tabular-nums"></div><div id="lsub" style="font-size:13px;color:#5B6070"></div></div>
<button id="lplus" class="step" type="button" aria-label="5 minutes more" onclick="limStep(5)"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" aria-hidden="true"><path d="M12 5v14M5 12h14"/></svg></button></div>
<input id="lrange" type="range" min="15" max="360" step="5" aria-label="Daily limit in minutes" oninput="limDrag(this.value)" onchange="limSet(+this.value)">
<div class="row" style="padding-top:12px;border-top:1px solid #EEF0F6">
<div style="display:flex;align-items:center;gap:12px"><button id="sw" type="button" role="switch" aria-checked="false" aria-label="No daily limit" onclick="limToggle()" style="position:relative;flex:none;width:52px;height:32px;border:0;border-radius:999px;padding:0;background:#C9CEDB;transition:background-color 200ms"><span id="swk" style="position:absolute;top:3px;left:3px;width:26px;height:26px;border-radius:50%;background:#fff;box-shadow:0 1px 3px rgba(16,24,40,.3);transition:transform 250ms cubic-bezier(.23,1,.32,1)"></span></button><span style="font-size:14px;font-weight:500">No limit</span></div>
<button class="mini" type="button" onclick="limReset()">Reset</button></div>
</section>

<section class="card" aria-labelledby="h-hours" style="gap:16px">
<div><h2 id="h-hours">Allowed hours</h2><p class="sub" id="hsum" style="font-variant-numeric:tabular-nums"></p></div>
<div class="seg" id="hrsseg" role="tablist" aria-label="Which days" style="grid-template-columns:repeat(3,minmax(0,1fr))"></div>
<div><div style="position:relative;height:12px;border-radius:999px;background:#EEF0F6;overflow:hidden"><div id="bar" style="position:absolute;top:0;bottom:0;border-radius:999px;background:var(--ac);transition:left 400ms cubic-bezier(.23,1,.32,1),width 400ms cubic-bezier(.23,1,.32,1)"></div></div>
<div style="display:flex;justify-content:space-between;margin-top:6px;font-size:12px;color:#5B6070;font-variant-numeric:tabular-nums"><span>00</span><span>06</span><span>12</span><span>18</span><span>24</span></div></div>
<div style="display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px">
<label style="display:flex;flex-direction:column;gap:6px;font-size:13px;font-weight:500;color:#5B6070">From<input id="tfrom" class="tm" type="time" onchange="hrsEdit()"></label>
<label style="display:flex;flex-direction:column;gap:6px;font-size:13px;font-weight:500;color:#5B6070">Until<input id="tto" class="tm" type="time" onchange="hrsEdit()"></label></div>
<div style="display:flex;flex-wrap:wrap;align-items:center;gap:8px"><button class="mini" type="button" onclick="hrsAll()">All day</button><button class="mini" type="button" onclick="hrsReset()">Reset</button><span id="hnote" style="font-size:13px;color:#5B6070;min-height:18px"></span></div>
</section>

<section class="card" aria-labelledby="h-apps">
<div class="row"><div><h2 id="h-apps">Blocked apps</h2><p class="sub">Closed as soon as they start.</p></div><span class="count" id="acount"></span></div>
<div class="chips" id="apps"></div>
<form class="field" onsubmit="return addApp(event)"><input id="ain" type="text" autocapitalize="none" autocorrect="off" enterkeyhint="done" autocomplete="off" placeholder="name.exe" aria-label="App to block"><button class="btn-p" type="submit">Block</button></form>
</section>

<section class="card" aria-labelledby="h-alim">
<div class="row"><div><h2 id="h-alim">App limits</h2><p class="sub">Daily minutes per app, counted only while it has a window open.</p></div><span class="count" id="alcount"></span></div>
<div class="empty" id="noalim">No app limits yet</div>
<div id="alim" style="display:flex;flex-direction:column;gap:8px"></div>
<form class="field" onsubmit="return addAppLimit(event)"><input id="alin" type="text" autocapitalize="none" autocorrect="off" enterkeyhint="next" autocomplete="off" placeholder="name.exe" aria-label="App to limit" style="flex:2"><input id="almin" type="number" inputmode="numeric" min="0" max="1440" enterkeyhint="done" placeholder="min/day" aria-label="Minutes per day" style="flex:1"><button class="btn-p" type="submit">Limit</button></form>
</section>

<section class="card" aria-labelledby="h-sites">
<div class="row"><div><h2 id="h-sites">Blocked sites</h2><p class="sub">Exact domains (hosts file).</p></div><span class="count" id="scount"></span></div>
<div class="empty" id="nosites">No sites blocked yet</div>
<div class="chips" id="sites"></div>
<form class="field" onsubmit="return addSite(event)"><input id="sin" type="text" inputmode="url" autocapitalize="none" autocorrect="off" enterkeyhint="done" autocomplete="off" placeholder="example.com" aria-label="Site to block"><button class="btn-p" type="submit">Block</button></form>
</section>

<section class="card" aria-labelledby="h-web">
<div class="row"><div><h2 id="h-web">Web filter</h2><p class="sub">Edge and Chrome policies plus hosts entries. Machine-wide (also affects the parent); other browsers, portable browsers and VPNs are not covered.</p></div></div>
<div class="row"><div style="font-size:14px">SafeSearch + YouTube restricted</div><button class="mini" type="button" id="wss" onclick="run('safe-search',[D.safeSearch?'off':'on'])"></button></div>
<div class="row"><div style="font-size:14px">Block AI chat sites</div><button class="mini" type="button" id="wai" onclick="togPreset('ai')"></button></div>
<div class="row"><div style="font-size:14px">Block adult sites (small list)</div><button class="mini" type="button" id="wad" onclick="togPreset('adult')"></button></div>
<div class="row"><div style="font-size:14px">Allow-only mode (Edge/Chrome)</div><button class="mini" type="button" id="wao" onclick="run('allow-only',[D.allowOnly?'off':'on'])"></button></div>
<div class="empty" id="noallow">No allowed sites yet</div>
<div class="chips" id="allowed"></div>
<form class="field" onsubmit="return addAllowed(event)"><input id="wain" type="text" inputmode="url" autocapitalize="none" autocorrect="off" enterkeyhint="done" autocomplete="off" placeholder="school.example.org" aria-label="Site to allow"><button class="btn-p" type="submit">Allow</button></form>
</section>

<section class="card" aria-labelledby="h-usage">
<div class="row"><div><h2 id="h-usage">Usage</h2><p class="sub">Minutes and app names only. The child can see the same with <b>kidguard usage</b>.</p></div><div class="seg" id="rngseg" role="tablist" style="width:140px"></div></div>
<svg id="ubars" viewBox="0 0 300 120" width="100%" role="img" aria-label="Minutes used per day" style="display:block"></svg>
<div style="display:grid;grid-template-columns:1fr 1fr;gap:10px"><div class="stat"><b id="uavg">-</b><span>average min/day</span></div><div class="stat"><b id="uover">-</b><span>days over limit</span></div></div>
<div><p class="eyebrow">Top apps</p><div id="uapps" style="font-size:14px"></div></div>
</section>

<section class="card" aria-labelledby="h-warn">
<div><h2 id="h-warn">Warnings and tamper attempts</h2><p class="sub">Latest security events on this device.</p></div>
<div id="banner" hidden style="display:flex;align-items:flex-start;gap:12px;padding:12px;border-radius:12px;background:#FFF6E5;color:#7A4100"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" style="flex:none;margin-top:1px"><path d="M10.3 3.9L1.8 18a2 2 0 001.7 3h17a2 2 0 001.7-3L13.7 3.9a2 2 0 00-3.4 0z"/><path d="M12 9v4M12 17h.01"/></svg><div id="btxt" style="font-size:14px"></div></div>
<div id="log" style="background:#F6F7FB;border-radius:12px;padding:12px;overflow-x:auto;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;line-height:1.7;color:#3A3F4E;white-space:nowrap"></div>
<button id="logbtn" type="button" onclick="toggleLog()" style="align-self:flex-start;height:44px;padding:0 18px;border:1px solid #D0D5E2;border-radius:12px;background:#fff;color:#12131A;font-size:14px;font-weight:600">Full log</button>
</section>
<section class="card" aria-labelledby="h-ios">
<div><h2 id="h-ios">iPhone setup</h2><p class="sub">Install the KidGuard CA profile on a new phone first, then trust it under Settings &gt; General &gt; About &gt; Certificate Trust Settings.</p></div>
<div id="cainfo" style="font-size:13px;color:#5B6070;word-break:break-all"></div>
<a href="/ca.mobileconfig" style="align-self:flex-start;display:inline-flex;align-items:center;height:44px;padding:0 18px;border:1px solid #D0D5E2;border-radius:12px;background:#fff;color:#12131A;font-size:14px;font-weight:600;text-decoration:none">Download CA profile (.mobileconfig)</a>
<form onsubmit="return rotateCa(event)" style="display:flex;flex-direction:column;gap:10px;border-top:1px solid #E6E8F0;padding-top:14px">
<p class="sub" style="margin:0">Create a new CA only if the old one is lost or compromised. Every phone then needs the new profile, and the app is logged out.</p>
<input id="rcpw" type="password" autocomplete="current-password" placeholder="Current password" aria-label="Current password for creating a new CA">
<button type="submit" style="align-self:flex-start;height:44px;padding:0 18px;border:1px solid #D0D5E2;border-radius:12px;background:#fff;color:#B42318;font-size:14px;font-weight:600">Create new CA</button>
</form>
</section>
<section class="card" aria-labelledby="h-sec">
<div><h2 id="h-sec">Web password</h2><p class="sub">Change the password for this page. You will be logged out everywhere afterwards.</p></div>
<form onsubmit="return changePw(event)" style="display:flex;flex-direction:column;gap:10px">
<input id="pwcur" type="password" autocomplete="current-password" placeholder="Current password" aria-label="Current password">
<input id="pwnew" type="password" autocomplete="new-password" placeholder="New password (12+ characters)" aria-label="New password">
<input id="pwnew2" type="password" autocomplete="new-password" placeholder="Repeat new password" aria-label="Repeat new password">
<button type="submit" style="align-self:flex-start;height:44px;padding:0 18px;border:1px solid #D0D5E2;border-radius:12px;background:#fff;color:#12131A;font-size:14px;font-weight:600">Change password</button>
</form>
</section>
</div></div>

<div id="toast" class="toast" role="status" aria-live="polite"></div>

<script>
let T=null,D=null,R=null,rng=7,limSeg=null,hrsSeg='default',full=false,fullLines=[],tt,limTimer;
const $=id=>document.getElementById(id);
const DEF={weekday:120,weekend:180},DAYS=['sun','mon','tue','wed','thu','fri','sat'];
const DAYN=['Sunday','Monday','Tuesday','Wednesday','Thursday','Friday','Saturday'];
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function say(m){clearTimeout(tt);const t=$('toast');t.textContent=m||'';t.classList.add('on');tt=setTimeout(()=>t.classList.remove('on'),2600)}
async function api(b){
 const r=await fetch('/api',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({...b,token:T})});
 const j=await r.json();if(j.auth===false)logout();return j}
async function login(e){e.preventDefault();$('lerr').textContent='';
 const j=await api({cmd:'login',password:$('pw').value});$('pw').value='';
 if(!j.ok){$('lerr').textContent=j.msg||'Login failed.';return false}
 T=j.token;$('login').hidden=true;$('app').hidden=false;await refresh();loadReport();return false}
async function loadReport(){
 const r=await fetch('/api/report?range='+rng,{headers:{'X-KG-Token':T||''}});const j=await r.json();
 if(j.auth===false)return logout();if(j.ok){R=j.data;drawReport()}}
function drawReport(){
 segHtml($('rngseg'),['7','30'],['7 days','30 days'],String(rng),k=>{rng=+k;loadReport()});
 const ds=R.days,n=ds.length,W=300,H=100,bw=W/n;
 const mx=Math.max(60,...ds.map(d=>Math.max(d.usedMin,d.limitMin||0)));
 let s='';
 ds.forEach((d,i)=>{const h=d.usedMin/mx*H,x=i*bw,over=d.limitMin!=null&&d.usedMin>d.limitMin+d.grantedMin;
  s+='<rect x="'+(x+bw*.15).toFixed(1)+'" y="'+(H-h).toFixed(1)+'" width="'+(bw*.7).toFixed(1)+'" height="'+h.toFixed(1)+'" rx="2" fill="'+(over?'#D92D20':'#4F46E5')+'"><title>'+esc(d.date)+': '+d.usedMin+' min</title></rect>';
  if(d.limitMin!=null){const y=(H-d.limitMin/mx*H).toFixed(1);s+='<line x1="'+x.toFixed(1)+'" x2="'+(x+bw).toFixed(1)+'" y1="'+y+'" y2="'+y+'" stroke="#12131A" stroke-width="1" stroke-dasharray="2 2"/>'}
  if(n<=7)s+='<text x="'+(x+bw/2).toFixed(1)+'" y="115" font-size="9" text-anchor="middle" fill="#5B6070">'+esc(d.dow)+'</text>'});
 $('ubars').innerHTML=s;
 $('uavg').textContent=R.avgMin;$('uover').textContent=R.overLimit;
 $('uapps').innerHTML=R.apps.length?R.apps.map(a=>'<div class="row"><span>'+esc(a.exe)+'</span><span class="sub">'+a.min+' min</span></div>').join(''):'<div class="empty">No app data yet</div>'}
function logout(){T=null;D=null;$('app').hidden=true;$('login').hidden=false}
async function rotateCa(e){e.preventDefault();const c=$('rcpw').value;if(!c)return say('Enter the current password.');
 const j=await api({cmd:'rotate-ca',args:[c]});$('rcpw').value='';say(j.msg||(j.ok?'New CA created.':'Failed.'));if(j.ok&&j.relogin)setTimeout(logout,1500);return false}
async function changePw(e){e.preventDefault();const c=$('pwcur').value,n=$('pwnew').value,n2=$('pwnew2').value;
 if(!c||!n)return say('Fill in all fields.');if(n!==n2)return say('The new passwords do not match.');
 const j=await api({cmd:'change-web-password',args:[c,n]});
 ['pwcur','pwnew','pwnew2'].forEach(i=>$(i).value='');
 say(j.msg||(j.ok?'Password changed.':'Failed.'));if(j.ok&&j.relogin)setTimeout(logout,1200);return false}
async function refresh(){const j=await api({cmd:'state'});if(j.ok){D=j.data;draw()}}
async function run(cmd,args,ok){const j=await api({cmd,args});say(j.msg&&!j.ok?j.msg:(ok||j.msg||'Done.'));if(j.data){D=j.data;draw()}return j}
const toMin=t=>{const p=t.split(':');return +p[0]*60+ +p[1]};
const pad=n=>(n<10?'0':'')+n;
const hh=t=>{const p=t.split(':');return pad(+p[0])+':'+p[1]};
function dayLimit(d){const k=DAYS[new Date().getDay()],g=(k==='sat'||k==='sun')?'weekend':'weekday';
 const v=[d.daily[k],d.daily[g],d.daily.default].find(x=>x!==undefined);return v===undefined||v<0?null:v}
function segHtml(el,keys,labels,cur,fn){
 el.innerHTML='<i aria-hidden="true" style="width:calc((100% - 8px)/'+keys.length+');transform:translateX('+keys.indexOf(cur)*100+'%)"></i>'+
  keys.map((k,i)=>'<button type="button" role="tab" aria-selected="'+(k===cur)+'" data-k="'+k+'" style="color:'+(k===cur?'#12131A':'#5B6070')+'">'+labels[i]+'</button>').join('');
 el.onclick=e=>{const b=e.target.closest('button[data-k]');if(b)fn(b.dataset.k)}}
function draw(){
 if(D.ca)$('cainfo').textContent='CA SHA-256 '+D.ca.fp+' (expires '+D.ca.expires+')';
 const d=D;$('kids').textContent=d.children.join(', ');
 const lim=dayLimit(d),total=lim==null?null:lim+d.grantedMin,left=d.remainingMin;
 const circ=2*Math.PI*76,frac=!d.allowed?0:(total==null||left==null?1:Math.max(0,Math.min(1,left/total)));
 $('arc').setAttribute('stroke-dasharray',circ.toFixed(2));$('arc').setAttribute('stroke-dashoffset',(circ*(1-frac)).toFixed(2));
 $('arc').setAttribute('stroke',d.allowed?'#4F46E5':'#98A2B3');
 $('left').textContent=!d.allowed?'0':(left==null?'∞':left);
 const bad=!d.allowed;$('pill').style.background=bad?'#FEF3F2':'#ECFDF3';$('pill').style.color=bad?'#B42318':'#067647';
 $('dot').style.background=bad?'#B42318':'#067647';$('pilltx').textContent=bad?'Locked':'Allowed';
 $('locktx').textContent=d.locked?'Unlock':'Lock now';$('lockbtn').style.background=d.locked?'#4F46E5':'#D92D20';$('lockic').setAttribute('d',d.locked?'M8 11V7a4 4 0 017.5-2':'M8 11V7a4 4 0 018 0v4');
 const n=new Date().getDay();$('daynote').textContent=bad&&d.reason?d.reason:DAYN[n]+' · '+(n===0||n===6?'weekend':'weekday')+' limit';
 $('used').textContent=d.usedMin;$('granted').textContent=d.grantedMin;$('tlimit').textContent=lim==null?'none':lim+' min';
 // daily limit
 if(!limSeg)limSeg=(n===0||n===6)?'weekend':'weekday';
 segHtml($('limseg'),['weekday','weekend'],['Weekdays','Weekends'],limSeg,k=>{limSeg=k;draw()});
 const lv=limValue(),nol=lv==null,cur=nol?DEF[limSeg]:lv;
 $('lbig').textContent=nol?'No limit':cur+' min';$('lsub').textContent=limSeg==='weekday'?'per weekday':'per weekend day';
 const r=$('lrange');r.value=cur;r.disabled=nol;r.style.setProperty('--p',((cur-15)/345*100).toFixed(1)+'%');
 $('lmin').disabled=nol;$('lplus').disabled=nol;
 $('sw').setAttribute('aria-checked',nol);$('sw').style.background=nol?'#4F46E5':'#C9CEDB';$('swk').style.transform=nol?'translateX(20px)':'none';
 // hours
 const W=d.windows,defw=W.default&&W.default!=='none'?W.default:null;
 const wtxt=k=>W[k]===undefined?null:(W[k]==='none'?'no limit':W[k].split('-').map(hh).join('–'));
 $('hsum').textContent=['default','weekday','weekend'].filter(k=>W[k]!==undefined).map(k=>(k==='default'?'default':k+'s')+' '+wtxt(k)).join(' · ')||'no restriction';
 segHtml($('hrsseg'),['default','weekday','weekend'],['Default','Weekdays','Weekends'],hrsSeg,k=>{hrsSeg=k;draw()});
 const own=W[hrsSeg],eff=hrEff();
 const a=eff?toMin(eff[0]):0,b=eff?toMin(eff[1]):0;
 $('bar').style.left=(eff?a/14.4:0)+'%';$('bar').style.width=(eff?(b>a?b-a:1440-a)/14.4:100)+'%';
 if(document.activeElement!==$('tfrom'))$('tfrom').value=eff?eff[0].padStart(5,'0'):'00:00';
 if(document.activeElement!==$('tto'))$('tto').value=eff?eff[1].padStart(5,'0'):'23:59';
 $('hnote').textContent=hrsSeg!=='default'&&(own===undefined)?'Uses the default hours until changed.':(own==='none'?'No time restriction for this setting.':'');
 $('ntxt').textContent=d.pushOn?'Web push is on. Devices below get notifications.':(d.notifications?'Push notifications are on.':'Push notifications are off (set up with the PC terminal).');$('ntest').hidden=!d.notifications;
 $('penable').hidden=!d.pushOn;
 $('devs').innerHTML=(d.pushOn?d.devices||[]:[]).map(x=>'<div class="row"><div style="font-size:14px"><b style="font-weight:600">'+esc(x.label)+'</b>'+(x.id===myId?' (this device)':'')+'<br><span class="sub">since '+esc(x.since)+'</span></div><button class="mini" type="button" data-pu="'+esc(x.id)+'" style="color:#B42318">Remove</button></div>').join('');
 setBadge(d.pending);
 // requests
 const rq=d.requests||[];$('rcount').textContent=rq.length;$('noreq').hidden=rq.length>0;
 $('reqs').innerHTML=rq.map(r=>'<div class="row" style="gap:10px;flex-wrap:wrap"><div style="font-size:14px"><b style="font-weight:600">'+esc(r.child)+'</b> asks for +'+r.minutes+' min<br><span class="sub">'+esc(r.at)+'</span></div><div style="display:flex;gap:8px"><button class="mini" type="button" onclick="run(\'approve\',[\''+r.id+'\'],\'Approved.\')">Approve</button><button class="mini" type="button" onclick="run(\'deny\',[\''+r.id+'\'],\'Denied.\')">Deny</button></div></div>').join('');
 // chips
 const chips=(list,cmd)=>list.map(x=>'<span class="chip">'+esc(x)+'<button type="button" aria-label="Unblock '+esc(x)+'" data-c="'+cmd+'" data-v="'+esc(x)+'"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18"/></svg></button></span>').join('');
 $('apps').innerHTML=chips(d.apps,'unblock-app');$('acount').textContent=d.apps.length;
 $('sites').innerHTML=chips(d.sites,'unblock-site');$('scount').textContent=d.sites.length;$('nosites').hidden=d.sites.length>0;
 // web filter
 const pr=d.presets||[],on=(b)=>b?'On':'Off';
 $('wss').textContent=on(d.safeSearch);$('wai').textContent=on(pr.includes('ai'));$('wad').textContent=on(pr.includes('adult'));$('wao').textContent=on(d.allowOnly);
 const wl=d.allowedSites||[];$('allowed').innerHTML=chips(wl,'unallow-site');$('noallow').hidden=wl.length>0;
 // app limits
 const al=d.appLimits||[];$('alcount').textContent=al.length;$('noalim').hidden=al.length>0;
 $('alim').innerHTML=al.map(x=>'<div class="row"><div style="font-size:14px"><b style="font-weight:600">'+esc(x.exe)+'</b><br><span class="sub">'+x.usedMin+' / '+(x.limitMin==null?'no limit today':x.limitMin+' min')+' used today</span></div><div style="display:flex;gap:8px"><button class="mini" type="button" data-g="'+esc(x.exe)+'">+15 min</button><button class="mini" type="button" data-r="'+esc(x.exe)+'" style="color:#B42318">Remove</button></div></div>').join('');
 // events
 const ev=d.events||[],wp=ev.filter(l=>l.includes('wrong web password')),other=ev.length-wp.length;
 $('banner').hidden=ev.length===0;
 if(ev.length){const ips=[...new Set(wp.map(l=>(l.match(/from (\S+)/)||[])[1]).filter(Boolean))];
  const parts=[];if(wp.length)parts.push('<strong style="font-weight:600">'+wp.length+' wrong web password'+(wp.length>1?'s':'')+'</strong>'+(ips.length?'<br>from '+esc(ips.join(', ')):''));
  if(other>0)parts.push('<strong style="font-weight:600">'+other+' other security event'+(other>1?'s':'')+'</strong>');
  $('btxt').innerHTML=parts.join('<br>')}
 const lines=full?fullLines:ev.slice(-3);
 $('log').innerHTML=lines.length?lines.map(l=>'<div>'+esc(l)+'</div>').join(''):'<div>No events.</div>';
 $('logbtn').textContent=full?'Show less':'Full log'}
function limValue(){const v=[D.daily[limSeg],D.daily.default].find(x=>x!==undefined);return v===undefined||v<0?null:v}
function hrEff(){const W=D.windows;const v=W[hrsSeg]!==undefined?W[hrsSeg]:W.default;
 if(v===undefined||v==='none')return null;return v.split('-')}
function toggleLock(){D&&D.locked?run('unlock',[],'Unlocked.'):run('lock-now',[],'Locked until you unlock.')}
function grant(n){if(!(n>0&&n<=600))return say('Enter minutes between 1 and 600.');run('grant',[String(n)],'+'+n+' min granted')}
function grantCustom(e){e.preventDefault();const n=parseInt($('cmin').value,10);$('cmin').value='';grant(n);return false}
function limDrag(v){const c=Math.min(360,Math.max(15,+v));$('lbig').textContent=c+' min';$('lrange').style.setProperty('--p',((c-15)/345*100).toFixed(1)+'%')}
function limSet(v){v=Math.min(360,Math.max(15,v));clearTimeout(limTimer);limTimer=setTimeout(()=>run('limit',[limSeg,String(v)],'Limit set to '+v+' min.'),350);D.daily[limSeg]=v;limDrag(v)}
function limStep(d){const v=limValue();if(v!=null)limSet(v+d)}
function limToggle(){run('limit',[limSeg,limValue()==null?String(DEF[limSeg]):'none'])}
function limReset(){run('limit',[limSeg,String(DEF[limSeg])],'Limit reset to '+DEF[limSeg]+' min.')}
function hrsSend(a,b){if(toMin(a)===toMin(b)){say('“From” and “Until” must differ (overnight such as 22:00–06:00 is fine).');draw();return}run('window',[hrsSeg,a+'-'+b],'Hours saved.')}
function hrsEdit(){if($('tfrom').value&&$('tto').value)hrsSend($('tfrom').value,$('tto').value)}
function hrsAll(){hrsSend('00:00','23:59')}
function hrsReset(){hrsSeg==='default'?hrsSend('07:00','20:30'):run('window',[hrsSeg,'clear'],'Hours reset.')}
function addApp(e){e.preventDefault();let n=$('ain').value.trim().toLowerCase();if(!n)return false;if(!n.includes('.'))n+='.exe';$('ain').value='';run('block-app',[n],n+' blocked.');return false}
function addSite(e){e.preventDefault();const n=$('sin').value.trim().toLowerCase().replace(/^https?:\/\//,'').replace(/^www\./,'').split('/')[0];
 if(!n||!n.includes('.'))return say('Enter a domain like example.com.')||false;$('sin').value='';run('block-site',[n],n+' blocked.');return false}
function togPreset(n){run('block-preset',[n,(D.presets||[]).includes(n)?'off':'on'])}
function addAllowed(e){e.preventDefault();const n=$('wain').value.trim().toLowerCase().replace(/^https?:\/\//,'').replace(/^www\./,'').split('/')[0];
 if(!n||!n.includes('.'))return say('Enter a domain like example.com.')||false;$('wain').value='';run('allow-site',[n],n+' allowed.');return false}
function addAppLimit(e){e.preventDefault();let n=$('alin').value.trim().toLowerCase();const m=parseInt($('almin').value,10);if(!n)return false;if(!n.includes('.'))n+='.exe';
 if(!(m>=0&&m<=1440))return say('Enter minutes between 0 and 1440.')||false;$('alin').value='';$('almin').value='';run('app-limit',[n,'default',String(m)],n+' limited to '+m+' min.');return false}
async function rmAppLimit(x){const a=(D.appLimits||[]).find(v=>v.exe===x);if(!a)return;for(const k of Object.keys(a.keys))await run('app-limit',[x,k,'off'],x+' limit removed.')}
document.addEventListener('click',e=>{const pu=e.target.closest('button[data-pu]');if(pu)return run('push-unsubscribe',[pu.dataset.pu],'Device removed.');const g=e.target.closest('button[data-g]');if(g)return run('grant-app',[g.dataset.g,'15'],'+15 min for '+g.dataset.g);const r=e.target.closest('button[data-r]');if(r)return rmAppLimit(r.dataset.r);const b=e.target.closest('button[data-c]');if(b)run(b.dataset.c,[b.dataset.v],b.dataset.v+' unblocked.')});
async function toggleLog(){full=!full;if(full){const j=await api({cmd:'log'});fullLines=(j.msg||'').split('\n').filter(Boolean)}draw()}
setInterval(()=>{if(T)refresh()},15000);
document.addEventListener('visibilitychange',()=>{if(!document.hidden&&T)refresh()});
// App icon badge = pending requests (the service worker sets it on a push; the page keeps it right while open)
function setBadge(n){try{const p=n>0?(navigator.setAppBadge&&navigator.setAppBadge(n)):(navigator.clearAppBadge&&navigator.clearAppBadge());if(p&&p.catch)p.catch(()=>{})}catch(_){}}
// Push subscribe: must run from a user tap (iOS). Permission, then pushManager.subscribe, then register the subscription with the PC.
let myId='';
const unb64=s=>{s=s.replace(/-/g,'+').replace(/_/g,'/');s+='='.repeat((4-s.length%4)%4);return Uint8Array.from(atob(s),c=>c.charCodeAt(0))};
async function subId(ep){const h=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(ep));return Array.from(new Uint8Array(h)).slice(0,6).map(b=>b.toString(16).padStart(2,'0')).join('')}
async function pushEnable(){
 try{
  if(!('serviceWorker' in navigator)||!('PushManager' in window)||!('Notification' in window))return say('Push needs the installed app: Share, Add to Home Screen, then open KidGuard from the icon (iOS 16.4+).');
  const perm=await Notification.requestPermission();
  if(perm!=='granted')return say('Notification permission was not granted.');
  const kr=await fetch('/api/push-key',{headers:{'X-KG-Token':T||''}});const kj=await kr.json();
  if(kj.auth===false)return logout();if(!kj.ok)return say(kj.msg||'Web push is off.');
  const reg=await navigator.serviceWorker.ready;
  const old=await reg.pushManager.getSubscription();if(old)await old.unsubscribe();
  const s=await reg.pushManager.subscribe({userVisibleOnly:true,applicationServerKey:unb64(kj.key)});
  const j=s.toJSON(),lab=/iPad/.test(navigator.userAgent)?'iPad':/iPhone/.test(navigator.userAgent)?'iPhone':'Browser';
  myId=await subId(j.endpoint);
  await run('push-subscribe',[j.endpoint,j.keys.p256dh,j.keys.auth,lab],'This device will get notifications.');
 }catch(e){say('Could not enable notifications: '+(e&&e.message||e))}}
function testNotif(){D&&D.pushOn?run('push-test',[],'Test sent.'):run('notify',['test'],'Test sent.')}
async function findMine(){try{const reg=await navigator.serviceWorker.ready;const s=await reg.pushManager.getSubscription();myId=s?await subId(s.endpoint):''}catch(_){}}
if('serviceWorker' in navigator&&'PushManager' in window)findMine();
if(/iPad|iPhone|iPod/.test(navigator.userAgent)&&navigator.standalone===false)$('a2hs').hidden=false;
// iOS rotated the push subscription: the service worker resubscribed, register the new endpoint (needs the parent's login).
let pendSub=null;
async function reSub(sub){try{if(!sub||!sub.endpoint||!sub.keys)return;if(!T){pendSub=sub;return}pendSub=null;
 const lab=/iPad/.test(navigator.userAgent)?'iPad':/iPhone/.test(navigator.userAgent)?'iPhone':'Browser';
 myId=await subId(sub.endpoint);await run('push-subscribe',[sub.endpoint,sub.keys.p256dh,sub.keys.auth,lab],'Notifications re-registered.')}catch(_){}}
if('serviceWorker' in navigator)navigator.serviceWorker.addEventListener('message',e=>{if(e.data&&e.data.type==='pushsubscriptionchange')reSub(e.data.sub)});
setInterval(()=>{if(T&&pendSub)reSub(pendSub)},5000);
if('serviceWorker' in navigator)navigator.serviceWorker.register('/sw.js').catch(()=>{});
</script></body></html>
""";
}
