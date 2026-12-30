"""HTML rendering for the human-facing search UI.

Server-rendered on purpose: the page works with JS off, every result state is a
URL you can bookmark or share, and there is no build step.
"""
from __future__ import annotations

import json
import os
import re
import time
from datetime import datetime, timezone
from html import escape
from urllib.parse import urlencode, urlsplit

from _version import __version__ as VERSION
import capsules
import domains
from merge import MergedHit
from providers import (BY_NAME, EngineResult, RECOMMENDED, RECOMMENDED_CAVEAT,
                       RECOMMENDED_NOTE, Spec, fmt_news_age)
import thumb_proxy

TIME_LABELS = (("any", "Any time"), ("day", "Past day"), ("week", "Past week"),
               ("month", "Past month"), ("year", "Past year"))

CSS = """
:root{
  --bg:#fff; --fg:#1b1d21; --muted:#6b7280; --line:#e3e6ea; --field:#fff;
  --card:#f8f9fb; --link:#1a4fd6; --visited:#6b3fb5; --chip:#f3f5f8;
  --accent:#1a4fd6; --accent-fg:#fff; --warn:#b45309; --danger:#b42318; --ok:#127a4b;
}
html[data-theme="dark"]{
  --bg:#15171b; --fg:#e7e9ee; --muted:#9aa3b2; --line:#2a2f38; --field:#1d2027;
  --card:#1d2027; --link:#8ab4f8; --visited:#c0a8f0; --chip:#1f232b;
  --accent:#8ab4f8; --accent-fg:#0b0d10; --warn:#e0a458; --danger:#ff9a9a; --ok:#6ee7a8;
}
@media (prefers-color-scheme:dark){
  html:not([data-theme="light"]){
    --bg:#15171b; --fg:#e7e9ee; --muted:#9aa3b2; --line:#2a2f38; --field:#1d2027;
    --card:#1d2027; --link:#8ab4f8; --visited:#c0a8f0; --chip:#1f232b;
    --accent:#8ab4f8; --accent-fg:#0b0d10; --warn:#e0a458; --danger:#ff9a9a; --ok:#6ee7a8;
  }
}
*{box-sizing:border-box}
html,body{margin:0;background:var(--bg);color:var(--fg)}
body{font:15px/1.55 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
  -webkit-font-smoothing:antialiased}
a{color:var(--link);text-decoration:none}
a:hover{text-decoration:underline}
a:visited{color:var(--visited)}
.wrap{max-width:860px;margin:0 auto;padding:0 18px}
form.search{display:flex;align-items:center}
form.search .sb{position:relative;display:flex;align-items:center;flex:1;min-width:0}
form.search input[type=search]{flex:1;background:var(--field);
  border:1px solid color-mix(in srgb,var(--fg) 15%,transparent);
  color:var(--fg);padding:11px 44px 11px 16px;border-radius:24px;font-size:15px;
  outline:none;min-width:0;transition:border-color .12s,box-shadow .12s}
form.search input[type=search]:focus{border-color:var(--accent);
  box-shadow:0 0 0 3px color-mix(in srgb,var(--accent) 14%,transparent)}
form.search button{position:absolute;right:5px;width:34px;height:34px;padding:0;
  display:inline-flex;align-items:center;justify-content:center;
  background:transparent;border:0;border-radius:50%;color:var(--muted);cursor:pointer}
form.search button:hover,form.search button:focus-visible{color:var(--accent);
  background:color-mix(in srgb,var(--accent) 10%,transparent);outline:none}
form.search .btn-icon{width:18px;height:18px}
form.search .suggestions{position:absolute;top:calc(100% + 7px);left:0;right:0;z-index:80;
  max-height:min(360px,60vh);overflow-y:auto;padding:6px;background:var(--field);
  border:1px solid var(--line);border-radius:14px;box-shadow:0 12px 32px rgba(0,0,0,.18);
  text-align:left;scrollbar-width:thin;scrollbar-color:var(--line) transparent}
form.search .suggestions[hidden]{display:none}
form.search .suggestion{display:flex;align-items:center;gap:8px;min-height:40px;padding:8px 12px;
  border-radius:9px;color:var(--fg);font-size:14px;line-height:1.4;cursor:pointer;
  overflow-wrap:anywhere}
form.search .suggestion:hover,form.search .suggestion.active{
  background:color-mix(in srgb,var(--accent) 11%,transparent)}
form.search .suggestion.active{box-shadow:inset 2px 0 0 var(--accent)}
.suggestion .btrig{font-family:ui-monospace,SFMono-Regular,monospace;font-size:12.5px;
  font-weight:600;color:var(--accent);background:color-mix(in srgb,var(--accent) 11%,transparent);
  border-radius:6px;padding:1px 6px;flex:0 0 auto}
.suggestion .bname{font-weight:500;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.suggestion .bdom{margin-left:auto;font-size:11.5px;color:var(--muted);flex:0 0 auto}
.suggestion .btag{font-size:10px;text-transform:uppercase;letter-spacing:.04em;color:var(--ok);
  border:1px solid color-mix(in srgb,var(--ok) 40%,transparent);border-radius:99px;padding:0 5px;flex:0 0 auto}
.ops{display:flex;gap:6px;flex-wrap:wrap;align-items:center;margin:-6px 0 12px;font-size:11.5px}
.opchip{display:inline-flex;align-items:center;gap:4px;padding:2px 8px;border-radius:99px;
  background:var(--chip);border:1px solid var(--line);color:var(--muted)}
.opchip b{color:var(--fg);font-weight:600}
.opchip a.oprm{margin-left:2px;color:var(--muted);text-decoration:none;font-weight:700;line-height:1;padding:0 2px;border-radius:4px}
.opchip a.oprm:hover{color:var(--danger);text-decoration:none}
.stabs{display:flex;gap:14px;flex-wrap:wrap;font-size:13px;border-bottom:1px solid var(--line);margin-bottom:16px;padding-bottom:8px}
.stabs .cur{font-weight:600;color:var(--fg)}
.stabs a{color:var(--muted);text-decoration:none}
.stabs a:hover{color:var(--fg)}
.brand{font-size:20px;font-weight:600;letter-spacing:-.02em;color:var(--fg);display:inline-flex;align-items:center;gap:7px;
  font-family:ui-monospace,SFMono-Regular,Cascadia Mono,Roboto Mono,Liberation Mono,DejaVu Sans Mono,monospace}
.brand .mk{width:1.05em;height:1.05em;fill:var(--accent);flex:0 0 auto}
.brand:hover{text-decoration:none}
.brand span{color:var(--accent)}
.home .brand .mk{width:1em;height:1em}
header.top{border-bottom:1px solid var(--line);padding:14px 0}
header.top.has-tabs{padding-bottom:0}
header.top .inner{display:flex;gap:18px;align-items:center}
header.top form.search{flex:1}
header.top .nav{display:flex;gap:14px;font-size:13px;color:var(--muted);white-space:nowrap}
header.top .nav a{color:var(--muted)}
.tabs{display:flex;gap:22px;margin-top:10px;font-size:13.5px}
.tabs a{padding:4px 2px 9px;color:var(--muted);border-bottom:2px solid transparent;
  margin-bottom:-1px;font-weight:500;text-decoration:none}
.tabs a:hover{color:var(--fg);text-decoration:none}
.tabs a.on{color:var(--accent);border-bottom-color:var(--accent);font-weight:600}
.home{padding:16vh 0 0;text-align:center}
.home .brand{font-size:38px;display:block;margin-bottom:6px}
.home .tag{color:var(--muted);font-size:14px;margin-bottom:26px}
.home form.search{max-width:560px;margin:0 auto}
.home .engines{margin-top:26px;display:flex;gap:7px;flex-wrap:wrap;
  align-items:center;justify-content:center}
.pill{display:inline-flex;align-items:center;height:22px;padding:0 9px;border-radius:99px;
  font-size:11.5px;font-weight:600;letter-spacing:.01em;white-space:nowrap;
  color:hsl(var(--h) 62% 34%);background:hsl(var(--h) 68% 50% / .13);
  border:1px solid hsl(var(--h) 55% 50% / .22)}
.more{display:inline-flex;align-items:center;justify-content:center;
  width:22px;height:22px;border-radius:50%;border:1px solid var(--line);
  color:var(--muted);font-size:13px;line-height:1;text-decoration:none;flex:0 0 auto}
.more:hover{border-color:var(--accent);color:var(--accent);text-decoration:none}
@media (prefers-color-scheme:dark){
  html:not([data-theme="light"]) .pill{color:hsl(var(--h) 78% 74%);
    background:hsl(var(--h) 60% 60% / .16);border-color:hsl(var(--h) 60% 60% / .28)}
}
html[data-theme="dark"] .pill{color:hsl(var(--h) 78% 74%);
  background:hsl(var(--h) 60% 60% / .16);border-color:hsl(var(--h) 60% 60% / .28)}
.status{display:flex;justify-content:space-between;align-items:baseline;gap:12px;
  color:var(--muted);font-size:12.5px;margin:14px 0 2px;flex-wrap:wrap}
.status .count{color:var(--muted);white-space:nowrap;min-width:0;overflow:hidden;
  text-overflow:ellipsis}
.diag{margin:0;flex:0 0 auto}
.diag summary{display:inline-flex;align-items:center;gap:6px;cursor:pointer;
  color:var(--muted);font-size:12.5px;list-style:none;white-space:nowrap;
  min-height:26px;padding:0 2px;border-radius:6px}
.diag summary:hover .dtxt,.diag summary:hover .plus{color:var(--fg)}
.diag .dtxt{font-size:11.5px;letter-spacing:.01em}
.diag summary::-webkit-details-marker{display:none}
.diag summary:hover{color:var(--fg)}
.diag .plus{display:inline-flex;align-items:center;justify-content:center;
  width:17px;height:17px;border:1px solid color-mix(in srgb,var(--fg) 22%,transparent);
  border-radius:50%;font-size:12px;line-height:1;color:var(--muted)}
.diag summary:hover .plus{border-color:var(--accent)}
.diag[open] .plus{background:var(--chip)}
.diagbody{margin-top:8px;padding:9px 11px;border:1px solid var(--line);border-radius:9px;
  background:color-mix(in srgb,var(--chip) 60%,transparent);max-width:420px}
.diagline{color:var(--muted);font-size:11.5px;margin-bottom:6px}
.tgrid{display:grid;grid-template-columns:1fr auto;gap:3px 14px;font-size:12px;
  font-variant-numeric:tabular-nums}
.trow{display:contents}
.tgrid b{color:var(--fg);font-weight:600}
.tgrid .fail{color:var(--danger)}
.tgrid .skip{color:var(--muted)}
.tnote{grid-column:1 / -1;color:var(--muted);font-size:11px;margin-top:4px}
.diaglinks{display:flex;gap:14px;flex-wrap:wrap;margin-top:8px;font-size:12px}
.diaglinks a{color:var(--muted)}
.diaglinks a:hover{color:var(--fg)}
/* only the phrases inside the count line are unbreakable; the count line itself
   must wrap, or a 320px viewport overflows by its width */
.meta .count span{white-space:nowrap}
.meta .hit{color:var(--ok)}
.meta .refresh{color:var(--muted);text-decoration:underline;
  text-decoration-color:color-mix(in srgb,var(--muted) 55%,transparent);
  text-underline-offset:2px;font-size:12px}
/* compact dropdown filters: Capsule, Time, and Engines */
.filters{position:relative;display:flex;gap:8px;align-items:center;
  flex-wrap:wrap;margin:8px 0 14px;padding-bottom:11px;
  border-bottom:1px solid var(--line);font-size:13px}
.fdd{position:relative;flex:0 0 auto}
.fdd summary{list-style:none;cursor:pointer;display:inline-flex;align-items:center;gap:6px;
  min-height:30px;padding:4px 10px 4px 11px;border-radius:16px;
  background:var(--field);border:1px solid var(--line);color:var(--fg);
  font-size:12.5px;line-height:1.25;user-select:none;white-space:nowrap}
.fdd summary::-webkit-details-marker{display:none}
.fdd summary:hover,.fdd[open] summary{border-color:color-mix(in srgb,var(--fg) 28%,var(--line));
  background:var(--chip)}
.fdd.is-active summary{border-color:color-mix(in srgb,var(--accent) 45%,var(--line));
  background:color-mix(in srgb,var(--accent) 8%,var(--bg))}
.fdd-lbl{color:var(--muted);font-size:11.5px}
.fdd-val{font-weight:600;color:var(--fg)}
.fdd.is-active .fdd-val{color:var(--accent)}
.fdd-chev{color:var(--muted);font-size:11px;margin-left:1px}
.fdd-menu{position:absolute;left:0;top:calc(100% + 5px);z-index:45;
  min-width:210px;max-width:min(300px,calc(100vw - 28px));
  background:var(--field);border:1px solid var(--line);border-radius:10px;padding:6px;
  box-shadow:0 12px 30px rgba(0,0,0,.18);display:flex;flex-direction:column;gap:2px}
.fdd-menu a{display:flex;align-items:center;justify-content:space-between;gap:10px;
  padding:6px 9px;border-radius:7px;color:var(--fg);font-size:13px;text-decoration:none}
.fdd-menu a:hover{background:var(--chip);text-decoration:none}
.fdd-menu a.on{background:color-mix(in srgb,var(--accent) 10%,transparent);
  color:var(--accent);font-weight:600}
.fdd-menu .fsep{height:1px;background:var(--line);margin:4px 2px}
.fdd-menu .fmanage{color:var(--muted);font-size:12px}
.fdd-menu .fmanage:hover{color:var(--fg)}
.fdd-form{margin:0;display:flex;flex-direction:column;gap:2px}
.fdd-check{display:flex;align-items:center;gap:8px;padding:6px 8px;border-radius:7px;
  cursor:pointer;font-size:13px;color:var(--fg)}
.fdd-check:hover{background:var(--chip)}
.fdd-check input{margin:0;accent-color:var(--accent);flex:0 0 auto}
.fdd-check .fsub{margin-left:auto;font-size:11px;color:var(--muted);white-space:nowrap}
.fdd-foot{display:flex;align-items:center;justify-content:space-between;gap:8px;
  margin-top:5px;padding-top:6px;border-top:1px solid var(--line)}
.fdd-foot button{background:var(--accent);color:var(--accent-fg);border:0;border-radius:7px;
  padding:6px 12px;font:inherit;font-size:12.5px;font-weight:600;cursor:pointer}
.fdd-foot a{padding:4px 6px;font-size:12px;color:var(--muted)}
.fdd-foot a:hover{color:var(--fg);background:transparent}
article.res{padding:17px 0 18px;border-bottom:1px solid var(--line);transition:background .1s}
article.res:last-of-type{border-bottom:0}
article.res.kb-cur{background:color-mix(in srgb,var(--accent) 6%,transparent);
  box-shadow:inset 3px 0 0 var(--accent);margin:0 -10px;padding-left:10px;padding-right:10px;border-radius:8px}
mark.hl{background:transparent;color:var(--fg);font-weight:600}
dialog.ipreview{border:1px solid var(--line);border-radius:14px;padding:14px;max-width:min(820px,94vw);
  max-height:90vh;background:var(--bg);color:var(--fg);box-shadow:0 20px 60px rgba(0,0,0,.38)}
dialog.ipreview::backdrop{background:rgba(10,12,16,.66)}
dialog.ipreview .ipimg{display:block;max-width:100%;max-height:66vh;margin:0 auto;border-radius:8px;
  object-fit:contain;background:var(--chip)}
dialog.ipreview .iphead{display:flex;align-items:center;gap:10px;margin-bottom:10px}
dialog.ipreview .iptitle{font-size:14px;font-weight:600;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;flex:1}
dialog.ipreview .ipclose{border:1px solid var(--line);background:var(--chip);color:var(--fg);
  border-radius:7px;padding:4px 10px;font:inherit;font-size:12.5px;cursor:pointer}
dialog.ipreview .ipfoot{display:flex;align-items:center;gap:12px;flex-wrap:wrap;margin-top:10px;
  font-size:12.5px;color:var(--muted)}
dialog.ipreview .ipfoot a{color:var(--link);font-weight:500}
.quick{border:1px solid color-mix(in srgb,var(--accent) 24%,var(--line));
  background:color-mix(in srgb,var(--accent) 4%,var(--bg));border-radius:12px;
  padding:15px 17px;margin:18px 0 8px;overflow-wrap:anywhere}
.quick.qpending .qload{font-size:13.5px;color:var(--muted);margin:2px 0 0;display:flex;align-items:center;gap:8px}
.qdot{width:8px;height:8px;border-radius:50%;background:var(--accent);opacity:.65;flex:0 0 auto;
  animation:qpulse 1.2s ease-in-out infinite}
@keyframes qpulse{0%,100%{opacity:.25;transform:scale(.85)}50%{opacity:1;transform:scale(1)}}
@media (prefers-reduced-motion:reduce){.qdot{animation:none;opacity:.7}}
.qa-btn{margin-left:auto;display:inline-flex;align-items:center;gap:5px;min-height:30px;
  padding:4px 11px;border-radius:16px;font-size:12.5px;font-weight:500;white-space:nowrap;
  color:var(--accent);background:color-mix(in srgb,var(--accent) 7%,var(--bg));
  border:1px solid color-mix(in srgb,var(--accent) 32%,var(--line));text-decoration:none;cursor:pointer}
.qa-btn:hover{background:color-mix(in srgb,var(--accent) 13%,var(--bg));
  border-color:var(--accent);text-decoration:none}
.qa-btn[hidden]{display:none}
.instant{border:1px solid color-mix(in srgb,var(--ok) 26%,var(--line));
  background:color-mix(in srgb,var(--ok) 4%,var(--bg));border-radius:12px;
  padding:15px 17px;margin:16px 0 12px;overflow-wrap:anywhere}
.ihead{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:8px}
.ihead h2{font-size:11px;line-height:1.2;letter-spacing:.07em;text-transform:uppercase;
  color:var(--ok);margin:0}
.imeta-tag{margin-left:auto;font-size:11.5px;color:var(--muted);font-variant-numeric:tabular-nums}
.imain{display:flex;align-items:center;gap:14px}
.iswatch{width:46px;height:46px;border-radius:10px;border:1px solid var(--line);flex:0 0 auto}
.ival{font-size:24px;font-weight:600;line-height:1.25;letter-spacing:-.01em;
  font-variant-numeric:tabular-nums;user-select:all;word-break:break-word}
.isub{font-size:13px;color:var(--muted);margin-top:3px}
.irows{display:grid;grid-template-columns:minmax(110px,auto) 1fr;gap:5px 16px;
  margin:12px 0 0;padding-top:10px;border-top:1px solid var(--line);font-size:13px}
.irows dt{color:var(--muted);font-weight:500}
.irows dd{margin:0;color:var(--fg);font-variant-numeric:tabular-nums;user-select:all}
.ifoot{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;
  margin-top:12px;padding-top:9px;border-top:1px solid var(--line);font-size:12.5px;color:var(--muted)}
.ifoot a{font-weight:500;color:var(--link)}
.qhead{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:8px}
.qhead h2{font-size:11px;line-height:1.2;letter-spacing:.07em;text-transform:uppercase;
  color:var(--accent);margin:0}
.qengine{font-size:12px;color:var(--fg);font-weight:600}
.qsep{color:var(--muted);font-size:12px}
.qmeta{margin-left:auto;font-size:11.5px;color:var(--muted);font-variant-numeric:tabular-nums}
.qbody{font-size:15px;line-height:1.62}
.qbody p{margin:0 0 10px}.qbody p:last-child{margin-bottom:0}
.qbody a{text-decoration:underline;text-underline-offset:2px}
.qcite{font-size:11px;font-weight:700;line-height:0;margin-left:2px;white-space:nowrap}
.qcluster{white-space:nowrap}
.qcite a{text-decoration:none;padding:0 1px;color:var(--link)}
.qerror{font-size:13px;color:var(--muted);margin:0}
.qsources{margin-top:11px;border-top:1px solid var(--line);padding-top:8px;font-size:12px}
.qsources summary{cursor:pointer;color:var(--muted);min-height:28px;padding:4px 0;font-weight:500}
.qsources summary:hover{color:var(--fg);text-decoration:underline;text-underline-offset:3px}
.qsources ol{margin:6px 0 0;padding-left:22px}
.qsources li{margin:4px 0;padding-left:2px}
.qsources .qdomain{color:var(--muted);margin-left:5px}
.src{display:flex;align-items:center;gap:8px;font-size:12px;color:var(--muted);margin-bottom:4px}
.src .outlet{color:var(--fg);font-weight:500;white-space:nowrap;flex:0 0 auto}
.src .dom{color:var(--muted);font-weight:500;min-width:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.src .date{margin-left:auto;white-space:nowrap;font-variant-numeric:tabular-nums}
.urule{font-size:10.5px;border-radius:9px;padding:0 6px;line-height:1.6;white-space:nowrap;
  border:1px solid var(--line);color:var(--muted)}
.urule[data-act="pin"],.urule[data-act="raise"]{color:var(--ok);
  border-color:color-mix(in srgb,var(--ok) 45%,transparent)}
.urule[data-act="lower"]{color:var(--warn);border-color:color-mix(in srgb,var(--warn) 40%,transparent)}
.dact{position:relative;flex:0 0 auto}
.dact summary{list-style:none;cursor:pointer;display:inline-flex;align-items:center;justify-content:center;
  width:24px;height:22px;border-radius:6px;color:var(--muted);font-size:14px;line-height:1;
  letter-spacing:.06em;user-select:none}
.dact summary::-webkit-details-marker{display:none}
.dact summary:hover,.dact[open] summary{background:var(--chip);color:var(--fg)}
.dmenu{position:absolute;right:0;top:calc(100% + 4px);z-index:40;min-width:196px;
  background:var(--field);border:1px solid var(--line);border-radius:10px;padding:6px;
  box-shadow:0 10px 28px rgba(0,0,0,.18);display:flex;flex-direction:column;gap:2px}
.dmenu-head{font-size:11px;color:var(--muted);padding:4px 8px 5px;border-bottom:1px solid var(--line);
  margin-bottom:3px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.dmenu form{margin:0;display:flex;flex-direction:column;gap:2px}
.dmenu button,.dmenu a{display:flex;align-items:center;justify-content:space-between;width:100%;
  text-align:left;background:transparent;border:0;border-radius:7px;padding:6px 8px;
  font:inherit;font-size:12.5px;color:var(--fg);cursor:pointer;text-decoration:none}
.dmenu button:hover,.dmenu a:hover{background:var(--chip);text-decoration:none}
.dmenu button.is-on{color:var(--accent);font-weight:600}
.dmenu button.danger{color:var(--danger)}
.dmenu .dsep{height:1px;background:var(--line);margin:4px 2px}
.status .blk{color:var(--muted);text-decoration:underline;
  text-decoration-color:color-mix(in srgb,var(--muted) 45%,transparent);text-underline-offset:2px}
.status .blk:hover{color:var(--fg)}
article.res h2{margin:0 0 5px;font-size:20px;font-weight:600;line-height:1.28;letter-spacing:-.005em}
article.res h2 a{color:var(--link)}
article.res p{margin:0;color:var(--fg);opacity:.9;font-size:14.5px;line-height:1.55;
  display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden}
.prov{color:var(--muted);font-size:11.5px;margin-top:5px}
.engines{display:flex;gap:5px;margin-top:8px;flex-wrap:wrap;align-items:center}
.e{font-size:10.5px;color:var(--muted);border:1px solid var(--line);border-radius:10px;
  padding:0 6px;line-height:1.6}
.e.agree{color:var(--ok);border-color:color-mix(in srgb,var(--ok) 40%,transparent)}
.flag{font-size:10.5px;border-radius:9px;padding:0 6px;line-height:1.6;
  border:1px solid var(--line);color:var(--muted);white-space:nowrap}
.flag[data-cat="malware"],.flag[data-cat="spam"]{color:var(--danger);
  border-color:color-mix(in srgb,var(--danger) 45%,transparent)}
.flag[data-cat="ads"],.flag[data-cat="suspicious"]{color:var(--warn);
  border-color:color-mix(in srgb,var(--warn) 40%,transparent)}
.dupes{font-size:11.5px;color:var(--muted);margin-top:6px}
.igrid{display:grid;grid-template-columns:repeat(auto-fill,minmax(190px,1fr));
  gap:16px 14px;margin:12px 0 8px}
.ires{margin:0;min-width:0;display:flex;flex-direction:column;gap:6px}
.ithumb{position:relative;display:block;aspect-ratio:4/3;border-radius:10px;
  overflow:hidden;background:var(--chip);border:1px solid var(--line)}
.ithumb img{width:100%;height:100%;object-fit:cover;display:block;
  transition:transform .16s ease}
.ithumb:hover img{transform:scale(1.02)}
.idim{position:absolute;right:6px;bottom:6px;padding:1px 6px;border-radius:5px;
  background:rgba(15,17,21,.72);color:#f3f5f8;font-size:10.5px;line-height:1.45;
  font-variant-numeric:tabular-nums;pointer-events:none}
.icap{min-width:0;display:flex;flex-direction:column;gap:2px}
.ititle{font-size:13px;font-weight:500;line-height:1.35;color:var(--fg);
  white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.ititle:hover{color:var(--link)}
.imeta{display:flex;align-items:center;gap:6px;font-size:11.5px;color:var(--muted);min-width:0}
.imeta .dom{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0}
.iagree{color:var(--ok);font-weight:600;font-size:11px;flex:0 0 auto}
.ifull{margin-left:auto;flex:0 0 auto;color:var(--muted);font-size:11px;
  padding:1px 6px;border:1px solid var(--line);border-radius:6px;text-decoration:none}
.ifull:hover{color:var(--fg);border-color:var(--accent);text-decoration:none}
.pages{display:flex;gap:10px;justify-content:space-between;align-items:center;
  margin:26px 0 12px;font-size:14px}
.pages a,.pages span{padding:8px 14px;border-radius:8px;border:1px solid var(--line)}
.pages .cur{background:var(--chip);font-weight:600;border-color:transparent}
.pages .nums{display:flex;gap:6px;flex:1;justify-content:center}
.pages .pos{display:none;flex:1;text-align:center;color:var(--muted)}
.pages .side.gap{visibility:hidden}
@media (max-width:480px){
  .pages .nums{display:none}
  .pages .pos{display:block}
  .pages a.side,.pages span.side{min-height:44px;min-width:44px}
}
.pages .side{display:inline-flex;align-items:center;min-height:40px;min-width:40px;
  justify-content:center}
.errbox{border:1px solid var(--line);border-radius:8px;padding:9px 12px;margin:14px 0;
  font-size:12.5px;color:var(--muted)}
.errbox b{color:var(--danger);font-weight:600}
.none{padding:40px 0;color:var(--muted)}
footer{border-top:1px solid var(--line);margin-top:34px;padding:16px 0 40px;
  color:var(--muted);font-size:12.5px;display:flex;gap:16px;flex-wrap:wrap}
footer a{color:var(--muted)}

/* ---------------- phone layout ---------------- */
@media (max-width: 640px){
  .wrap{padding:0 14px}
  /* header: brand + links on row 1, full-width search on row 2. The desktop
     single row is 637px wide at a 390px viewport, which pushed the nav links
     off-screen entirely. */
  header.top{padding:10px 0 12px}
  header.top.has-tabs{padding-bottom:0}
  header.top .inner{flex-wrap:wrap;gap:8px 12px;align-items:center}
  .tabs{margin-top:8px;gap:22px}
  .tabs a{padding:6px 2px 9px;min-height:34px;display:inline-flex;align-items:center}
  header.top .brand{order:1;font-size:18px}
  header.top .nav{order:2;margin-left:auto;gap:18px;font-size:13px}
  header.top .nav a{padding:6px 0}
  header.top form.search{order:3;flex:1 1 100%;width:100%}
  form.search input[type=search]{flex:1 1 100%;min-width:0;font-size:16px;
    padding:11px 44px 11px 16px;border-radius:22px}
  header.top form.search button{width:38px;height:38px}
  .status{margin:10px 0 0;font-size:12px;gap:8px;flex-wrap:nowrap}
  .diag summary{font-size:12px;gap:5px}
  /* the word costs the count its space on a phone; the + still opens the panel */
  .diag .dtxt{display:none}
  /* compact dropdown bar wraps cleanly on phones; open menus span full width so
     they never clip past a 320-390px viewport edge */
  .filters{gap:7px;margin:6px 0 12px;padding-bottom:10px}
  .fdd{position:static}
  .fdd summary{min-height:34px;padding:5px 11px;font-size:13px}
  .qa-btn{margin-left:0;min-height:34px;padding:5px 11px;font-size:13px}
  .fdd-menu{left:0;right:0;min-width:0;max-width:none;top:calc(100% - 2px)}
  .fdd-menu a,.fdd-check{min-height:38px}
  article.res{padding:15px 0 16px}
  article.res h2{font-size:18px;line-height:1.3}
  article.res p{font-size:14px;
    overflow:hidden}
  .src{font-size:12px}
  .e{font-size:10px}
  .igrid{grid-template-columns:repeat(2,minmax(0,1fr));gap:14px 10px}
  .ithumb{border-radius:8px}
  .ititle{font-size:12.5px}
  .ifull{padding:2px 7px;min-height:24px;display:inline-flex;align-items:center}
  .pages{gap:8px;margin:22px 0 8px}
  .pages a,.pages span{min-width:40px;min-height:40px;display:inline-flex;
    align-items:center;justify-content:center;padding:0 10px}
  .prefs{margin:20px auto 40px}
  .prefs label{padding:9px 0;gap:10px}
  .prefs select{font-size:16px}          /* iOS zooms any focused control under 16px */
  .prefs button{width:100%;padding:14px 18px;font-size:15px;border-radius:10px}
  .prefs .sub{font-size:11.5px}
  footer{padding:14px 0 32px;gap:12px}
}
@media (prefers-reduced-motion: no-preference){
  .strip{scroll-behavior:smooth}
}

.prefs{max-width:560px;margin:26px auto 60px}
.prefs h1{font-size:20px;margin:0 0 18px}
.prefs fieldset{border:1px solid var(--line);border-radius:10px;padding:14px 16px;margin:0 0 16px}
.prefs legend{padding:0 6px;font-size:13px;color:var(--muted)}
.prefs label{display:flex;gap:9px;align-items:center;padding:5px 0;font-size:14px}
.prefs .sub{font-size:12px;color:var(--muted);margin-left:auto}
.prefs button{background:var(--accent);color:var(--accent-fg);border:0;border-radius:8px;
  padding:10px 18px;font-weight:600;cursor:pointer}
.kbd{font-size:11px;color:var(--muted);border:1px solid var(--line);border-radius:4px;
  padding:0 5px;margin-left:8px}
"""


def _fmt_date(raw: str | None) -> str:
    """Format engine dates without mangling the ones we cannot parse.

    Brave sends human strings ("August 18, 2025") while Exa and Valyu send ISO
    timestamps. Slicing unknown formats truncated the year, so unparsed values are
    returned whole.
    """
    if not raw:
        return ""
    text = str(raw).strip()
    for fmt in ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S",
                "%Y-%m-%d", "%B %d, %Y", "%b %d, %Y", "%d %b %Y"):
        try:
            return datetime.strptime(text, fmt).strftime("%d %b %Y")
        except ValueError:
            continue
    return text


AUTOSUGGEST_JS = r"""
(() => {
  for (const form of document.querySelectorAll('form.search')) {
    const input = form.querySelector('input[type="search"]');
    const liveEnabled = form.dataset.suggest === '1';
    if (!input) continue;
    let popup = form.querySelector('.suggestions');
    const ensurePopup = () => {
      if (popup) return popup;
      const sb = form.querySelector('.sb');
      if (!sb) return null;
      popup = document.createElement('div');
      popup.id = 'query-suggestions';
      popup.className = 'suggestions';
      popup.setAttribute('role', 'listbox');
      popup.setAttribute('aria-label', 'Search suggestions');
      popup.hidden = true;
      if (!input.getAttribute('role')) {
        input.setAttribute('role', 'combobox');
        input.setAttribute('aria-autocomplete', 'list');
        input.setAttribute('aria-controls', popup.id);
      }
      sb.append(popup);
      return popup;
    };
    const parseBangQuery = (raw) => {
      const q = raw.trim();
      if (q.startsWith('!') && !q.includes(' ')) return {prefix: '', bang: q};
      const m = raw.match(/^(.*\s)(![a-z0-9._-]*)$/i);
      if (m) return {prefix: m[1], bang: m[2]};
      return null;
    };
    // items: {value: string, submit: boolean, bang?: {trigger, name, domain, custom}}
    let values = [], active = -1, typed = input.value, timer = 0, ticket = 0, controller = null;

    const cancel = () => {
      clearTimeout(timer);
      ticket++;
      if (controller) controller.abort();
      controller = null;
    };
    const close = () => {
      if (popup) popup.hidden = true;
      input.setAttribute('aria-expanded', 'false');
      input.removeAttribute('aria-activedescendant');
      active = -1;
    };
    const show = () => {
      const box = ensurePopup();
      if (!box) return;
      const bounds = input.getBoundingClientRect();
      const available = window.innerHeight - bounds.bottom - 23;
      box.style.maxHeight = `${Math.max(96, Math.min(360, available))}px`;
      box.hidden = false;
      input.setAttribute('aria-expanded', 'true');
    };
    const setActive = (index) => {
      if (!values.length || !popup) return;
      active = (index + values.length) % values.length;
      const options = popup.querySelectorAll('[role="option"]');
      options.forEach((option, i) => {
        const selected = i === active;
        option.classList.toggle('active', selected);
        option.setAttribute('aria-selected', String(selected));
      });
      const current = options[active];
      input.setAttribute('aria-activedescendant', current.id);
      input.value = values[active].value;
      current.scrollIntoView({block: 'nearest'});
    };
    const choose = (index) => {
      if (index < 0 || index >= values.length) return;
      const item = values[index];
      input.value = item.value;
      typed = input.value;
      cancel();
      close();
      if (item.submit) {
        form.requestSubmit();
      } else {
        input.focus();
        input.setSelectionRange(input.value.length, input.value.length);
      }
    };
    const render = (items) => {
      values = items.slice(0, 8);
      const box = ensurePopup();
      if (!box) return;
      box.replaceChildren();
      values.forEach((item, i) => {
        const option = document.createElement('div');
        option.id = `query-suggestion-${i}`;
        option.className = 'suggestion';
        option.setAttribute('role', 'option');
        option.setAttribute('aria-selected', 'false');
        if (item.bang) {
          const trig = document.createElement('span');
          trig.className = 'btrig';
          trig.textContent = '!' + item.bang.trigger;
          const name = document.createElement('span');
          name.className = 'bname';
          name.textContent = item.bang.name || item.bang.trigger;
          option.append(trig, name);
          if (item.bang.custom) {
            const tag = document.createElement('span');
            tag.className = 'btag';
            tag.textContent = 'custom';
            option.append(tag);
          }
          if (item.bang.domain) {
            const dom = document.createElement('span');
            dom.className = 'bdom';
            dom.textContent = item.bang.domain;
            option.append(dom);
          }
        } else {
          option.textContent = item.value;
        }
        option.addEventListener('pointerdown', event => event.preventDefault());
        option.addEventListener('click', () => choose(i));
        box.append(option);
      });
      if (values.length) show(); else close();
    };
    const load = (activate = 0) => {
      const raw = input.value;
      const query = raw.trim();
      const bangMatch = parseBangQuery(raw);
      const isBang = !!bangMatch;
      if (!isBang && (!liveEnabled || query.length < 2)) return;
      cancel();
      const mine = ticket;
      controller = new AbortController();
      const url = isBang
        ? '/api/bangs?q=' + encodeURIComponent(bangMatch.bang)
        : '/api/suggest?q=' + encodeURIComponent(query);
      fetch(url, {
        headers: {'Accept': 'application/json'},
        signal: controller.signal,
      }).then(response => {
        if (!response.ok || !(response.headers.get('content-type') || '').includes('application/json')) {
          throw new Error('suggestions unavailable');
        }
        return response.json();
      }).then(data => {
        if (mine !== ticket || document.activeElement !== input || input.value.trim() !== query) return;
        if (isBang) {
          const rows = (Array.isArray(data.bangs) ? data.bangs : []).map(b => ({
            value: bangMatch.prefix + '!' + b.trigger + (bangMatch.prefix ? '' : ' '),
            submit: !!bangMatch.prefix,
            bang: b,
          }));
          render(rows);
        } else {
          const rows = (Array.isArray(data.suggestions) ? data.suggestions : [])
            .filter(item => typeof item === 'string')
            .map(s => ({value: s, submit: true}));
          render(rows);
        }
        if (activate && values.length) setActive(activate > 0 ? 0 : values.length - 1);
      }).catch(error => {
        if (error.name === 'AbortError' || mine !== ticket) return;
        values = [];
        close();
      });
    };

    input.addEventListener('input', () => {
      typed = input.value;
      values = [];
      close();
      cancel();
      const query = input.value.trim();
      if (parseBangQuery(input.value)) {
        timer = setTimeout(() => load(), 80);
        return;
      }
      if (!liveEnabled || query.length < 2 || query.startsWith('!')) return;
      timer = setTimeout(() => load(), 220);
    });
    input.addEventListener('keydown', event => {
      if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
        const query = input.value.trim();
        const isBang = !!parseBangQuery(input.value);
        if (!isBang && !liveEnabled) return;
        event.preventDefault();
        const down = event.key === 'ArrowDown';
        if (!values.length) {
          typed = input.value;
          if (isBang || query.length >= 2) load(down ? 1 : -1);
        } else {
          if (popup && popup.hidden) show();
          setActive(active < 0 ? (down ? 0 : values.length - 1) : active + (down ? 1 : -1));
        }
      } else if (event.key === 'Enter' && popup && !popup.hidden && active >= 0) {
        event.preventDefault();
        choose(active);
      } else if (event.key === 'Escape' && popup && !popup.hidden) {
        event.preventDefault();
        event.stopPropagation();
        input.value = typed;
        values = [];
        cancel();
        close();
      } else if (event.key === 'Tab') {
        values = [];
        cancel();
        close();
      }
    });
    form.addEventListener('submit', () => { cancel(); close(); });
    form.addEventListener('focusout', event => {
      if (!form.contains(event.relatedTarget)) { values = []; cancel(); close(); }
    });
    document.addEventListener('pointerdown', event => {
      if (!form.contains(event.target)) { values = []; cancel(); close(); }
    });
  }
})();
"""


def layout(title: str, body: str, theme: str = "", impression_id: str = "") -> str:
    theme_attr = f' data-theme="{escape(theme)}"' if theme in ("light", "dark") else ""
    return f"""<!doctype html>
<html lang="en"{theme_attr}><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{escape(title)}</title>
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="search" type="application/opensearchdescription+xml" title="trivet"
      href="/opensearch.xml">
<style>{CSS}</style></head>
<body data-imp="{escape(impression_id)}">{body}
<script>{AUTOSUGGEST_JS}</script>
<script>
// click beacon: send before navigation so the click is attributed to this
// impression and position; capture phase runs before the anchor navigates
const sendClick = (el) => {{
  const imp = document.body.dataset.imp;
  if(!imp || !el || !el.dataset.pos) return;
  const payload = JSON.stringify({{impression_id: imp, position: +el.dataset.pos, url: el.href}});
  if (navigator.sendBeacon) {{
    navigator.sendBeacon('/api/click', new Blob([payload], {{type: 'application/json'}}));
  }} else {{
    fetch('/api/click', {{method:'POST', headers:{{'Content-Type':'application/json'}}, body:payload, keepalive:true}});
  }}
}};
const resultLink = (e) => (e.target.closest && e.target.closest('article.res h2 a'));
document.addEventListener('click', e => sendClick(resultLink(e)), true);
document.addEventListener('auxclick', e => sendClick(resultLink(e)), true);
addEventListener('keydown',e=>{{
  if(document.querySelector('dialog[open]')) return;
  const active=document.activeElement;
  const tag=(active&&active.tagName)||'';
  const typing=tag==='INPUT'||tag==='TEXTAREA'||tag==='SELECT'||(active&&active.isContentEditable);
  const interactive=tag==='A'||tag==='BUTTON'||tag==='SUMMARY'||(active&&active.getAttribute&&active.getAttribute('role')==='button');
  if(e.key==='/'&&!typing){{
    const i=document.querySelector('input[type=search]'); if(i){{e.preventDefault();i.focus();i.select();}}
  }}
  if(e.key==='Escape'){{
    const i=document.querySelector('input[type=search]'); if(i) i.blur();
    document.querySelectorAll('details.dact[open],details.fdd[open]').forEach(d=>d.open=false);
  }}
  if(typing||e.metaKey||e.ctrlKey||e.altKey) return;
  if(e.key==='j'||e.key==='k'){{
    const cards=[...document.querySelectorAll('article.res')];
    if(!cards.length) return;
    e.preventDefault();
    let idx=cards.findIndex(c=>c.classList.contains('kb-cur'));
    if(idx>=0) cards[idx].classList.remove('kb-cur');
    idx=e.key==='j'?(idx+1)%cards.length:(idx<=0?cards.length-1:idx-1);
    cards[idx].classList.add('kb-cur');
    const link=cards[idx].querySelector('h2 a');
    if(link) link.focus({{preventScroll:true}});
    cards[idx].scrollIntoView({{block:'nearest',behavior:'smooth'}});
  }} else if(e.key==='Enter'||e.key==='o'){{
    const cur=document.querySelector('article.res.kb-cur h2 a');
    if(!cur) return;
    if(e.key==='Enter'&&interactive&&active!==cur) return;
    if(e.key==='o'&&interactive&&active!==cur) return;
    e.preventDefault();
    if(e.key==='o'){{ sendClick(cur); window.open(cur.href,'_blank','noopener'); }}
    else {{ cur.click(); }}
  }} else if(e.key==='1'||e.key==='2'||e.key==='3'){{
    const tabs=document.querySelectorAll('.tabs a');
    const t=tabs[Number(e.key)-1];
    if(t){{ e.preventDefault(); window.location.href=t.href; }}
  }}
}});
// Progressive inline lightbox for image search thumbnails
(() => {{
  const dlg=document.getElementById('ipreview');
  if(!dlg||!dlg.showModal) return;
  const img=dlg.querySelector('.ipimg'), title=dlg.querySelector('.iptitle'),
        meta=dlg.querySelector('.ipmeta'), pageA=dlg.querySelector('.ippage'),
        fullA=dlg.querySelector('.ipfull');
  document.addEventListener('click',e=>{{
    const a=e.target.closest&&e.target.closest('a.ithumb[data-preview-src]');
    if(!a||e.metaKey||e.ctrlKey||e.shiftKey||e.altKey||e.button!==0) return;
    e.preventDefault();
    img.src=a.dataset.previewSrc; img.alt=a.dataset.title||'';
    title.textContent=a.dataset.title||'';
    meta.textContent=[a.dataset.domain,a.dataset.dim].filter(Boolean).join(' · ');
    pageA.href=a.dataset.pageUrl||a.href;
    fullA.href=a.dataset.fullUrl||a.href;
    dlg.showModal();
  }});
  dlg.addEventListener('click',e=>{{if(e.target===dlg) dlg.close();}});
  const closeBtn=dlg.querySelector('.ipclose');
  if(closeBtn) closeBtn.addEventListener('click',()=>dlg.close());
}})();
document.addEventListener('click',e=>{{
  const cur=e.target.closest&&e.target.closest('details.dact,details.fdd');
  document.querySelectorAll('details.dact[open],details.fdd[open]').forEach(d=>{{if(d!==cur) d.open=false;}});
}});
// Progressive quick answers: non-blocking load for ? queries and on-demand button
(() => {{
  const slot = document.getElementById('qa-slot');
  if (!slot) return;
  const loadAnswer = (url, fallbackHref, label) => {{
    if (!url) return;
    slot.innerHTML =
      '<aside class="quick qpending" aria-live="polite">' +
      '<div class="qhead"><h2>Quick answer</h2>' +
      (label ? '<span class="qsep" aria-hidden="true">·</span><span class="qengine"></span>' : '') +
      '<span class="qmeta">generating…</span></div>' +
      '<p class="qload"><span class="qdot" aria-hidden="true"></span>Fetching cited answer…</p></aside>';
    if (label) {{ const el = slot.querySelector('.qengine'); if (el) el.textContent = label; }}
    fetch(url, {{headers: {{'Accept': 'application/json'}}}})
      .then(r => r.json().then(d => ({{ok: r.ok, d}})))
      .then(({{ok, d}}) => {{
        if (d && typeof d.html === 'string' && d.html) {{
          slot.innerHTML = d.html;
        }} else {{
          throw new Error((d && d.error) || (ok ? 'empty answer' : 'request failed'));
        }}
      }})
      .catch(() => {{
        slot.innerHTML =
          '<aside class="quick"><div class="qhead"><h2>Quick answer</h2></div>' +
          '<p class="qerror">Could not load quick answer. ' +
          (fallbackHref ? '<a href="' + fallbackHref.replace(/"/g, '&quot;') + '">Try again →</a>' : '') +
          '</p></aside>';
      }});
  }};
  const pending = slot.querySelector('.qpending[data-answer-url]');
  if (pending) {{
    loadAnswer(pending.dataset.answerUrl, pending.dataset.fallbackUrl || '', pending.dataset.engineLabel || '');
  }}
  document.addEventListener('click', e => {{
    const btn = e.target.closest && e.target.closest('a.qa-btn[data-answer-url]');
    if (!btn || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
    e.preventDefault();
    btn.hidden = true;
    loadAnswer(btn.dataset.answerUrl, btn.href, btn.dataset.engineLabel || '');
  }});
}})();
</script></body></html>"""


# One hue per engine so the same name is always the same colour, in every theme.
ENGINE_HUES = {
    "keenable": 212, "exa": 268, "brave": 24, "tavily": 158,
    "serper": 44, "linkup": 190, "firecrawl": 12, "valyu": 296,
    "parallel": 232, "perplexity": 176,
}


def _engine_pill(spec: Spec) -> str:
    hue = ENGINE_HUES.get(spec.name, 215)
    return (f'<span class="pill" style="--h:{hue}" title="{escape(spec.blurb)}">'
            f'{escape(spec.label)}</span>')


def _search_form(q: str, mode: str = "web", suggest: bool = False,
                 capsule: str = "") -> str:
    # The submit stays a real button so Enter and keyboard users work with JS off;
    # autocomplete only enhances that form when both the preference and Serper exist.
    tab_input = (f'<input type="hidden" name="tab" value="{escape(mode)}">'
                 if mode in ("images", "news") else "")
    cap_input = (f'<input type="hidden" name="capsule" value="{escape(capsule)}">'
                 if mode == "web" and capsule else "")
    combo_attrs = (' role="combobox" aria-autocomplete="list" aria-expanded="false"'
                   ' aria-controls="query-suggestions"' if suggest else "")
    popup = ('<div id="query-suggestions" class="suggestions" role="listbox"'
             ' aria-label="Search suggestions" hidden></div>' if suggest else "")
    enabled = ' data-suggest="1"' if suggest else ""
    return f"""<form class="search" action="/search" method="get" role="search"{enabled}>{tab_input}{cap_input}
  <div class="sb">
    <input type="search" name="q" value="{escape(q)}" placeholder="Search, or !bang a site"
           autocomplete="off" spellcheck="false" aria-label="Search query"{combo_attrs}>
    <button type="submit" aria-label="Search">
      <svg class="btn-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="6.5"
        fill="none" stroke="currentColor" stroke-width="2.2"/><line x1="16" y1="16" x2="21" y2="21"
        stroke="currentColor" stroke-width="2.4" stroke-linecap="round"/></svg>
    </button>
    {popup}
  </div>
</form>"""


def _tabs(q: str, time_range: str, ss: str, mode: str = "web") -> str:
    """Primary Web / Images mode switcher.

    Switching tabs intentionally drops per-tab `engines` and `per` overrides so
    moving from Images back to Web restores the user's full web engine set.
    """
    def href(target: str) -> str:
        params: dict[str, str] = {"q": q}
        if target in ("images", "news"):
            params["tab"] = target
        if time_range and time_range != "any":
            params["time"] = time_range
        if ss and ss != "moderate":
            params["ss"] = ss
        return "/search?" + urlencode(params)

    def link(key: str, label: str) -> str:
        cur = ' class="on" aria-current="page"' if mode == key else ""
        return f'<a{cur} href="{escape(href(key))}">{label}</a>'

    return (f'<nav class="tabs" aria-label="Search type">'
            f'{link("web", "Web")}{link("images", "Images")}{link("news", "News")}'
            f'</nav>')


def home(enabled: list[Spec], configured: list[Spec], theme: str = "",
         suggest: bool = False) -> str:
    off = len(configured) - len(enabled)
    pills = " ".join(_engine_pill(s) for s in enabled)
    more = (f'<a class="more" href="/preferences" title="{off} more available"'
            f' aria-label="{off} more engines available">+</a>' if off > 0 else "")
    engines_block = (f'<span class="pills">{pills}</span>{more}' if enabled else
                     '<a href="/settings/keys">No engines yet. Add an API key</a>')
    body = f"""<div class="wrap"><div class="home">
  <a class="brand" href="/"><svg class="mk" viewBox="0 0 512 512" aria-hidden="true"><path d="M96 112H416L384 160H128Z"/><path d="M128 160H176L164 400H120Z"/><path d="M232 160H280L276 400H236Z"/><path d="M336 160H384L392 400H348Z"/></svg>trivet</a>
  <div class="tag">A search engine over agentic indexes.</div>
  {_search_form("", suggest=suggest)}
  <div class="engines">{engines_block}</div>
  <footer style="justify-content:center;border:0;margin-top:26px">
    <a href="/preferences">Preferences</a><a href="/settings/capsules">Capsules</a>
    <a href="/settings/domains">Domains</a><a href="/settings/bangs">Bangs</a>
    <a href="/stats">Engine stats</a><a href="/about">About</a>
  </footer>
</div></div>"""
    return layout("trivet", body, theme)


IMAGE_SIZE_LABELS = (
    ("", "All sizes"),
    ("large", "Large (≥1000px)"),
    ("wide", "Wide"),
    ("portrait", "Portrait"),
    ("square", "Square"),
)
_HL_STOP = {
    "a", "an", "the", "of", "for", "to", "in", "on", "and", "or", "is", "are",
    "was", "were", "be", "with", "how", "what", "why", "when", "vs", "it",
    "this", "that", "from", "by", "at", "as", "into", "about",
}


def _nav(auth_enabled: bool = False, *, skip: str = "") -> str:
    links: list[str] = []
    if skip != "preferences":
        links.append('<a href="/preferences">Preferences</a>')
    if skip != "stats":
        links.append('<a href="/stats">Stats</a>')
    if skip != "about":
        links.append('<a href="/about">About</a>')
    if auth_enabled:
        links.append('<a href="/logout">Log out</a>')
    return f'<div class="nav">{"".join(links)}</div>'


def _settings_tabs(active: str) -> str:
    items = (
        ("preferences", "/preferences", "Preferences"),
        ("keys", "/settings/keys", "API keys"),
        ("capsules", "/settings/capsules", "Capsules"),
        ("domains", "/settings/domains", "Domains"),
        ("bangs", "/settings/bangs", "Bangs"),
    )
    bits = [
        f'<span class="cur">{label}</span>' if key == active else f'<a href="{href}">{label}</a>'
        for key, href, label in items
    ]
    return f'<nav class="stabs" aria-label="Settings sections">{"".join(bits)}</nav>'


def _highlight_snippet(snippet: str, query: str) -> str:
    """Server-side query-term bolding on raw text, escaping every chunk safely."""
    if not snippet:
        return ""
    cleaned_q = re.sub(
        r'(?:^|\s)-"[^"\n]+"|(?:^|\s)-[a-zA-Z0-9][a-zA-Z0-9._+#-]*',
        " ",
        query or "",
    )
    raw_terms = re.findall(r"[a-zA-Z0-9][a-zA-Z0-9+#._-]{1,40}", cleaned_q)
    terms: list[str] = []
    seen: set[str] = set()
    for t in raw_terms:
        low = t.lower()
        if low.startswith(("site:", "-site:", "after:", "before:")) or ":" in low:
            continue
        if len(low) < 2 or low in _HL_STOP or low in seen:
            continue
        seen.add(low)
        terms.append(t)
        if len(terms) >= 8:
            break
    if not terms:
        return escape(snippet)
    # Longest terms first so compound tokens match before substrings.
    pat = re.compile(
        r"(?i)(?<![a-zA-Z0-9])(" + "|".join(re.escape(t) for t in sorted(terms, key=len, reverse=True)) + r")(?![a-zA-Z0-9])"
    )
    out: list[str] = []
    pos = 0
    for m in pat.finditer(snippet):
        out.append(escape(snippet[pos:m.start()]))
        out.append(f'<mark class="hl">{escape(m.group(0))}</mark>')
        pos = m.end()
    out.append(escape(snippet[pos:]))
    return "".join(out)


def _filters(q: str, engines_on: set[str], all_engines: list[Spec],
             time_range: str, ss: str, per: int, mode: str = "web",
             capsule=None, all_capsules: list | None = None,
             extra_html: str = "", img_size: str = "",
             web_override: bool = False) -> str:
    cap_slug = getattr(capsule, "slug", "") if capsule else ""
    time_map = dict(TIME_LABELS)

    def base(**over):
        params: dict[str, object] = {
            "q": q,
            "tab": mode if mode in ("images", "news") else "",
            "capsule": cap_slug if mode == "web" else "",
            "size": img_size if mode == "images" else "",
            "engines": ",".join(sorted(engines_on)),
            "time": time_range,
            "ss": ss,
            "per": per,
            "web": 1 if web_override else "",
        }
        params.update(over)
        return "/search?" + urlencode({k: v for k, v in params.items() if v})

    dropdowns: list[str] = []

    # 1. Capsule dropdown (Web mode)
    if mode == "web" and all_capsules:
        cap_label = capsule.name if capsule else "All web"
        cap_active = " is-active" if capsule else ""
        reset_time = ("any" if (capsule and capsule.time_range and time_range == capsule.time_range)
                      else time_range)
        cap_items = [
            f'<a class="{"on" if not cap_slug else ""}" href="{escape(base(capsule="", time=reset_time))}">'
            f'<span>All web</span><span>{"✓" if not cap_slug else ""}</span></a>'
        ]
        for c in all_capsules:
            on = cap_slug == c.slug
            over_time = "" if (c.time_range and not on) else time_range
            cap_items.append(
                f'<a class="{"on" if on else ""}" href="{escape(base(capsule=c.slug, time=over_time))}" '
                f'title="{escape(c.description or c.name)}">'
                f'<span>{escape(c.name)}</span><span>{"✓" if on else ""}</span></a>'
            )
        cap_items.append('<div class="fsep"></div>')
        cap_items.append('<a class="fmanage" href="/settings/capsules">Manage capsules →</a>')
        dropdowns.append(
            f'<details class="fdd{cap_active}">'
            f'<summary aria-label="Capsule filter: {escape(cap_label)}">'
            f'<span class="fdd-lbl">Capsule</span>'
            f'<span class="fdd-val">{escape(cap_label)}</span>'
            f'<span class="fdd-chev" aria-hidden="true">▾</span></summary>'
            f'<div class="fdd-menu">{"".join(cap_items)}</div></details>'
        )

    # 2. Time dropdown
    time_label = time_map.get(time_range, "Any time")
    time_active = " is-active" if time_range and time_range != "any" else ""
    time_items = [
        f'<a class="{"on" if time_range == key else ""}" href="{escape(base(time=key))}">'
        f'<span>{escape(label)}</span><span>{"✓" if time_range == key else ""}</span></a>'
        for key, label in TIME_LABELS
    ]
    dropdowns.append(
        f'<details class="fdd{time_active}">'
        f'<summary aria-label="Time filter: {escape(time_label)}">'
        f'<span class="fdd-lbl">Time</span>'
        f'<span class="fdd-val">{escape(time_label)}</span>'
        f'<span class="fdd-chev" aria-hidden="true">▾</span></summary>'
        f'<div class="fdd-menu">{"".join(time_items)}</div></details>'
    )

    # 2b. Image size/aspect dropdown (Images mode)
    if mode == "images":
        size_map = dict(IMAGE_SIZE_LABELS)
        size_label = size_map.get(img_size, "All sizes")
        size_active = " is-active" if img_size else ""
        size_items = [
            f'<a class="{"on" if img_size == key else ""}" href="{escape(base(size=key))}">'
            f'<span>{escape(lbl)}</span><span>{"✓" if img_size == key else ""}</span></a>'
            for key, lbl in IMAGE_SIZE_LABELS
        ]
        dropdowns.append(
            f'<details class="fdd{size_active}">'
            f'<summary aria-label="Image size filter: {escape(size_label)}">'
            f'<span class="fdd-lbl">Size</span>'
            f'<span class="fdd-val">{escape(size_label)}</span>'
            f'<span class="fdd-chev" aria-hidden="true">▾</span></summary>'
            f'<div class="fdd-menu">{"".join(size_items)}</div></details>'
        )

    # 3. Engines dropdown (multi-select form so several engines can be toggled in one search)
    active_specs = [s for s in all_engines if s.name in engines_on]
    if not active_specs:
        eng_summary = "None"
    elif len(active_specs) == len(all_engines):
        eng_summary = f"All ({len(active_specs)})"
    elif len(active_specs) <= 2:
        eng_summary = ", ".join(s.label for s in active_specs)
    else:
        eng_summary = f"{len(active_specs)} of {len(all_engines)}"

    hidden_fields: list[str] = [f'<input type="hidden" name="q" value="{escape(q)}">']
    if mode in ("images", "news"):
        hidden_fields.append(f'<input type="hidden" name="tab" value="{escape(mode)}">')
    if mode == "web" and cap_slug:
        hidden_fields.append(f'<input type="hidden" name="capsule" value="{escape(cap_slug)}">')
    if mode == "images" and img_size:
        hidden_fields.append(f'<input type="hidden" name="size" value="{escape(img_size)}">')
    if time_range and time_range != "any":
        hidden_fields.append(f'<input type="hidden" name="time" value="{escape(time_range)}">')
    if ss and ss != "moderate":
        hidden_fields.append(f'<input type="hidden" name="ss" value="{escape(ss)}">')
    if per:
        hidden_fields.append(f'<input type="hidden" name="per" value="{per}">')
    if web_override:
        hidden_fields.append('<input type="hidden" name="web" value="1">')

    checks = []
    for spec in all_engines:
        checked = " checked" if spec.name in engines_on else ""
        tier_note = "deep" if spec.tier == "deep" else ""
        checks.append(
            f'<label class="fdd-check" title="{escape(spec.blurb)}">'
            f'<input type="checkbox" name="engines" value="{escape(spec.name)}"{checked}>'
            f'<span>{escape(spec.label)}</span>'
            f'{f"<span class=fsub>{tier_note}</span>" if tier_note else ""}'
            f'</label>'
        )
    all_names = ",".join(sorted(s.name for s in all_engines))
    rec_names = ",".join(sorted(s.name for s in all_engines if s.name in RECOMMENDED))
    reset_link = (
        f'<a href="{escape(base(engines=rec_names))}">Recommended</a>'
        if (mode == "web" and rec_names) else
        f'<a href="{escape(base(engines=all_names))}">Select all</a>'
    )
    dropdowns.append(
        f'<details class="fdd">'
        f'<summary aria-label="Engines filter: {escape(eng_summary)}">'
        f'<span class="fdd-lbl">Engines</span>'
        f'<span class="fdd-val">{escape(eng_summary)}</span>'
        f'<span class="fdd-chev" aria-hidden="true">▾</span></summary>'
        f'<div class="fdd-menu">'
        f'<form class="fdd-form" method="get" action="/search">'
        f'{"".join(hidden_fields)}{"".join(checks)}'
        f'<div class="fdd-foot">{reset_link}<button type="submit">Apply</button></div>'
        f'</form></div></details>'
    )

    return f'<div class="filters">{"".join(dropdowns)}{extra_html}</div>'


FLAG_LABELS = {"malware": "malware / phishing", "spam": "spam",
               "ads": "ad domain", "suspicious": "suspicious"}
USER_RULE_LABELS = {"pin": "pinned", "raise": "raised", "lower": "lowered"}


def _flag(rep) -> str:
    """A visible warning on the result. A blocklist hit is evidence about the host,
    not a verdict on the page, so it is labelled and explained rather than removed."""
    if rep is None or not getattr(rep, "flagged", False):
        return ""
    label = FLAG_LABELS.get(rep.category, rep.category)
    detail = rep.detail or rep.source or ""
    return (f'<span class="flag" data-cat="{escape(rep.category)}" '
            f'title="{escape("Flagged as " + label + (" by " + detail if detail else ""))}">'
            f'{escape(label)}</span>')


def _user_rule_badge(action: str) -> str:
    label = USER_RULE_LABELS.get(action, "")
    if not label:
        return ""
    return (f'<span class="urule" data-act="{escape(action)}" '
            f'title="Personal domain rule: {escape(label)}">{escape(label)}</span>')


def _domain_menu(domain: str, user_rule: str = "", csrf: str = "",
                 next_url: str = "", more_site_url: str = "",
                 page_url: str = "") -> str:
    if not domain:
        return ""
    parts: list[str] = [f'<div class="dmenu-head">{escape(domain)}</div>']
    if csrf:
        def _btn(act: str, label: str, extra_cls: str = "") -> str:
            cls_bits = []
            if user_rule == act:
                cls_bits.append("is-on")
            if extra_cls:
                cls_bits.append(extra_cls)
            cls = f' class="{" ".join(cls_bits)}"' if cls_bits else ""
            mark = "✓" if user_rule == act else ""
            return (f'<button type="submit" name="action" value="{act}"{cls}>'
                    f'<span>{label}</span><span>{mark}</span></button>')

        reset_btn = (
            '<button type="submit" name="action" value="clear"><span>Reset rule</span><span></span></button>'
            if user_rule else ""
        )
        parts.append(
            f'<form method="post" action="/domains/action">'
            f'<input type="hidden" name="csrf" value="{escape(csrf)}">'
            f'<input type="hidden" name="domain" value="{escape(domain)}">'
            f'<input type="hidden" name="next" value="{escape(next_url or "/settings/domains")}">'
            f'{_btn("pin", "Pin domain")}'
            f'{_btn("raise", "Raise domain")}'
            f'{_btn("lower", "Lower domain")}'
            f'{_btn("block", "Block domain", "danger")}'
            f'{reset_btn}</form>'
        )
    if more_site_url or page_url:
        if csrf:
            parts.append('<div class="dsep"></div>')
    if more_site_url:
        parts.append(
            f'<a href="{escape(more_site_url)}">More from {escape(domain)}</a>'
        )
    if page_url and _safe_href(page_url) != "#":
        wb_href = f"https://web.archive.org/web/*/{page_url}"
        parts.append(
            f'<a href="{escape(wb_href)}" target="_blank" rel="noopener">Wayback Machine ↗</a>'
        )
    parts.append('<a href="/settings/domains">Manage domains →</a>')
    return (f'<details class="dact"><summary aria-label="Domain actions for {escape(domain)}" '
            f'title="Domain options">···</summary>'
            f'<div class="dmenu">{"".join(parts)}</div></details>')


def _result(hit: MergedHit, engines: dict[str, Spec], position: int = 0,
            rep=None, new_tab: bool = False, mode: str = "web",
            user_rule: str = "", csrf: str = "", next_url: str = "",
            more_site_url: str = "", indie_badge: str = "",
            query: str = "") -> str:
    if mode == "news":
        date = escape(fmt_news_age(hit.published)) if hit.published else ""
    else:
        date = f' · {escape(_fmt_date(hit.published))}' if hit.published else ""
    if hit.source_name and hit.source_name.lower() != hit.domain.lower():
        src_lead = (f'<span class="outlet">{escape(hit.source_name)}</span>'
                    f'<span class="dom">{escape(hit.domain)}</span>')
    else:
        src_lead = f'<span class="dom">{escape(hit.domain)}</span>'
    # stable badge order (Spec order), so the same page always renders the same way
    order = {s.name: i for i, s in enumerate(engines.values())}
    names = [engines[e].label for e in sorted(hit.engines, key=lambda n: order.get(n, 99))
             if e in engines]
    provenance = (f'<div class="prov">Found by {escape(" · ".join(names))}</div>'
                  if names else "")
    # Same page, different query string: that is a URL variant, not a reprint, and
    # saying otherwise reads as a broken duplicate to a human.
    dupe = ""
    if len(hit.duplicates) >= 2:
        dupe = f'<div class="dupes">{len(hit.duplicates) + 1} URLs merged</div>'
    indie_html = (
        f'<span class="urule" data-act="raise" title="Verified independent site">{escape(indie_badge)}</span>'
        if indie_badge else ""
    )
    menu = _domain_menu(hit.domain, user_rule=user_rule, csrf=csrf,
                        next_url=next_url, more_site_url=more_site_url,
                        page_url=hit.url)
    snip_html = f'<p>{_highlight_snippet(hit.snippet, query)}</p>' if hit.snippet else ""
    return f"""<article class="res">
  <div class="src">{src_lead}{indie_html}{_user_rule_badge(user_rule)}{_flag(rep)}<span class="date">{date}</span>{menu}</div>
  <h2><a href="{escape(_safe_href(hit.url))}" rel="noopener"{' target="_blank"' if new_tab else ''} data-pos="{position}">{escape(hit.title)}</a></h2>
  {snip_html}
  {provenance}
  {dupe}
</article>"""


def _image_result(hit: MergedHit, engines: dict[str, Spec],
                  rep=None, new_tab: bool = False) -> str:
    src = thumb_proxy.proxy_path(hit.thumb_url or hit.image_url)
    if not src:
        return ""
    order = {s.name: i for i, s in enumerate(engines.values())}
    names = [engines[e].label for e in sorted(hit.engines, key=lambda n: order.get(n, 99))
             if e in engines]
    prov = "Found by " + " · ".join(names) if names else ""
    agree = (f'<span class="iagree" title="{escape(prov)}">{len(names)}×</span>'
             if len(names) > 1 else "")
    dim_txt = f"{hit.width}×{hit.height}" if hit.width and hit.height else ""
    dim = f'<span class="idim">{dim_txt}</span>' if dim_txt else ""
    page_href = _safe_href(hit.url)
    full_href = _safe_href(hit.image_url or hit.url)
    target = ' target="_blank"' if new_tab else ""
    prov_attr = f' title="{escape(prov)}"' if prov else ""
    return f"""<figure class="ires"{prov_attr}>
  <a class="ithumb" href="{escape(page_href)}" rel="noopener"{target}
     data-preview-src="{escape(src)}" data-page-url="{escape(page_href)}"
     data-full-url="{escape(full_href)}" data-title="{escape(hit.title)}"
     data-domain="{escape(hit.domain)}" data-dim="{escape(dim_txt)}">
    <img src="{escape(src)}" alt="{escape(hit.title)}" loading="lazy" decoding="async">
    {dim}
  </a>
  <figcaption class="icap">
    <a class="ititle" href="{escape(page_href)}" rel="noopener"{target}>{escape(hit.title)}</a>
    <div class="imeta">
      <span class="dom">{escape(hit.domain)}</span>{_flag(rep)}{agree}
      <a class="ifull" href="{escape(full_href)}" target="_blank" rel="noopener"
         aria-label="Open full image from {escape(hit.domain)}">Full</a>
    </div>
  </figcaption>
</figure>"""


_ANSWER_TOKEN = re.compile(
    r"\[([^\]\n]{1,300})\]\((https?://[^\s)]+)\)|((?:\[\d{1,2}\])+)|(\*\*[^*\n]{1,300}\*\*)")


def _answer_inline(text: str, citations: list, target: str) -> str:
    """Escape vendor prose while preserving only links, [n] citations and bold."""
    out: list[str] = []
    pos = 0
    for match in _ANSWER_TOKEN.finditer(text):
        out.append(escape(text[pos:match.start()]).replace("\n", "<br>"))
        label, url, number, bold = match.groups()
        if url:
            safe = _safe_href(url)
            out.append(f'<a href="{escape(safe)}" rel="noopener"{target}>{escape(label)}</a>')
        elif number:
            cluster: list[str] = []
            for marker in re.findall(r"\d{1,2}", number):
                index = int(marker) - 1
                if 0 <= index < len(citations) and _safe_href(citations[index].url) != "#":
                    source = citations[index]
                    cluster.append(
                        f'<sup class="qcite"><a href="{escape(_safe_href(source.url))}" '
                        f'rel="noopener"{target} aria-label="Source {marker}: {escape(source.title)}">'
                        f'[{marker}]</a></sup>')
                else:
                    cluster.append(escape(f"[{marker}]"))
            out.append(f'<span class="qcluster">{"".join(cluster)}</span>')
        elif bold:
            out.append(f"<strong>{escape(bold[2:-2])}</strong>")
        pos = match.end()
    out.append(escape(text[pos:]).replace("\n", "<br>"))
    return "".join(out)


def _quick_answer(answer, new_tab: bool = False) -> str:
    if answer is None:
        return ""
    spec = BY_NAME.get(answer.engine)
    label = spec.label if spec else answer.engine
    if answer.cached_age is not None:
        age = "just now" if answer.cached_age < 10 else f"{_human_age(answer.cached_age)} ago"
        timing = f"cached {age}"
        timing_title = "Cached answer age"
    else:
        timing = f"{answer.ms / 1000:.1f}s"
        timing_title = "Answer provider latency"
    target = ' target="_blank"' if new_tab else ""
    head = (f'<div class="qhead"><h2 id="quick-answer-title">Quick answer</h2>'
            f'<span class="qsep" aria-hidden="true">·</span>'
            f'<span class="qengine">{escape(label)}</span>'
            f'<span class="qmeta" title="{timing_title}">{escape(timing)}</span></div>')
    if not answer.ok:
        return (f'<aside class="quick" aria-labelledby="quick-answer-title">{head}'
                f'<p class="qerror">{escape(label)} could not answer '
                f'({escape(answer.error or "unknown error")}). Web results are unaffected.</p></aside>')
    paragraphs = re.split(r"\n\s*\n", answer.text.strip())
    content = "".join(f'<p>{_answer_inline(p, answer.citations, target)}</p>'
                      for p in paragraphs if p.strip())
    sources = ""
    visible_sources = []
    seen_urls = set()
    for citation in answer.citations:
        if _safe_href(citation.url) == "#" or citation.url in seen_urls:
            continue
        seen_urls.add(citation.url)
        visible_sources.append(citation)
    if visible_sources:
        rows = "".join(
            f'<li><a href="{escape(_safe_href(c.url))}" rel="noopener"{target}>'
            f'{escape(c.title)}</a><span class="qdomain">{escape(urlsplit(c.url).netloc)}</span></li>'
            for c in visible_sources)
        sources = (f'<details class="qsources"><summary>{len(visible_sources)} '
                   f'{"source" if len(visible_sources) == 1 else "sources"}</summary>'
                   f'<ol>{rows}</ol></details>')
    return (f'<aside class="quick" aria-labelledby="quick-answer-title">{head}'
            f'<div class="qbody">{content}</div>{sources}</aside>')


_SWATCH_RE = re.compile(r"^#[0-9a-fA-F]{6}$")


def _instant_card(answer, web_url: str = "") -> str:
    if answer is None:
        return ""
    swatch_html = ""
    if getattr(answer, "swatch", "") and _SWATCH_RE.match(answer.swatch):
        swatch_html = (f'<span class="iswatch" style="background:{answer.swatch}" '
                       f'aria-label="Color swatch {answer.swatch}"></span>')
    sub_html = f'<div class="isub">{escape(answer.subline)}</div>' if answer.subline else ""
    rows_html = ""
    if answer.rows:
        pairs = "".join(
            f'<dt>{escape(k)}</dt><dd>{escape(v)}</dd>'
            for k, v in answer.rows
        )
        rows_html = f'<dl class="irows">{pairs}</dl>'
    foot_html = ""
    if web_url:
        foot_html = (
            '<div class="ifoot">'
            '<span>Answered locally · 0 paid API calls</span>'
            f'<a href="{escape(web_url)}">Search web engines anyway →</a>'
            '</div>'
        )
    return (
        f'<aside class="instant" aria-labelledby="instant-title">'
        f'<div class="ihead"><h2 id="instant-title">{escape(answer.label)}</h2>'
        f'<span class="imeta-tag">local · instant</span></div>'
        f'<div class="imain">{swatch_html}<div><div class="ival">{escape(answer.headline)}</div>'
        f'{sub_html}</div></div>'
        f'{rows_html}{foot_html}</aside>'
    )


def _quick_answer_pending(engine: str, api_url: str, fallback_url: str) -> str:
    spec = BY_NAME.get(engine)
    label = spec.label if spec else engine
    return (
        f'<aside class="quick qpending" aria-labelledby="quick-answer-title" '
        f'data-answer-url="{escape(api_url)}" data-fallback-url="{escape(fallback_url)}" '
        f'data-engine-label="{escape(label)}">'
        f'<div class="qhead"><h2 id="quick-answer-title">Quick answer</h2>'
        f'<span class="qsep" aria-hidden="true">·</span>'
        f'<span class="qengine">{escape(label)}</span>'
        f'<span class="qmeta">loading…</span></div>'
        f'<p class="qload"><span class="qdot" aria-hidden="true"></span>'
        f'<span>Generating cited answer…</span></p>'
        f'<noscript><p class="qerror">JavaScript is off — '
        f'<a href="{escape(fallback_url)}">load quick answer →</a> '
        f'(reuses cached web results).</p></noscript></aside>'
    )


def _strip_operator(q: str, kind: str, val: str) -> str:
    """Remove a single operator token from `q` for one-click chip dismissal."""
    if kind in ("site", "-site", "after", "before"):
        pat = re.compile(r"(?:^|\s)" + re.escape(f"{kind}:{val}") + r"(?=\s|$)", re.I)
        res = pat.sub(" ", q, count=1)
    elif kind == "exact":
        pat = re.compile(r"(?:^|\s)" + re.escape(val) + r"(?=\s|$)", re.I)
        res = pat.sub(" ", q, count=1)
    elif kind == "exclude":
        tok = f"-{val}"
        pat = re.compile(r"(?:^|\s)" + re.escape(tok) + r"(?=\s|$)", re.I)
        res = pat.sub(" ", q, count=1)
    else:
        res = q
    return " ".join(res.split())


def results_page(*, q: str, hits: list[MergedHit], page: int, per: int,
                 total_unique: int, elapsed: float, results: list[EngineResult],
                 engines_on: set[str], all_engines: list[Spec], time_range: str,
                 ss: str, theme: str = "", error: str = "",
                 cached_age: float | None = None,
                 impression_id: str = "",
                 reps: dict | None = None,
                 new_tab: bool = False,
                 mode: str = "web", suggest: bool = False,
                 quick_answer=None,
                 capsule=None,
                 all_capsules: list | None = None,
                 user_rules: dict[str, str] | None = None,
                 blocked_count: int = 0,
                 csrf: str = "",
                 current_url: str = "",
                 smallweb_size: int = 0,
                 instant_answer=None,
                 instant_only: bool = False,
                 parsed_query=None,
                 answer_pending: bool = False,
                 answer_engine_name: str = "",
                 nocache: bool = False,
                 img_size: str = "",
                 web_override: bool = False,
                 auth_enabled: bool = False) -> str:
    by_name = {s.name: s for s in all_engines}
    cap_slug = getattr(capsule, "slug", "") if (capsule and mode == "web") else ""
    failed = [r for r in results if not r.ok and r.error and r.error != "no key"]
    ok = [r for r in results if r.ok]

    fail_box = ""
    if failed:
        fail_box = '<div class="errbox"><b>Unavailable:</b> ' + " · ".join(
            f'{escape(by_name[r.name].label if r.name in by_name else r.name)} ({escape(r.error)})'
            for r in failed) + "</div>"

    noun = "engine" if len(ok) == 1 else "engines"
    answered = (f'all {len(ok)} {noun} answered' if len(ok) == len(engines_on)
                else f'{len(ok)} of {len(engines_on)} engines answered')
    # separate spans so a phone wraps between phrases, never inside one
    if cached_age is None:
        timing = f'<span>{elapsed:.2f}s</span>'
    else:
        age = "just now" if cached_age < 10 else f"{_human_age(cached_age)} ago"
        timing = f'<span class="hit">cached {age}</span>'
    if mode == "images":
        unit = "image" if total_unique == 1 else "images"
    elif mode == "news":
        unit = "article" if total_unique == 1 else "articles"
    else:
        unit = "result" if total_unique == 1 else "results"
    count_plain = f"{total_unique:,} {unit}"
    if capsule and mode == "web":
        count_plain += f" in {escape(capsule.name)}"
    if blocked_count > 0:
        count_plain += f' · <a class="blk" href="/settings/domains">{blocked_count} blocked</a>'
    answer_hint = answered

    pager_bits = []
    if page > 1:
        pager_bits.append(f"page {page}")
    pager_bits.append(
        f'<a class="refresh" href="'
        f'{escape(_page_url(q, page, engines_on, time_range, ss, per, mode, cap_slug, img_size, web_override) + chr(38) + "nocache=1")}" '
        f'title="Search the engines again instead of using the cache">↻ refresh</a>')
    pager_html = f'<span class="pager">{" · ".join(pager_bits)}</span>'

    reps = reps or {}
    user_rules = user_rules or {}
    next_url = current_url or _page_url(q, page, engines_on, time_range, ss, per, mode, cap_slug, img_size, web_override)
    if mode == "images":
        tiles = "".join(_image_result(h, by_name, reps.get(h.domain), new_tab)
                        for h in hits)
        body_hits = f'<div class="igrid">{tiles}</div>' if tiles else ""
    else:
        rendered_hits: list[str] = []
        for i, h in enumerate(hits, start=1):
            matched_rule = domains.match_rule(h.domain, user_rules)
            rule_act = matched_rule[1] if matched_rule else ""
            more_q = f"{q} site:{h.domain}" if f"site:{h.domain}".lower() not in q.lower() else q
            more_url = _page_url(more_q, 1, engines_on, time_range, ss, per, mode, "")
            indie_badge = ""
            if capsule and getattr(capsule, "kind", "") == "indie":
                is_ver, in_ds = capsules.is_indie_hit(h.domain, h.url)
                if in_ds:
                    indie_badge = "indie directory"
                elif is_ver:
                    indie_badge = "indie web"
            rendered_hits.append(_result(
                h, by_name, (page - 1) * per + i, reps.get(h.domain),
                new_tab, mode=mode, user_rule=rule_act, csrf=csrf,
                next_url=next_url, more_site_url=more_url, indie_badge=indie_badge,
                query=q))
        body_hits = "".join(rendered_hits)
    if not body_hits and not instant_only:
        if mode in ("images", "news") and not all_engines:
            body_hits = (f'<div class="none">No {mode}-capable engines are configured. '
                         f'<a href="/settings/keys">Add an API key</a>.</div>')
        elif capsule and mode == "web":
            all_web_url = _page_url(q, 1, engines_on, time_range, ss, per, mode, "")
            extra_note = ""
            if getattr(capsule, "kind", "") == "indie" and smallweb_size == 0:
                extra_note = " (The Indie Web directory has not finished downloading yet.)"
            body_hits = (
                f'<div class="none">No results for <b>{escape(q)}</b> in '
                f'<b>{escape(capsule.name)}</b>.{extra_note} '
                f'<a href="{escape(all_web_url)}">Search all web →</a></div>'
            )
        elif blocked_count > 0:
            body_hits = (
                f'<div class="none">All results for <b>{escape(q)}</b> were hidden by your '
                f'<a href="/settings/domains">domain rules</a>.</div>'
            )
        else:
            kind = {"images": "images", "news": "news articles"}.get(mode, "results")
            body_hits = (f'<div class="none">No {kind} for <b>{escape(q)}</b>. '
                         f'Try fewer words or a wider time range.</div>')

    # pagination
    # three parts: previous, the number strip, next. Phones drop the strip and keep
    # the position plus Next, which is the only control you actually press there.
    prev_link = next_link = ""
    nums: list[str] = []
    if not instant_only and (hits or page > 1):
        if page > 1:
            prev_link = (f'<a class="side" rel="prev" href="'
                         f'{escape(_page_url(q, page - 1, engines_on, time_range, ss, per, mode, cap_slug, img_size, web_override))}">← Previous</a>')
        for p in range(max(1, page - 2), page + 3):
            if p == page:
                nums.append(f'<span class="cur">{p}</span>')
            elif p == 1 or p <= page + 2:
                nums.append(f'<a href="{escape(_page_url(q, p, engines_on, time_range, ss, per, mode, cap_slug, img_size, web_override))}">{p}</a>')
        if len(hits) == per:
            next_link = (f'<a class="side" rel="next" href="'
                         f'{escape(_page_url(q, page + 1, engines_on, time_range, ss, per, mode, cap_slug, img_size, web_override))}">Next →</a>')
    pages = ([prev_link or '<span class="side gap"></span>'],
             [f'<span class="nums">{"".join(nums)}</span>',
              f'<span class="pos">page {page}</span>'],
             [next_link or '<span class="side gap"></span>'])

    web_fallback_url = (
        _page_url(q, 1, engines_on, time_range, ss, per, mode, "") + "&web=1"
        if instant_only else ""
    )
    instant_html = _instant_card(instant_answer, web_url=web_fallback_url)
    status_html = "" if instant_only else f"""  <div class="status">
    <span class="count">{count_plain}</span>
    <details class="diag">
      <summary aria-label="Search details: {answer_hint}">{timing}<span class="dtxt">details</span><span class="plus" aria-hidden="true">+</span></summary>
      <div class="diagbody">
        <div class="diagline">{answered}</div>
        {_timings_grid(results, cached_age, {s.name: s.label for s in all_engines})}
        <div class="diaglinks">{pager_html}
          {_report_link(q, hits, page=page, per=per, results=results, engines_on=engines_on,
                        time_range=time_range, ss=ss, cached_age=cached_age,
                        labels={s.name: s.label for s in all_engines}, mode=mode)}</div>
      </div>
    </details>
  </div>"""
    pages_html = "" if instant_only else f'<nav class="pages" aria-label="Result pages">{"".join(pages[0] + pages[1] + pages[2])}</nav>'

    ops_html = ""
    if parsed_query is not None and getattr(parsed_query, "has_operators", False):
        chip_bits: list[str] = []
        for k, v in parsed_query.summary_chips():
            reduced = _strip_operator(q, k, v)
            rm_html = ""
            if reduced and reduced != q:
                rm_href = _page_url(reduced, 1, engines_on, time_range, ss, per, mode, cap_slug, img_size, web_override)
                rm_html = f'<a class="oprm" href="{escape(rm_href)}" aria-label="Remove {escape(k)} filter" title="Remove filter">×</a>'
            chip_bits.append(f'<span class="opchip"><span>{escape(k)}:</span><b>{escape(v)}</b>{rm_html}</span>')
        if chip_bits:
            ops_html = f'<div class="ops" aria-label="Active search operators">{"".join(chip_bits)}</div>'

    qa_api_params: dict[str, object] = {"q": q}
    if answer_engine_name:
        qa_api_params["engine"] = answer_engine_name
    if nocache:
        qa_api_params["nocache"] = 1
    qa_api_url = "/api/answer?" + urlencode(qa_api_params)
    qa_fallback_url = _page_url(q, page, engines_on, time_range, ss, per, mode, cap_slug) + "&answer=1"
    if nocache:
        qa_fallback_url += "&nocache=1"

    if quick_answer is not None:
        qa_slot_inner = _quick_answer(quick_answer, new_tab)
    elif answer_pending and answer_engine_name:
        qa_slot_inner = _quick_answer_pending(answer_engine_name, qa_api_url, qa_fallback_url)
    else:
        qa_slot_inner = ""

    qa_btn_html = ""
    if (mode == "web" and page == 1 and not instant_only and answer_engine_name
            and quick_answer is None and not answer_pending):
        spec = BY_NAME.get(answer_engine_name)
        eng_lbl = spec.label if spec else answer_engine_name
        qa_btn_html = (
            f'<a class="qa-btn" href="{escape(qa_fallback_url)}" '
            f'data-answer-url="{escape(qa_api_url)}" '
            f'data-engine-label="{escape(eng_lbl)}" '
            f'title="Generate a cited quick answer via {escape(eng_lbl)}">'
            f'✦ Quick answer</a>'
        )

    img_dialog = (
        '<dialog id="ipreview" class="ipreview">'
        '<div class="iphead"><span class="iptitle"></span>'
        '<button type="button" class="ipclose">Close</button></div>'
        '<img class="ipimg" src="" alt="">'
        '<div class="ipfoot"><span class="ipmeta"></span>'
        '<a class="ippage" href="#" target="_blank" rel="noopener">Open page →</a>'
        '<a class="ipfull" href="#" target="_blank" rel="noopener">Full image ↗</a>'
        '</div></dialog>'
        if mode == "images" else ""
    )

    body = f"""<header class="top has-tabs"><div class="wrap inner">
  <a class="brand" href="/"><svg class="mk" viewBox="0 0 512 512" aria-hidden="true"><path d="M96 112H416L384 160H128Z"/><path d="M128 160H176L164 400H120Z"/><path d="M232 160H280L276 400H236Z"/><path d="M336 160H384L392 400H348Z"/></svg>trivet</a>
  {_search_form(q, mode, suggest=suggest, capsule=cap_slug)}
  {_nav(auth_enabled)}
</div><div class="wrap">{_tabs(q, time_range, ss, mode)}</div></header>
<div class="wrap">
  {instant_html}
  <div id="qa-slot">{qa_slot_inner}</div>
{status_html}
  {fail_box}
  {_filters(q, engines_on, all_engines, time_range, ss, per, mode, capsule=capsule, all_capsules=all_capsules, extra_html=qa_btn_html, img_size=img_size, web_override=web_override)}
  {ops_html}
  {body_hits}
  {img_dialog}
  {pages_html}
  <footer><span>trivet</span><span>{len(all_engines)} engines available</span>
    <span>RRF fusion</span><a href="/preferences">Preferences</a>
    <a href="/settings/capsules">Capsules</a><a href="/settings/domains">Domains</a>
    <a href="/settings/bangs">Bangs</a><a href="/stats">Engine stats</a></footer>
</div>"""
    if error:
        body = body.replace('<div class="wrap">', f'<div class="wrap"><div class="errbox">{escape(error)}</div>', 1)
    title_prefix = f"{q} · {capsule.name}" if (q and capsule and mode == "web") else q
    return layout(f"{title_prefix} · trivet" if title_prefix else "trivet", body, theme,
                  impression_id)


def _safe_href(url: str) -> str:
    """Only http(s) links reach an href. html.escape does not touch a scheme, and
    a javascript: URL from a vendor payload would otherwise be a click away from
    running in this origin."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return "#"
    return url if parts.scheme.lower() in ("http", "https") else "#"


def rate_limited(theme: str = "") -> str:
    body = f"""<div class="wrap"><div class="home" style="padding-top:18vh">
  <a class="brand" href="/"><svg class="mk" viewBox="0 0 512 512" aria-hidden="true"><path d="M96 112H416L384 160H128Z"/><path d="M128 160H176L164 400H120Z"/><path d="M232 160H280L276 400H236Z"/><path d="M336 160H384L392 400H348Z"/></svg>trivet</a>
  <div class="tag">Too many searches. Wait a minute and try again.</div>
  <p style="color:var(--muted);font-size:13px;max-width:420px;margin:14px auto 0">
  Every query spends real money against a paid API, so the instance limits how
  many one client can issue per minute.</p>
  <p><a href="/">Back to search</a></p>
</div></div>"""
    return layout("Slow down · trivet", body, theme)


def _human_age(seconds: float) -> str:
    if seconds < 60:
        return f"{int(seconds)}s"
    if seconds < 3600:
        return f"{int(seconds // 60)}m"
    if seconds < 172800:
        return f"{int(seconds // 3600)}h"
    return f"{int(seconds // 86400)}d"


def _page_url(q, page, engines_on, time_range, ss, per, mode: str = "web",
              capsule: str = "", img_size: str = "", web_override: bool = False) -> str:
    params: dict[str, object] = {
        "q": q,
        "tab": mode if mode in ("images", "news") else "",
        "capsule": capsule if mode == "web" else "",
        "size": img_size if mode == "images" and img_size else "",
        "page": page,
        "engines": ",".join(sorted(engines_on)),
        "time": time_range,
        "ss": ss,
        "per": per,
        "web": 1 if web_override else "",
    }
    return "/search?" + urlencode({k: v for k, v in params.items() if v})


def login(next_path: str = "/", error: str = "") -> str:
    err = (f'<p class="err">{escape(error)}</p>' if error else "")
    body = f"""<div class="wrap"><div class="home" style="padding-top:14vh">
  <a class="brand" href="/"><svg class="mk" viewBox="0 0 512 512" aria-hidden="true"><path d="M96 112H416L384 160H128Z"/><path d="M128 160H176L164 400H120Z"/><path d="M232 160H280L276 400H236Z"/><path d="M336 160H384L392 400H348Z"/></svg>trivet</a>
  <div class="tag">Sign in to search.</div>
  <form class="search login" method="post" action="/login" style="max-width:420px;margin:0 auto">
    <input type="hidden" name="next" value="{escape(next_path)}">
    <div class="sb">
      <input type="password" name="password" placeholder="Password" autofocus
             autocomplete="current-password" aria-label="Password" required>
    </div>
    <button type="submit" class="solid">Sign in</button>
  </form>
  {err}
  <p class="hint">Stays signed in on this browser for 90 days.</p>
</div></div>"""
    extra = """
.login .sb{flex:1}
.login input{background:var(--field);border:1px solid color-mix(in srgb,var(--fg) 15%,transparent);
  color:var(--fg);padding:11px 16px;border-radius:24px;font-size:16px;min-width:0;outline:none}
.login input:focus{border-color:var(--accent);
  box-shadow:0 0 0 3px color-mix(in srgb,var(--accent) 14%,transparent)}
.login button.solid{position:static;width:auto;height:auto;flex:0 0 auto;white-space:nowrap;
  padding:11px 20px;border-radius:24px;background:var(--accent);color:var(--accent-fg);
  font-size:14px;font-weight:600;display:inline-flex;align-items:center;justify-content:center}
.login button.solid:hover{background:var(--accent);color:var(--accent-fg);opacity:.92}
.home .err{color:var(--danger);font-size:13px;margin-top:14px}
.home .hint{color:var(--muted);font-size:12px;margin-top:22px}
"""
    return layout("Sign in · trivet", body, "").replace("</style>", extra + "</style>")


# --- "report a problem" ------------------------------------------------------
# A fork should point at its own tracker rather than upstream.
REPO = os.environ.get("TRIVET_REPO", "jcrabapple/trivet")
ISSUE_URL_LIMIT = 7000        # GitHub gets unhappy well before a URL gets long


def _report_json(hits: list, limit: int) -> str:
    rows = []
    for i, h in enumerate(hits[:limit], start=1):
        rows.append({
            "pos": i,
            "title": (h.title or "")[:120],
            "url": (h.url or "")[:220],
            "engines": list(h.engines or []),
            "score": round(float(getattr(h, "score", 0.0) or 0.0), 3),
        })
    return json.dumps(rows, ensure_ascii=False, separators=(",", ":"))


def _issue_url(q: str, hits: list, *, page: int, per: int, results: list,
               engines_on: set[str], time_range: str, ss: str,
               cached_age: float | None = None, repo: str | None = None,
               labels: dict[str, str] | None = None,
               mode: str = "web") -> str:
    """Prefilled GitHub issue: the query plus a JSON dump of what was shown.

    A URL has a practical length limit, so the dump shrinks (10 → 6 → 3 → 1 results)
    until it fits, and says so when it was cut. The query always survives.
    """
    repo = repo or REPO
    base = f"https://github.com/{repo}/issues/new"
    prefix = {"images": "Image search problem",
              "news": "News search problem"}.get(mode, "Search results problem")
    title = f"{prefix}: {q[:110]}"
    label = labels or {}
    engines = ", ".join(sorted(label.get(e, e) for e in engines_on)) or "none"
    timings = " · ".join(
        f"{label.get(r.name, r.name)}{'' if r.ok else ' (failed)'} {r.ms}ms"
        for r in results) or "n/a"
    mode_tag = f"{mode}, " if mode != "web" else ""
    view = (f"{mode_tag}page {page}, {per} per page, {time_range}, safesearch {ss}"
            + (f", served from cache ({int(cached_age)}s old)" if cached_age else ""))
    header = (
        f"**Query:** `{q}`\n\n"
        f"**When:** {datetime.now(timezone.utc).isoformat(timespec='seconds')}\n"
        f"**Trivet:** {VERSION}\n"
        f"**Engines:** {engines}\n"
        f"**Timings:** {timings}\n"
        f"**View:** {view}\n\n"
        "### What went wrong?\n\n"
        "<!-- e.g. \"the answer is the 4th result\", \"these are all SEO spam\", "
        "\"this is the wrong version\" -->\n")
    for limit in (10, 6, 3, 1):
        cut = f"\n_(cut to {limit} of {len(hits)} results to fit in a URL)_" if len(hits) > limit else ""
        body = f"{header}\n### Results\n\n```json\n{_report_json(hits, limit)}\n```\n{cut}\n"
        url = f"{base}?{urlencode({'title': title, 'body': body})}"
        if len(url) <= ISSUE_URL_LIMIT:
            return url
    # even one result did not fit: keep the context, drop the dump
    body = header + "\n### Results\n\n_(too long to fit in a link - paste them here)_\n"
    return f"{base}?{urlencode({'title': title, 'body': body})}"


def _report_link(q: str, hits: list, **kw) -> str:
    url = _issue_url(q, hits, **kw)
    return (f'<a class="report" href="{escape(url)}" target="_blank" rel="noopener">'
            f'Report a problem with these results</a>')


def _timings_grid(results: list, cached_age: float | None,
                  labels: dict[str, str] | None = None) -> str:
    """Per-engine latency, shown inside the status disclosure rather than as a strip."""
    if not results:
        return ""
    rows = []
    for r in results:
        label = (labels or {}).get(r.name, r.name)
        if getattr(r, "skipped", False):
            value = '<span class="skip">skipped</span>'
        elif r.ok:
            ms = r.ms
            value = f'<b>{ms}ms</b>' if ms < 1000 else f'<b>{ms / 1000:.1f}s</b>'
        else:
            value = f'<span class="fail">{escape(r.error or "failed")}</span>'
        rows.append(f'<div class="trow"><span>{escape(label)}</span>{value}</div>')
    note = "timings from the original fetch" if cached_age is not None else ""
    return ('<div class="tgrid">' + "".join(rows) +
            (f'<div class="tnote">{note}</div>' if note else "") + "</div>")


def _timings_line(results: list, cached_age: float | None,
                  labels: dict[str, str] | None = None) -> str:
    """One query's per-engine latency, which is the number people actually ask about."""
    if not results:
        return ""
    bits = []
    for r in results:
        label = (labels or {}).get(r.name, r.name)
        if getattr(r, "skipped", False):
            bits.append(f'<span class="skip">{escape(label)} skipped</span>')
        elif r.ok:
            ms = r.ms
            shown = f"{ms}ms" if ms < 1000 else f"{ms / 1000:.1f}s"
            bits.append(f'{escape(label)} <b>{shown}</b>')
        else:
            bits.append(f'{escape(label)} <span class="fail">{escape(r.error or "failed")}</span>')
    note = " · timings from the original fetch" if cached_age is not None else ""
    return f'<div class="timings">{" · ".join(bits)}{note}</div>'


def stats_page(rows: list[dict], hours: int, labels: dict[str, str] | None = None,
               suggest: bool = False, *, monthly: dict | None = None,
               breakers: dict[str, dict | None] | None = None,
               theme: str = "", auth_enabled: bool = False) -> str:
    window = "last 24 hours" if hours <= 24 else "last 7 days"
    lbl_map = labels or {}
    if not rows:
        body_rows = ('<tr><td colspan="9" style="color:var(--muted)">'
                     'No samples yet in this window.</td></tr>')
    else:
        peak = max((r["p95"] for r in rows), default=1) or 1
        cells = []
        for r in rows:
            width = max(2, round(100 * r["p95"] / peak))
            cells.append(
                f"<tr><td><b>{escape(lbl_map.get(r['engine'], r['engine']))}</b></td>"
                f"<td>{r['samples']}</td><td>{r['p50']}ms</td><td>{r['p95']}ms</td>"
                f"<td>{r['mean']}ms</td><td>{r['max']}ms</td>"
                f"<td>{r['success']}%</td>"
                f"<td class='bar'><span style='width:{width}%'></span></td>"
                f"<td class='err'>{escape(r['last_error']) or '—'}</td></tr>")
        body_rows = "".join(cells)

    tripped = [(eng, info) for eng, info in (breakers or {}).items() if info]
    breaker_html = ""
    if tripped:
        items = " · ".join(
            f"<b>{escape(lbl_map.get(eng, eng))}</b> ({max(1, (info['remaining_s'] + 59) // 60)}m left · {escape(info['reason'])})"
            for eng, info in sorted(tripped)
        )
        breaker_html = (
            f'<div class="warn" style="margin:12px 0 14px">'
            f'<b>Circuit breaker active:</b> {items}. '
            f'Use <code>↻ refresh</code> on a search or <a href="/settings/keys">Test key</a> to probe immediately.'
            f'</div>'
        )

    monthly_html = ""
    if monthly is not None:
        m_rows = []
        for item in monthly.get("engines") or []:
            eng_name = lbl_map.get(item["engine"], item["engine"])
            bk = item.get("by_kind") or {}
            parts = [f"{bk[k]} {k}" for k in ("web", "news", "images", "suggest", "answer") if bk.get(k)]
            breakdown = ", ".join(parts) or "—"
            cost_val = float(item.get("est_cost_usd") or 0.0)
            cost_prefix = "" if item.get("reported_cost") else "~"
            cost_str = f"{cost_prefix}${cost_val:.4f}" if cost_val < 0.10 else f"{cost_prefix}${cost_val:.2f}"
            quota = item.get("quota")
            pct = item.get("quota_pct")
            if quota:
                warn_cls = " over" if (pct or 0) >= 85 else ""
                quota_cell = (
                    f'<div class="qbar"><span class="qfill{warn_cls}" style="width:{min(100, pct or 0)}%"></span></div>'
                    f'<span class="qtxt">{item["calls"]:,} / {quota:,} ({pct:.0f}%)</span>'
                )
            else:
                quota_cell = '<span style="color:var(--muted)">—</span>'
            m_rows.append(
                f"<tr><td><b>{escape(eng_name)}</b></td>"
                f"<td>{item['calls']:,}</td>"
                f"<td style='color:var(--muted);font-size:12px'>{escape(breakdown)}</td>"
                f"<td>{cost_str}</td>"
                f"<td class='qcell'>{quota_cell}</td></tr>"
            )
        if not m_rows:
            m_rows.append('<tr><td colspan="5" style="color:var(--muted)">No API calls recorded this month yet.</td></tr>')
        tot_cost = float(monthly.get("total_est_cost_usd") or 0.0)
        tot_cost_str = f"~${tot_cost:.4f}" if tot_cost < 0.10 else f"~${tot_cost:.2f}"
        monthly_html = f"""
  <h2 class="subh">Monthly usage &amp; estimated spend · {escape(str(monthly.get('month', '')))}</h2>
  <p style="color:var(--muted);font-size:13px;margin:-2px 0 10px">
    <b>{int(monthly.get('total_calls', 0)):,}</b> calls recorded this month · estimated spend <b>{tot_cost_str}</b>.
    Set <code>TRIVET_QUOTAS</code> JSON to customize monthly limits.</p>
  <div class="tablewrap"><table class="stats"><thead><tr><th>Engine</th><th>calls</th>
    <th>breakdown</th><th>est. spend</th><th>monthly quota</th></tr></thead>
    <tbody>{''.join(m_rows)}</tbody></table></div>"""

    other = 168 if hours <= 24 else 24
    other_label = "7 days" if hours <= 24 else "24 hours"
    body = f"""<header class="top"><div class="wrap inner">
  <a class="brand" href="/"><svg class="mk" viewBox="0 0 512 512" aria-hidden="true"><path d="M96 112H416L384 160H128Z"/><path d="M128 160H176L164 400H120Z"/><path d="M232 160H280L276 400H236Z"/><path d="M336 160H384L392 400H348Z"/></svg>trivet</a>
  {_search_form("", suggest=suggest)}
  {_nav(auth_enabled, skip="stats")}
</div></header>
<div class="wrap"><div class="prefs" style="max-width:860px">
  <div class="stabs"><span class="cur">Engine speed &amp; spend</span><a href="/stats/feedback">Feedback &amp; eval</a></div>
  <h1>Engine speed · {window}</h1>
  <p style="color:var(--muted);font-size:13px;margin-top:-6px">
    Wall-clock per engine call, measured server-side. Bar is p95 relative to the slowest engine.</p>
  {breaker_html}
  <div class="tablewrap"><table class="stats"><thead><tr><th>Engine</th><th>calls</th>
    <th>p50</th><th>p95</th><th>mean</th><th>max</th><th>success</th><th>p95</th>
    <th>last error</th></tr></thead><tbody>{body_rows}</tbody></table></div>
  <p style="margin-top:12px;font-size:13px">
    <a href="/stats?hours={other}">Show {other_label}</a> ·
    <a href="/settings/keys">API keys &amp; health →</a></p>
  {monthly_html}
</div></div>"""
    extra = """
/* nine columns will not fit a phone; scroll the table rather than squeeze it */
.tablewrap{overflow-x:auto;-webkit-overflow-scrolling:touch}
.stabs{display:flex;gap:14px;font-size:13px;border-bottom:1px solid var(--line);margin-bottom:16px;padding-bottom:8px}
.stabs .cur{font-weight:600;color:var(--fg)}
.stabs a{color:var(--muted);text-decoration:none}
.stabs a:hover{color:var(--fg)}
.subh{font-size:16px;margin:26px 0 6px}
.stats{border-collapse:collapse;width:100%;min-width:640px;font-size:13px;
  font-variant-numeric:tabular-nums}
.stats th{text-align:left;color:var(--muted);font-weight:600;border-bottom:1px solid var(--line);padding:6px 8px}
.stats td{padding:7px 8px;border-bottom:1px solid var(--line)}
.stats td.err{color:var(--danger);font-size:11.5px;max-width:210px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.stats td.bar{width:120px;border-bottom:1px solid var(--line)}
.stats td.bar span{display:block;height:7px;border-radius:4px;background:var(--accent);opacity:.75}
.qcell{min-width:160px}
.qbar{height:6px;border-radius:4px;background:var(--chip);overflow:hidden;margin-bottom:3px}
.qfill{display:block;height:100%;border-radius:4px;background:var(--accent)}
.qfill.over{background:var(--danger)}
.qtxt{font-size:11px;color:var(--muted)}
.warn{margin:10px 0 0;padding:9px 11px;border-left:2px solid #b45309;border-radius:0 8px 8px 0;
  background:color-mix(in srgb, #b45309 10%, transparent);font-size:12.5px;color:var(--fg)}
.timings{font-size:11.5px;color:var(--muted);margin:-2px 0 12px;font-variant-numeric:tabular-nums}
.timings b{color:var(--fg);font-weight:600}
.timings .fail{color:var(--danger)}
.timings .skip{color:var(--muted);opacity:.85}
.report{margin:0 0 12px;font-size:11.5px}
.report a{color:var(--muted)}
.report a:hover{color:var(--fg)}
"""
    return layout("Engine speed · trivet", body, theme).replace("</style>", extra + "</style>")


def feedback_page(totals: dict[str, int], positions: list[dict],
                  domain_rows: list[dict], zero_clicks: list[dict],
                  affinity: dict[str, float], eval_saved: list[dict], *,
                  affinity_on: bool = False, csrf: str = "",
                  message: str = "", error: str = "", theme: str = "",
                  suggest: bool = False, auth_enabled: bool = False) -> str:
    """Click feedback dashboard, personal domain affinity preview, and eval set."""
    pages = int(totals.get("pages", 0))
    impr = int(totals.get("impressions", 0))
    clicks = int(totals.get("clicks", 0))
    overall_ctr = f"{(100.0 * clicks / impr):.1f}%" if impr else "—"

    pos_rows = "".join(
        f"<tr><td>#{r['position']}</td><td>{r['impressions']:,}</td><td>{r['clicks']:,}</td>"
        f"<td>{r['ctr'] * 100:.1f}%</td><td style='color:var(--muted)'>{r['exam']:.2f}</td></tr>"
        for r in positions[:10]
    ) or '<tr><td colspan="5" style="color:var(--muted)">No impressions logged yet.</td></tr>'

    dom_rows_list = []
    for r in domain_rows[:25]:
        d = r["domain"]
        aff_val = affinity.get(d)
        aff_cls = "pos" if (aff_val or 0) > 0 else ("neg" if (aff_val or 0) < 0 else "")
        aff_txt = f"{aff_val:+.3f}" if aff_val is not None else "—"
        dom_rows_list.append(
            f"<tr><td><b>{escape(d)}</b></td><td>{r['impressions']:,}</td>"
            f"<td>{r['clicks']:,}</td><td>{r['ctr'] * 100:.1f}%</td>"
            f"<td>{r['smoothed_ctr'] * 100:.1f}%</td>"
            f"<td class='aff {aff_cls}'>{aff_txt}</td></tr>"
        )
    dom_rows_html = "".join(dom_rows_list) or '<tr><td colspan="6" style="color:var(--muted)">No domain feedback yet.</td></tr>'

    zc_rows = "".join(
        f"<tr><td><a href='/debug/rank?{urlencode({'q': r['query']})}'>{escape(r['query'])}</a></td>"
        f"<td>{r['pages']}</td><td style='color:var(--muted)'>{_human_age(max(0.0, time.time() - r['last_ts']))} ago</td></tr>"
        for r in zero_clicks
    ) or '<tr><td colspan="3" style="color:var(--muted)">No zero-click queries recorded.</td></tr>'

    eval_rows = []
    for ev in eval_saved:
        exp_txt = ", ".join(ev.get("expected") or [])
        notes = ev.get("notes") or ""
        q_str = ev.get("query") or ""
        eval_rows.append(
            f"<tr><td><a href='/debug/rank?{urlencode({'q': q_str})}'><b>{escape(q_str)}</b></a>"
            f"{f'<div class=\"sub\">{escape(notes)}</div>' if notes else ''}</td>"
            f"<td class='mono'>{escape(exp_txt)}</td>"
            f"<td><form method='post' action='/debug/eval' style='margin:0'>"
            f"<input type='hidden' name='csrf' value='{escape(csrf)}'>"
            f"<input type='hidden' name='action' value='delete'>"
            f"<input type='hidden' name='next' value='/stats/feedback'>"
            f"<input type='hidden' name='query' value='{escape(q_str)}'>"
            f"<button type='submit' class='kdel'>Remove</button></form></td></tr>"
        )
    eval_body = "".join(eval_rows) or (
        '<tr><td colspan="3" style="color:var(--muted)">No saved eval queries yet. '
        'Open any query in <code>/debug/rank?q=...</code> to save it here.</td></tr>'
    )

    msg_html = f'<p class="ok-msg">{escape(message)}</p>' if message else ""
    err_html = f'<p class="warn">{escape(error)}</p>' if error else ""
    aff_state = "enabled" if affinity_on else "off (opt-in)"

    body = f"""<header class="top"><div class="wrap inner">
  <a class="brand" href="/"><svg class="mk" viewBox="0 0 512 512" aria-hidden="true"><path d="M96 112H416L384 160H128Z"/><path d="M128 160H176L164 400H120Z"/><path d="M232 160H280L276 400H236Z"/><path d="M336 160H384L392 400H348Z"/></svg>trivet</a>
  {_search_form("", suggest=suggest)}
  {_nav(auth_enabled, skip="stats")}
</div></header>
<div class="wrap"><div class="prefs" style="max-width:860px">
  <div class="stabs"><a href="/stats">Engine speed &amp; spend</a><span class="cur">Feedback &amp; eval</span></div>
  <h1>Click feedback &amp; eval loop</h1>
  {msg_html}{err_html}
  <div class="kpis">
    <div class="kpi"><span class="kval">{pages:,}</span><span class="klbl">search pages</span></div>
    <div class="kpi"><span class="kval">{impr:,}</span><span class="klbl">impressions</span></div>
    <div class="kpi"><span class="kval">{clicks:,}</span><span class="klbl">clicks</span></div>
    <div class="kpi"><span class="kval">{overall_ctr}</span><span class="klbl">result CTR</span></div>
    <div class="kpi"><span class="kval">{escape(aff_state)}</span><span class="klbl">click affinity (<a href="/preferences">change</a>)</span></div>
  </div>

  <h2 class="subh">CTR by result position</h2>
  <div class="tablewrap"><table class="stats"><thead><tr><th>Pos</th><th>impressions</th>
    <th>clicks</th><th>CTR</th><th>exam weight</th></tr></thead>
    <tbody>{pos_rows}</tbody></table></div>

  <h2 class="subh">Top domains &amp; personal click affinity</h2>
  <p style="color:var(--muted);font-size:12.5px;margin:-2px 0 8px">
    Smoothed CTR uses a Bayesian prior so one lucky click does not overfit. Affinity delta applies only when enabled in Preferences.</p>
  <div class="tablewrap"><table class="stats"><thead><tr><th>Domain</th><th>impressions</th>
    <th>clicks</th><th>CTR</th><th>smoothed</th><th>affinity Δ</th></tr></thead>
    <tbody>{dom_rows_html}</tbody></table></div>

  <h2 class="subh">Zero-click queries</h2>
  <p style="color:var(--muted);font-size:12.5px;margin:-2px 0 8px">
    Recent searches with no recorded click. Click any query to inspect its ranking features in <code>/debug/rank</code>.</p>
  <div class="tablewrap"><table class="stats"><thead><tr><th>Query</th><th>pages</th><th>last seen</th></tr></thead>
    <tbody>{zc_rows}</tbody></table></div>

  <h2 class="subh">Saved eval queries
    <a class="expbtn" href="/debug/eval/export">Export queries.json</a></h2>
  <div class="tablewrap"><table class="stats"><thead><tr><th>Query</th><th>expected URL substrings</th><th></th></tr></thead>
    <tbody>{eval_body}</tbody></table></div>
</div></div>"""
    extra = """
.tablewrap{overflow-x:auto;-webkit-overflow-scrolling:touch}
.stabs{display:flex;gap:14px;font-size:13px;border-bottom:1px solid var(--line);margin-bottom:16px;padding-bottom:8px}
.stabs .cur{font-weight:600;color:var(--fg)}
.stabs a{color:var(--muted);text-decoration:none}
.stabs a:hover{color:var(--fg)}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin:14px 0 20px}
.kpi{border:1px solid var(--line);border-radius:10px;padding:10px 12px;background:var(--card)}
.kval{display:block;font-size:18px;font-weight:700;font-variant-numeric:tabular-nums}
.klbl{font-size:11.5px;color:var(--muted)}
.subh{font-size:15.5px;margin:24px 0 8px;display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap}
.expbtn{font-size:12px;font-weight:500;padding:4px 10px;border:1px solid var(--line);
  border-radius:7px;background:var(--chip);color:var(--fg);text-decoration:none}
.expbtn:hover{border-color:var(--accent);text-decoration:none}
.stats{border-collapse:collapse;width:100%;min-width:520px;font-size:13px;font-variant-numeric:tabular-nums}
.stats th{text-align:left;color:var(--muted);font-weight:600;border-bottom:1px solid var(--line);padding:6px 8px}
.stats td{padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top}
.stats .sub{font-size:11.5px;color:var(--muted);margin-top:2px}
.stats .mono{font-family:ui-monospace,SFMono-Regular,monospace;font-size:12px;word-break:break-word}
.aff.pos{color:var(--ok);font-weight:600}
.aff.neg{color:var(--danger);font-weight:600}
.kdel{border:1px solid color-mix(in srgb,var(--danger) 40%,transparent);background:transparent;
  color:var(--danger);border-radius:6px;padding:4px 8px;font:inherit;font-size:12px;cursor:pointer}
.warn{margin:10px 0 0;padding:9px 11px;border-left:2px solid #b45309;border-radius:0 8px 8px 0;
  background:color-mix(in srgb, #b45309 10%, transparent);font-size:12.5px}
.ok-msg{margin:10px 0 0;padding:9px 11px;border-left:2px solid var(--accent);border-radius:0 8px 8px 0;
  background:color-mix(in srgb, var(--accent) 8%, transparent);font-size:12.5px}
"""
    return layout("Feedback & eval · trivet", body, theme).replace("</style>", extra + "</style>")


def rank_debug(q: str, ranked: list, rrf: list, cfg: dict, cached: bool,
               reps: dict | None = None, capsule=None, *, csrf: str = "",
               next_url: str = "", message: str = "", error: str = "",
               theme: str = "", suggest: bool = False, auth_enabled: bool = False) -> str:
    """Side-by-side of the v1 ranker against raw RRF, with every feature exposed.

    Without this table, "the ordering is wrong" is an opinion. With it, the weight
    that produced the ordering is a number you can change.
    """
    rrf_pos = {h.hit.url: i for i, h in enumerate(rrf, start=1)}
    weights = cfg["weights"]
    reps = reps or {}
    head = "".join(f"<th>{k}</th>" for k in
                   ("rrf", "rank", "agree", "title", "snippet", "domain", "fresh",
                    "quality", "seo", "pen", "rep", "user", "aff"))
    rows = []
    for i, item in enumerate(ranked, start=1):
        f = item.features
        move = rrf_pos.get(item.hit.url, "–")
        delta = (rrf_pos[item.hit.url] - i) if item.hit.url in rrf_pos else 0
        arrow = f'<span class="up">▲{delta}</span>' if delta > 0 else (
            f'<span class="down">▼{-delta}</span>' if delta < 0 else "")
        cells = "".join(f"<td>{getattr(f, k):.2f}</td>" for k in
                        ("rrf", "rank", "agree", "title", "snippet", "domain", "fresh",
                         "quality", "seo"))
        u_txt = f"{f.user_rule} {f.user_delta:+.2f}" if getattr(f, "user_rule", "") else "—"
        aff_val = float(getattr(f, "affinity", 0.0) or 0.0)
        aff_txt = f"{aff_val:+.3f}" if aff_val else "—"
        rows.append(
            f"<tr><td>{i}</td><td>{move} {arrow}</td><td>{item.score:.3f}</td>{cells}"
            f"<td class='pen'>{f.penalties:.2f}</td>"
            f"<td>{escape(f.reputation)}</td>"
            f"<td>{escape(u_txt)}</td>"
            f"<td>{escape(aff_txt)}</td>"
            f"<td><a href='{escape(_safe_href(item.hit.url))}' rel='noopener'>{escape(item.hit.title[:78])}</a>"
            f"<div class='d'>{escape(item.hit.domain)} · {escape(str(f.intent))}"
            f"{' · ' + str(f.published_days) + 'd old' if f.published_days is not None else ''}</div></td></tr>")
    cap_txt = f" · capsule: <b>{escape(capsule.name)}</b>" if capsule else ""
    msg_html = f'<p class="ok-msg">{escape(message)}</p>' if message else ""
    err_html = f'<p class="warn">{escape(error)}</p>' if error else ""
    top_hint = ranked[0].hit.domain if ranked else ""
    eval_form = ""
    if csrf:
        eval_form = f"""<form class="evalbox" method="post" action="/debug/eval">
    <input type="hidden" name="csrf" value="{escape(csrf)}">
    <input type="hidden" name="action" value="save">
    <input type="hidden" name="next" value="{escape(next_url or '/debug/rank?q=' + q)}">
    <input type="hidden" name="query" value="{escape(q)}">
    <div class="evalhead"><b>Save to eval set</b>
      <span><a href="/stats/feedback">Feedback &amp; eval →</a> · <a href="/debug/eval/export">Export JSON</a></span></div>
    <div class="evalrow">
      <textarea name="expected" rows="2" placeholder="Expected URL or domain substrings (one per line, e.g. {escape(top_hint)})" required></textarea>
      <input type="text" name="notes" placeholder="Optional note (e.g. official docs should be #1)">
      <button type="submit">Save to eval</button>
    </div>
  </form>"""
    body = f"""<header class="top"><div class="wrap inner">
  <a class="brand" href="/"><svg class="mk" viewBox="0 0 512 512" aria-hidden="true"><path d="M96 112H416L384 160H128Z"/><path d="M128 160H176L164 400H120Z"/><path d="M232 160H280L276 400H236Z"/><path d="M336 160H384L392 400H348Z"/></svg>trivet</a>
  {_search_form(q, suggest=suggest)}
  {_nav(auth_enabled)}
</div></header>
<div class="wrap" style="max-width:1220px">
  <h1 style="font-size:19px;margin:22px 0 6px">Ranking: <b>{escape(q)}</b></h1>
  <p style="color:var(--muted);font-size:13px;margin:0 0 14px">
    {len(ranked)} candidates{' · cached candidates' if cached else ''}{cap_txt} ·
    weights: {" · ".join(f"{k}={v}" for k, v in weights.items())}
  </p>
  {msg_html}{err_html}{eval_form}
  <div class="tablewrap"><table class="rank"><thead><tr><th>#</th><th>rrf pos</th><th>score</th>{head}<th>result</th></tr></thead>
  <tbody>{''.join(rows)}</tbody></table></div>
  <p style="color:var(--muted);font-size:12px">rrf pos = position under plain RRF fusion.
  ▲ moved up under v1, ▼ moved down. pen = sum of penalties subtracted. aff = personal click affinity delta.</p>
</div>"""
    extra = """
.tablewrap{overflow-x:auto;-webkit-overflow-scrolling:touch}
.rank{border-collapse:collapse;width:100%;font-size:12.5px}
.rank th{text-align:left;font-weight:600;color:var(--muted);border-bottom:1px solid var(--line);padding:6px 8px}
.rank td{padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}
.rank td.pen{color:var(--danger)}
.rank .d{color:var(--muted);font-size:11.5px;margin-top:2px}
.rank .up{color:var(--ok)} .rank .down{color:var(--danger)}
.evalbox{border:1px solid var(--line);border-radius:10px;padding:10px 12px;margin:0 0 14px;background:var(--card)}
.evalhead{display:flex;justify-content:space-between;align-items:center;font-size:12.5px;margin-bottom:8px;gap:8px;flex-wrap:wrap}
.evalrow{display:grid;grid-template-columns:1.5fr 1fr auto;gap:8px;align-items:start}
.evalrow textarea,.evalrow input{border:1px solid var(--line);border-radius:7px;background:var(--field);
  color:var(--fg);padding:6px 8px;font:inherit;font-size:12.5px;min-width:0}
.evalrow button{border:1px solid var(--accent);background:var(--accent);color:var(--accent-fg);font-weight:600;
  border-radius:7px;padding:7px 12px;font:inherit;font-size:12.5px;cursor:pointer}
.warn{margin:0 0 12px;padding:8px 11px;border-left:2px solid var(--warn);border-radius:0 8px 8px 0;
  background:color-mix(in srgb, var(--warn) 10%, transparent);font-size:12.5px}
.ok-msg{margin:0 0 12px;padding:8px 11px;border-left:2px solid var(--accent);border-radius:0 8px 8px 0;
  background:color-mix(in srgb, var(--accent) 8%, transparent);font-size:12.5px}
@media (max-width:720px){.evalrow{grid-template-columns:1fr}}
"""
    return layout(f"Ranking · {q} · trivet", body, theme).replace("</style>", extra + "</style>")


def preferences(engines: list[Spec], engines_on: set[str], theme: str, ss: str,
                per: int, q: str = "", new_tab: bool = False,
                deep: str = "auto", serper_available: bool = False,
                suggest: bool = False, answer_engines: list[Spec] | None = None,
                answer: bool = False, answer_engine: str = "",
                firefox_urls: tuple[str, str] | None = None,
                brave_available: bool = False,
                suggest_engine: str = "auto",
                affinity: bool = False,
                csrf: str = "",
                error: str = "",
                auth_enabled: bool = False) -> str:
    def _group(specs: list[Spec]) -> str:
        out = []
        for spec in specs:
            checked = " checked" if spec.name in engines_on else ""
            rec = spec.name in RECOMMENDED
            chip = ' <span class="rec">recommended</span>' if rec else ""
            cls = ' class="is-rec"' if rec else ""
            out.append(f"""<label{cls}><input type="checkbox" name="engines" value="{escape(spec.name)}"{checked}>
      {escape(spec.label)}{chip}<span class="sub">{escape(spec.blurb)}</span></label>""")
        return "".join(out) or '<p class="sub" style="margin:6px 0 0">None available.</p>'

    fast_specs = [s for s in engines if s.tier != "deep"]
    deep_specs = [s for s in engines if s.tier == "deep"]
    fast_tip = ("Indexed web search. Queries a search index and returns links in well under a "
                "second, so these run on every search.")
    deep_tip = ("Agentic retrieval. These read pages before they answer, so a cold call takes "
                "several seconds. They run only when the fast engines come up short, unless you "
                "choose \u201calways\u201d under Search.")

    theme_sel = "".join(
        f'<label><input type="radio" name="theme" value="{v}"'
        f'{" checked" if theme == v else ""}> {lbl}</label>'
        for v, lbl in (("", "System"), ("light", "Light"), ("dark", "Dark")))
    ss_sel = "".join(
        f'<option value="{v}"{" selected" if ss == v else ""}>{v.title()}</option>'
        for v in ("off", "moderate", "strict"))
    per_sel = "".join(
        f'<option value="{n}"{" selected" if per == n else ""}>{n} per page</option>'
        for n in (10, 20, 30))
    answer_engines = answer_engines or []
    answer_sel = "".join(
        f'<option value="{escape(s.name)}"{" selected" if answer_engine == s.name else ""}>'
        f'{escape(s.label)}</option>' for s in answer_engines)
    if not answer_engines:
        answer_sel = '<option value="">No supported API key</option>'

    suggest_any = True
    suggest_hint = "via DuckDuckGo (free), local history" + (
        ", Google (Serper), or Brave" if (serper_available and brave_available)
        else ", or Google (Serper)" if serper_available
        else ", or Brave" if brave_available else ""
    )
    suggest_choices: list[tuple[str, str]] = [
        ("auto", "Auto (DuckDuckGo + local history)"),
        ("ddg", "DuckDuckGo (free, no key)"),
    ]
    if serper_available:
        suggest_choices.append(("serper", "Google (Serper)"))
    if brave_available:
        suggest_choices.append(("brave", "Brave"))
    suggest_choices.append(("local", "Local query history only (0 API calls)"))
    s_opts = "".join(
        f'<option value="{v}"{" selected" if suggest_engine == v else ""}>{lbl}</option>'
        for v, lbl in suggest_choices
    )
    suggest_eng_row = f'<label>Suggestions engine <span class="sub"><select name="suggest_engine">{s_opts}</select></span></label>'

    err_html = f'<p class="warn" style="margin:0 0 14px">{escape(error)}</p>' if error else ""
    body = f"""<header class="top"><div class="wrap inner">
  <a class="brand" href="/"><svg class="mk" viewBox="0 0 512 512" aria-hidden="true"><path d="M96 112H416L384 160H128Z"/><path d="M128 160H176L164 400H120Z"/><path d="M232 160H280L276 400H236Z"/><path d="M336 160H384L392 400H348Z"/></svg>trivet</a>
  {_search_form(q, suggest=suggest and (suggest_any or suggest_engine == "local"))}
  {_nav(auth_enabled, skip="preferences")}
</div></header>
<div class="wrap"><form class="prefs" action="/preferences" method="post">
  {_settings_tabs("preferences")}
  <input type="hidden" name="csrf" value="{escape(csrf)}">
  <h1>Preferences</h1>
  {err_html}
  <fieldset><legend>Engines</legend>
    <div class="egroup"><h2 class="egt">Fast engines
      <span class="help" tabindex="0" role="note" aria-label="What fast engines are: {escape(fast_tip)}">?<span class="tip">{escape(fast_tip)}</span></span>
    </h2>{_group(fast_specs)}
      <p class="reco"><b>Start here:</b> {', '.join(escape(s.label) for s in fast_specs if s.name in RECOMMENDED)}.
        {escape(RECOMMENDED_NOTE)}<span class="caveat">{escape(RECOMMENDED_CAVEAT)}</span></p></div>
    <div class="egroup"><h2 class="egt">Deep engines
      <span class="help" tabindex="0" role="note" aria-label="What deep engines are: {escape(deep_tip)}">?<span class="tip">{escape(deep_tip)}</span></span>
    </h2>{_group(deep_specs)}</div>
    <input type="hidden" name="save" value="1">
    {f'<input type="hidden" name="q" value="{escape(q)}">' if q else ''}
  </fieldset>
  <fieldset><legend>Appearance</legend>
    <label>Theme</label><div style="display:flex;gap:16px">{theme_sel}</div>
  </fieldset>
  <fieldset><legend>Search</legend>
    <label>Safesearch <span class="sub"><select name="ss">{ss_sel}</select></span></label>
    <label>Results <span class="sub"><select name="per">{per_sel}</select></span></label>
    <label><input type="checkbox" name="newtab" value="1"{' checked' if new_tab else ''}>
      Open results in a new tab</label>
    <label class="suggest-pref"><input type="checkbox" name="suggest" value="1"{' checked' if suggest and suggest_any else ''}{'' if suggest_any else ' disabled'}>
      Live search suggestions <span class="sub">{escape(suggest_hint)}</span></label>
    {suggest_eng_row}
    <label class="suggest-pref"><input type="checkbox" name="answer" value="1"{' checked' if answer and answer_engines else ''}{'' if answer_engines else ' disabled'}>
      Quick answer <span class="sub">{'end a query with ?' if answer_engines else 'requires a supported API key'}</span></label>
    <label>Answer engine <span class="sub"><select name="answer_engine"{'' if answer_engines else ' disabled'}>{answer_sel}</select></span></label>
    <label>Deep engines <span class="sub"><select name="deep">
      <option value="auto"{' selected' if deep != "always" else ''}>only when needed</option>
      <option value="always"{' selected' if deep == "always" else ''}>always</option>
    </select></span></label>
    <label class="suggest-pref"><input type="checkbox" name="affinity" value="1"{' checked' if affinity else ''}>
      Personal click affinity <span class="sub">gently boost domains you frequently click (<a href="/stats/feedback">inspect</a>)</span></label>
  </fieldset>
  <button type="submit">Save preferences</button>
  <p class="sub" style="margin:8px 0 0;font-size:12px">Saved preferences sync to this Trivet instance so new browsers inherit your defaults.</p>
  <p class="sub" style="margin:6px 0 0;font-size:12px">Keyboard shortcuts on results: <span class="kbd">/</span> search · <span class="kbd">j</span>/<span class="kbd">k</span> move · <span class="kbd">Enter</span>/<span class="kbd">o</span> open · <span class="kbd">1</span>/<span class="kbd">2</span>/<span class="kbd">3</span> tabs.</p>
</form>
{"" if not firefox_urls else f'''<details class="browser-setup">
  <summary>Firefox / browser search engine URLs</summary>
  <p class="sub">Use the address bar + button via OpenSearch, or paste these into Firefox Settings → Search → Add:</p>
  <div class="burl"><span>Search URL</span><code>{escape(firefox_urls[0])}</code></div>
  {f'<div class="burl"><span>Suggestions URL</span><code>{escape(firefox_urls[1])}</code></div>' if firefox_urls[1] else '<p class="sub">Suggestions URL requires a Serper or Brave API key.</p>'}
</details>'''}
</div>"""
    extra = """
.browser-setup{margin-top:14px;font-size:12.5px;color:var(--muted);border-top:1px solid var(--line);padding-top:10px}
.browser-setup summary{cursor:pointer;color:var(--fg);font-weight:500}
.browser-setup .sub{display:block;margin:6px 0 8px}
.browser-setup .burl{display:flex;flex-direction:column;gap:3px;margin:6px 0}
.browser-setup .burl span{font-size:11px;text-transform:uppercase;letter-spacing:.04em}
.browser-setup code{display:block;padding:6px 8px;border:1px solid var(--line);border-radius:7px;
  background:var(--field);color:var(--fg);font-size:12px;word-break:break-all;user-select:all}
.prefs .suggest-pref{flex-wrap:wrap}
.prefs .suggest-pref .sub{flex:1 1 auto;text-align:right}
@media (max-width:480px){
  .prefs .suggest-pref .sub{flex-basis:100%;margin-left:22px;text-align:left}
}
.egroup{margin:4px 0 10px}
.egt{position:relative;display:flex;align-items:center;gap:7px;font-size:12px;font-weight:600;
  letter-spacing:.06em;text-transform:uppercase;color:var(--muted);margin:12px 0 2px}
.egroup:first-of-type .egt{margin-top:2px}
/* hover *and* focus, so a keyboard or a finger can open it too */
.help{position:relative;display:inline-flex;align-items:center;justify-content:center;
  width:16px;height:16px;border:1px solid var(--line);border-radius:50%;
  font-size:11px;font-weight:700;line-height:1;color:var(--muted);cursor:help;
  text-transform:none;letter-spacing:0;flex:0 0 auto}
.help:hover,.help:focus{border-color:var(--accent);color:var(--fg);outline:none}
.help .tip{position:absolute;top:150%;left:0;z-index:20;width:min(280px,78vw);
  visibility:hidden;opacity:0;transition:opacity .12s;padding:9px 11px;border-radius:9px;
  background:var(--card);border:1px solid var(--line);box-shadow:0 8px 24px rgba(0,0,0,.18);
  font-size:12px;font-weight:400;letter-spacing:0;text-transform:none;color:var(--fg);
  line-height:1.45;white-space:normal}
.help:hover .tip,.help:focus .tip{visibility:visible;opacity:1}
.rec{font-size:10px;font-weight:600;letter-spacing:.04em;text-transform:uppercase;
  color:var(--accent);border:1px solid color-mix(in srgb, var(--accent) 45%, transparent);
  border-radius:99px;padding:1px 6px;margin-left:2px;vertical-align:1px}
.reco{margin:8px 0 2px;padding:8px 11px;border-left:2px solid var(--accent);
  background:color-mix(in srgb, var(--accent) 7%, transparent);border-radius:0 8px 8px 0;
  font-size:12.5px;color:var(--muted);line-height:1.5}
.reco b{color:var(--fg)}
.reco .caveat{display:block;margin-top:4px;opacity:.85;font-size:11.5px}
/* tie the callout to the rows it talks about */
.prefs label.is-rec{background:color-mix(in srgb, var(--accent) 5%, transparent);
  border-radius:7px;padding-left:6px;margin-left:-6px}
/* on a phone the icon sits after the heading text, so a tip pinned to it would run
   off the right edge: drop the anchor to the whole heading and let the tip span it */
@media (max-width:640px){
  .prefs select{max-width:52vw}
  .prefs label{flex-wrap:wrap}
  .help{position:static}
  .help .tip{left:0;right:0;width:auto;max-width:none}
}
"""
    return layout("Preferences · trivet", body, theme).replace("</style>", extra + "</style>")


def keys_page(engines: list[Spec], status: dict[str, dict], can_store: bool,
              csrf: str, message: str = "", theme: str = "",
              suggest: bool = False, *, health: dict[str, dict] | None = None,
              breakers: dict[str, dict | None] | None = None,
              is_error: bool = False, auth_enabled: bool = False) -> str:
    """API keys: write-only in the UI, encrypted at rest by secrets_store."""
    health = health or {}
    breakers = breakers or {}

    def row(spec: Spec) -> str:
        key_name = spec.env[0] if spec.env else ""
        info = status.get(key_name)
        if info:
            if info.get("readable", True):
                state = (f'<span class="kstate ok">set ···{escape(info["last4"])}</span>'
                         f'<span class="ksub">{_human_age(time.time() - info["updated_at"])} ago</span>')
            else:
                state = (f'<span class="kstate off">unreadable ···{escape(info["last4"])}</span>'
                         f'<span class="kcool">re-save key (secret rotated)</span>')
        else:
            state = '<span class="kstate off">not set</span>'
        br = breakers.get(spec.name)
        hl = health.get(spec.name)
        if br:
            mins = max(1, (int(br.get("remaining_s", 60)) + 59) // 60)
            state += f'<span class="kcool">cooldown {mins}m · {escape(str(br.get("reason", "errors")))}</span>'
        elif hl:
            state += f'<span class="ksub">{hl["success"]}% ok · {hl["p50"]}ms p50</span>'
        disabled = "" if can_store else " disabled"
        remove = (f'<button class="kdel" name="action" value="delete" formnovalidate'
                  f' onclick="return confirm(\'Remove this key? The engine stops working '
                  f'until a new one is saved.\')"{disabled}>Remove</button>'
                  if info else "")
        test_btn = '<button class="ktest" name="action" value="test" formnovalidate title="Run a live 1-result probe and clear any cooldown">Test</button>'
        return f"""<form class="krow" method="post" action="/settings/keys" autocomplete="off">
      <input type="hidden" name="csrf" value="{escape(csrf)}">
      <input type="hidden" name="key" value="{escape(key_name)}">
      <div class="kname"><b>{escape(spec.label)}</b>
        <span class="ksub">{escape(spec.tier)} · {escape(key_name)}</span></div>
      <div class="kstate-cell">{state}</div>
      <input class="kinput" type="text" name="value" placeholder="paste key"
             aria-label="API key for {escape(spec.label)}"
             autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false"
             data-1p-ignore data-bwignore data-lpignore="true"
             data-protonpass-ignore="true" data-form-type="other" required{disabled}>
      <div class="kacts"><button name="action" value="save"{disabled}>Save</button>{test_btn}{remove}</div>
    </form>"""

    rows = "".join(row(s) for s in engines)
    banner = ""
    if not can_store:
        banner = ('<p class="warn">Storage is disabled: no <code>TRIVET_SECRET_KEY</code> is set. '
                  'Keys can still come from environment variables or a <code>.env</code> file.</p>')
    msg_cls = "warn" if is_error else "ok-msg"
    msg = f'<p class="{msg_cls}">{escape(message)}</p>' if message else ""
    body = f"""<header class="top"><div class="wrap inner">
  <a class="brand" href="/"><svg class="mk" viewBox="0 0 512 512" aria-hidden="true"><path d="M96 112H416L384 160H128Z"/><path d="M128 160H176L164 400H120Z"/><path d="M232 160H280L276 400H236Z"/><path d="M336 160H384L392 400H348Z"/></svg>trivet</a>
  {_search_form("", suggest=suggest)}
  {_nav(auth_enabled)}
</div></header>
<div class="wrap"><div class="prefs" style="max-width:760px">
  {_settings_tabs("keys")}
  <h1>API keys</h1>
  <p style="color:var(--muted);font-size:13px;margin-top:-6px">
  Keys are encrypted with AES-256-GCM before they touch the database, and the page
  only ever shows the last four characters. Leaving a field blank changes nothing.</p>
  {banner}{msg}
  <div class="keys">{rows}</div>
  <p style="color:var(--muted);font-size:12px;margin-top:16px">
  An engine appears in Preferences as soon as its key is saved. Keys set here win over
  a <code>.env</code> file; an exported environment variable wins over both.</p>
</div></div>"""
    extra = """
.keys{display:flex;flex-direction:column;gap:10px;margin-top:12px}
.krow{display:grid;grid-template-columns:1.1fr .9fr 1.4fr auto;gap:10px;align-items:center;
  border:1px solid var(--line);border-radius:10px;padding:10px 12px;margin:0}
.kname{display:flex;flex-direction:column;gap:2px}
.ksub{color:var(--muted);font-size:11px;font-family:ui-monospace,SFMono-Regular,monospace}
.kstate-cell{display:flex;flex-direction:column;gap:2px}
.kstate{font-size:12.5px;font-variant-numeric:tabular-nums}
.kstate.ok{color:var(--fg)}
.kstate.off{color:var(--muted)}
.kcool{color:var(--danger);font-size:11px;font-family:ui-monospace,SFMono-Regular,monospace}
.kinput{width:100%;min-width:0;border:1px solid var(--line);border-radius:7px;
  background:var(--field);color:var(--fg);padding:7px 9px;font:inherit;font-size:13px;
  -webkit-text-security:disc}
.kacts{display:flex;gap:6px}
.krow button{border:1px solid var(--line);background:var(--chip);color:var(--fg);
  border-radius:7px;padding:6px 10px;font:inherit;font-size:12.5px;cursor:pointer}
.krow button[value=save]{background:var(--accent);border-color:var(--accent);color:var(--accent-fg);font-weight:600}
.kdel{color:var(--danger);border-color:color-mix(in srgb, var(--danger) 40%, transparent)}
.warn{margin:10px 0 0;padding:9px 11px;border-left:2px solid #b45309;border-radius:0 8px 8px 0;
  background:color-mix(in srgb, #b45309 10%, transparent);font-size:12.5px;color:var(--muted)}
.ok-msg{margin:10px 0 0;padding:9px 11px;border-left:2px solid var(--accent);border-radius:0 8px 8px 0;
  background:color-mix(in srgb, var(--accent) 8%, transparent);font-size:12.5px}
@media (max-width:640px){
  .krow{grid-template-columns:1fr;gap:8px}
  .kacts{justify-content:flex-start}
}
"""
    return layout("API keys · trivet", body, theme).replace("</style>", extra + "</style>")


def domains_page(rules: list[dict], csrf: str, message: str = "", error: str = "",
                 theme: str = "", suggest: bool = False,
                 auth_enabled: bool = False) -> str:
    """Personal domain ranking rules: block, lower, raise, pin + import/export."""
    action_opts = "".join(
        f'<option value="{a}">{escape(domains.ACTION_LABELS[a])}</option>'
        for a in domains.VALID_ACTIONS
    )

    def _row(r: dict) -> str:
        dom = r["domain"]
        act = r["action"]
        note = r.get("note") or ""
        opts = "".join(
            f'<option value="{a}"{" selected" if act == a else ""}>'
            f'{escape(domains.ACTION_LABELS[a])}</option>'
            for a in domains.VALID_ACTIONS
        )
        return f"""<div class="drow">
      <div class="dinfo">
        <b>{escape(dom)}</b>
        <span class="dtag" data-act="{escape(act)}">{escape(domains.ACTION_LABELS.get(act, act))}</span>
        {f'<span class="dnote">{escape(note)}</span>' if note else ''}
      </div>
      <div class="dcontrols">
        <form method="post" action="/settings/domains" class="dinline">
          <input type="hidden" name="csrf" value="{escape(csrf)}">
          <input type="hidden" name="mode" value="save">
          <input type="hidden" name="domain" value="{escape(dom)}">
          <input type="hidden" name="note" value="{escape(note)}">
          <select name="action" aria-label="Action for {escape(dom)}">{opts}</select>
          <button type="submit">Update</button>
        </form>
        <form method="post" action="/settings/domains" class="dinline">
          <input type="hidden" name="csrf" value="{escape(csrf)}">
          <input type="hidden" name="mode" value="delete">
          <input type="hidden" name="domain" value="{escape(dom)}">
          <button type="submit" class="kdel">Remove</button>
        </form>
      </div>
    </div>"""

    rule_rows = "".join(_row(r) for r in rules) or (
        '<p class="empty">No personal domain rules yet. Use the ··· menu on any search '
        'result or add a domain above.</p>'
    )
    msg_html = f'<p class="ok-msg">{escape(message)}</p>' if message else ""
    err_html = f'<p class="warn">{escape(error)}</p>' if error else ""

    body = f"""<header class="top"><div class="wrap inner">
  <a class="brand" href="/"><svg class="mk" viewBox="0 0 512 512" aria-hidden="true"><path d="M96 112H416L384 160H128Z"/><path d="M128 160H176L164 400H120Z"/><path d="M232 160H280L276 400H236Z"/><path d="M336 160H384L392 400H348Z"/></svg>trivet</a>
  {_search_form("", suggest=suggest)}
  {_nav(auth_enabled)}
</div></header>
<div class="wrap"><div class="prefs" style="max-width:760px">
  {_settings_tabs("domains")}
  <h1>Personal domains</h1>
  <p style="color:var(--muted);font-size:13px;margin-top:-6px">
  Block, lower, raise, or pin domains across Web, News, and Images. Rules apply at
  ranking time, so changes take effect immediately even on cached queries.</p>
  {msg_html}{err_html}
  <form class="dadd" method="post" action="/settings/domains">
    <input type="hidden" name="csrf" value="{escape(csrf)}">
    <input type="hidden" name="mode" value="save">
    <input type="text" name="domain" placeholder="example.com or *://*.example.com/*"
           aria-label="Domain name" required>
    <select name="action" aria-label="Rule action">{action_opts}</select>
    <input type="text" name="note" placeholder="Optional note" aria-label="Optional note">
    <button type="submit" class="primary">Add rule</button>
  </form>
  <div class="dlist">{rule_rows}</div>
  <details class="io">
    <summary>Import &amp; export (JSON or uBlacklist)</summary>
    <div class="iobody">
      <div class="export-row">
        <a class="btnlink" href="/settings/domains/export?fmt=json">Export JSON</a>
        <a class="btnlink" href="/settings/domains/export?fmt=ublacklist">Export uBlacklist (.txt)</a>
      </div>
      <form method="post" action="/settings/domains" class="impform">
        <input type="hidden" name="csrf" value="{escape(csrf)}">
        <input type="hidden" name="mode" value="import">
        <label style="display:flex;align-items:center;gap:8px;font-size:13px;margin-bottom:6px">
          <span>Default action for plain/uBlacklist lines:</span>
          <select name="default_action">{action_opts}</select>
        </label>
        <textarea name="bulk" rows="6" placeholder="Paste Trivet JSON, one domain per line, or uBlacklist lines (*://*.pinterest.com/*)"></textarea>
        <div><button type="submit" class="primary">Import rules</button></div>
      </form>
    </div>
  </details>
  <p style="margin-top:18px;font-size:13px;display:flex;gap:14px;flex-wrap:wrap">
    <a href="/preferences">← Preferences</a>
    <a href="/settings/capsules">Capsules →</a>
    <a href="/settings/keys">API keys →</a>
  </p>
</div></div>"""

    extra = """
.dadd{display:grid;grid-template-columns:1.4fr .8fr 1fr auto;gap:8px;margin:14px 0 18px;align-items:center}
.dadd input,.dadd select,.dinline select,.impform textarea,.impform select{
  border:1px solid var(--line);border-radius:7px;background:var(--field);color:var(--fg);
  padding:7px 9px;font:inherit;font-size:13px;min-width:0}
.dadd button,.dcontrols button,.impform button{border:1px solid var(--line);background:var(--chip);
  color:var(--fg);border-radius:7px;padding:7px 11px;font:inherit;font-size:12.5px;cursor:pointer}
.dadd button.primary,.impform button.primary{background:var(--accent);border-color:var(--accent);
  color:var(--accent-fg);font-weight:600}
.dlist{display:flex;flex-direction:column;gap:8px}
.drow{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;
  border:1px solid var(--line);border-radius:10px;padding:9px 12px}
.dinfo{display:flex;align-items:center;gap:8px;flex-wrap:wrap;min-width:0}
.dtag{font-size:11px;border-radius:99px;padding:1px 8px;border:1px solid var(--line);color:var(--muted)}
.dtag[data-act="block"]{color:var(--danger);border-color:color-mix(in srgb,var(--danger) 45%,transparent)}
.dtag[data-act="pin"],.dtag[data-act="raise"]{color:var(--ok);border-color:color-mix(in srgb,var(--ok) 45%,transparent)}
.dtag[data-act="lower"]{color:var(--warn);border-color:color-mix(in srgb,var(--warn) 40%,transparent)}
.dnote{font-size:12px;color:var(--muted)}
.dcontrols{display:flex;gap:6px;align-items:center}
.dinline{display:flex;gap:6px;align-items:center;margin:0}
.kdel{color:var(--danger);border-color:color-mix(in srgb,var(--danger) 40%,transparent)}
.empty{color:var(--muted);font-size:13px;padding:10px 0}
.io{margin-top:20px;border:1px solid var(--line);border-radius:10px;padding:10px 13px}
.io summary{cursor:pointer;font-size:13.5px;font-weight:500}
.iobody{margin-top:12px;display:flex;flex-direction:column;gap:12px}
.export-row{display:flex;gap:10px;flex-wrap:wrap}
.btnlink{display:inline-flex;align-items:center;border:1px solid var(--line);background:var(--chip);
  color:var(--fg);border-radius:7px;padding:6px 11px;font-size:12.5px;text-decoration:none}
.btnlink:hover{border-color:var(--accent);text-decoration:none}
.impform{display:flex;flex-direction:column;gap:8px}
.impform textarea{width:100%;font-family:ui-monospace,SFMono-Regular,monospace;font-size:12px}
.warn{margin:10px 0 0;padding:9px 11px;border-left:2px solid #b45309;border-radius:0 8px 8px 0;
  background:color-mix(in srgb,#b45309 10%,transparent);font-size:12.5px;color:var(--muted)}
.ok-msg{margin:10px 0 0;padding:9px 11px;border-left:2px solid var(--accent);border-radius:0 8px 8px 0;
  background:color-mix(in srgb,var(--accent) 8%,transparent);font-size:12.5px}
@media (max-width:640px){
  .dadd{grid-template-columns:1fr}
  .dadd input,.dadd select,.dinline select,.impform select{font-size:16px}
  .dadd button,.impform button{width:100%;padding:12px}
}
"""
    return layout("Personal domains · trivet", body, theme).replace("</style>", extra + "</style>")


def capsules_page(all_capsules: list, editing, csrf: str, message: str = "",
                  error: str = "", theme: str = "", suggest: bool = False,
                  base_url: str = "", smallweb_size: int = 0,
                  auth_enabled: bool = False) -> str:
    """Manage built-in Capsules (including Indie Web) and user-defined custom Capsules."""
    builtins = [c for c in all_capsules if c.builtin]
    customs = [c for c in all_capsules if not c.builtin]

    def _cap_card(c) -> str:
        status = "shown in search bar" if c.enabled else "hidden"
        next_en = "0" if c.enabled else "1"
        toggle_lbl = "Hide" if c.enabled else "Show"
        meta_bits: list[str] = [f"slug: {c.slug}"]
        if c.kind == "indie":
            meta_bits.append(
                f"{smallweb_size:,} Indie Web sites" if smallweb_size else "Indie Web directory"
            )
        else:
            if c.include_domains:
                meta_bits.append(f"{len(c.include_domains)} included")
            if c.exclude_domains:
                meta_bits.append(f"{len(c.exclude_domains)} excluded")
        if c.keywords:
            meta_bits.append(f"keywords: {c.keywords}")
        if c.time_range and c.time_range != "any":
            meta_bits.append(f"default time: {c.time_range}")
        burl = f"{base_url}/search?capsule={c.slug}&q=%s" if base_url else f"/search?capsule={c.slug}&q=%s"
        actions = [
            f'<form method="post" action="/settings/capsules" class="dinline">'
            f'<input type="hidden" name="csrf" value="{escape(csrf)}">'
            f'<input type="hidden" name="action" value="toggle">'
            f'<input type="hidden" name="slug" value="{escape(c.slug)}">'
            f'<input type="hidden" name="enabled" value="{next_en}">'
            f'<button type="submit">{toggle_lbl}</button></form>'
        ]
        if not c.builtin:
            actions.append(
                f'<a class="btnlink" href="/settings/capsules?edit={escape(c.slug)}">Edit</a>'
            )
            actions.append(
                f'<form method="post" action="/settings/capsules" class="dinline">'
                f'<input type="hidden" name="csrf" value="{escape(csrf)}">'
                f'<input type="hidden" name="action" value="delete">'
                f'<input type="hidden" name="slug" value="{escape(c.slug)}">'
                f'<button type="submit" class="kdel" '
                f'onclick="return confirm(\'Delete capsule {escape(c.name)}?\')">Delete</button></form>'
            )
        cls = "ccard" + ("" if c.enabled else " is-off")
        return f"""<div class="{cls}">
      <div class="chead">
        <div>
          <b>{escape(c.name)}</b>
          <span class="cstate">{escape(status)}</span>
        </div>
        <div class="dcontrols">{"".join(actions)}</div>
      </div>
      {f'<p class="cdesc">{escape(c.description)}</p>' if c.description else ''}
      <div class="cmeta">{escape(" · ".join(meta_bits))}</div>
      <div class="curl"><span>Bookmark / browser URL</span><code>{escape(burl)}</code></div>
    </div>"""

    builtin_html = "".join(_cap_card(c) for c in builtins)
    custom_html = "".join(_cap_card(c) for c in customs) or (
        '<p class="empty">No custom capsules yet. Create one below to scope searches to your favorite sites.</p>'
    )

    ed_name = editing.name if editing else ""
    ed_slug = editing.slug if editing else ""
    ed_desc = editing.description if editing else ""
    ed_inc = "\n".join(editing.include_domains) if editing else ""
    ed_exc = "\n".join(editing.exclude_domains) if editing else ""
    ed_kw = editing.keywords if editing else ""
    ed_time = editing.time_range if editing else ""
    time_opts = "".join(
        f'<option value="{v}"{" selected" if ed_time == v else ""}>{lbl}</option>'
        for v, lbl in (("", "Inherit preference"), ("any", "Any time"), ("day", "Past day"),
                       ("week", "Past week"), ("month", "Past month"), ("year", "Past year"))
    )
    form_title = f"Edit capsule: {editing.name}" if editing else "Create custom capsule"
    cancel_edit = ' <a href="/settings/capsules" class="btnlink">Cancel</a>' if editing else ""

    msg_html = f'<p class="ok-msg">{escape(message)}</p>' if message else ""
    err_html = f'<p class="warn">{escape(error)}</p>' if error else ""

    body = f"""<header class="top"><div class="wrap inner">
  <a class="brand" href="/"><svg class="mk" viewBox="0 0 512 512" aria-hidden="true"><path d="M96 112H416L384 160H128Z"/><path d="M128 160H176L164 400H120Z"/><path d="M232 160H280L276 400H236Z"/><path d="M336 160H384L392 400H348Z"/></svg>trivet</a>
  {_search_form("", suggest=suggest)}
  {_nav(auth_enabled)}
</div></header>
<div class="wrap"><div class="prefs" style="max-width:760px">
  {_settings_tabs("capsules")}
  <h1>Capsules</h1>
  <p style="color:var(--muted);font-size:13px;margin-top:-6px">
  Bookmarkable search scopes. Pick a capsule on the results page or add its URL as a
  browser search keyword.</p>
  {msg_html}{err_html}
  <h2 class="sect">Built-in capsules</h2>
  <div class="clist">{builtin_html}</div>
  <h2 class="sect">Custom capsules</h2>
  <div class="clist">{custom_html}</div>
  <form class="cform" method="post" action="/settings/capsules">
    <h2 class="sect" style="margin-top:0">{escape(form_title)}</h2>
    <input type="hidden" name="csrf" value="{escape(csrf)}">
    <input type="hidden" name="action" value="save">
    <div class="cgrid">
      <label class="cfield"><span>Name</span>
        <input type="text" name="name" value="{escape(ed_name)}" placeholder="e.g. Linux &amp; Homelab" required></label>
      <label class="cfield"><span>Slug (URL key)</span>
        <input type="text" name="slug" value="{escape(ed_slug)}" placeholder="auto from name"
               {'readonly' if editing else ''}></label>
    </div>
    <label class="cfield"><span>Description</span>
      <input type="text" name="description" value="{escape(ed_desc)}"
             placeholder="Short note shown on hover"></label>
    <div class="cgrid">
      <label class="cfield"><span>Include domains (one per line; supports .edu, docs.)</span>
        <textarea name="include_domains" rows="5" placeholder="archlinux.org&#10;fedoramagazine.org&#10;lwn.net">{escape(ed_inc)}</textarea></label>
      <label class="cfield"><span>Exclude domains (one per line)</span>
        <textarea name="exclude_domains" rows="5" placeholder="pinterest.com&#10;medium.com">{escape(ed_exc)}</textarea></label>
    </div>
    <div class="cgrid">
      <label class="cfield"><span>Extra keywords (optional, appended to query)</span>
        <input type="text" name="keywords" value="{escape(ed_kw)}" placeholder="e.g. self-hosted"></label>
      <label class="cfield"><span>Default time range</span>
        <select name="time_range">{time_opts}</select></label>
    </div>
    <div style="display:flex;gap:8px;align-items:center;margin-top:6px">
      <button type="submit" class="primary">{'Save changes' if editing else 'Create capsule'}</button>{cancel_edit}
    </div>
  </form>
  <p style="margin-top:18px;font-size:13px;display:flex;gap:14px;flex-wrap:wrap">
    <a href="/preferences">← Preferences</a>
    <a href="/settings/domains">Personal domains →</a>
    <a href="/settings/keys">API keys →</a>
  </p>
</div></div>"""

    extra = """
.sect{font-size:12px;font-weight:600;letter-spacing:.06em;text-transform:uppercase;
  color:var(--muted);margin:20px 0 8px}
.clist{display:flex;flex-direction:column;gap:10px}
.ccard{border:1px solid var(--line);border-radius:10px;padding:11px 13px;
  display:flex;flex-direction:column;gap:6px}
.ccard.is-off{opacity:.65}
.chead{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap}
.cstate{font-size:11px;color:var(--muted);margin-left:8px}
.cdesc{margin:0;font-size:13px;color:var(--fg);opacity:.88}
.cmeta{font-size:11.5px;color:var(--muted)}
.curl{display:flex;flex-direction:column;gap:2px;margin-top:2px}
.curl span{font-size:10.5px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}
.curl code{display:block;padding:5px 8px;border:1px solid var(--line);border-radius:7px;
  background:var(--field);color:var(--fg);font-size:11.5px;word-break:break-all;user-select:all}
.dcontrols{display:flex;gap:6px;align-items:center}
.dinline{display:inline-flex;margin:0}
.dcontrols button,.cform button{border:1px solid var(--line);background:var(--chip);color:var(--fg);
  border-radius:7px;padding:6px 10px;font:inherit;font-size:12.5px;cursor:pointer}
.cform button.primary{background:var(--accent);border-color:var(--accent);color:var(--accent-fg);font-weight:600;padding:9px 16px}
.btnlink{display:inline-flex;align-items:center;border:1px solid var(--line);background:var(--chip);
  color:var(--fg);border-radius:7px;padding:6px 10px;font-size:12.5px;text-decoration:none}
.btnlink:hover{border-color:var(--accent);text-decoration:none}
.kdel{color:var(--danger);border-color:color-mix(in srgb,var(--danger) 40%,transparent)}
.cform{margin-top:22px;border:1px solid var(--line);border-radius:10px;padding:14px 16px;
  display:flex;flex-direction:column;gap:10px}
.cgrid{display:grid;grid-template-columns:1fr 1fr;gap:10px}
.cfield{display:flex !important;flex-direction:column !important;align-items:stretch !important;
  gap:4px !important;padding:0 !important;font-size:12.5px !important}
.cfield span{color:var(--muted);font-size:12px}
.cfield input,.cfield textarea,.cfield select{border:1px solid var(--line);border-radius:7px;
  background:var(--field);color:var(--fg);padding:7px 9px;font:inherit;font-size:13px;min-width:0}
.cfield textarea{font-family:ui-monospace,SFMono-Regular,monospace;font-size:12px}
.empty{color:var(--muted);font-size:13px;padding:6px 0}
.warn{margin:10px 0 0;padding:9px 11px;border-left:2px solid #b45309;border-radius:0 8px 8px 0;
  background:color-mix(in srgb,#b45309 10%,transparent);font-size:12.5px;color:var(--muted)}
.ok-msg{margin:10px 0 0;padding:9px 11px;border-left:2px solid var(--accent);border-radius:0 8px 8px 0;
  background:color-mix(in srgb,var(--accent) 8%,transparent);font-size:12.5px}
@media (max-width:640px){
  .cgrid{grid-template-columns:1fr}
  .cfield input,.cfield select{font-size:16px}
}
"""
    return layout("Capsules · trivet", body, theme).replace("</style>", extra + "</style>")


def bangs_page(custom_bangs: list[dict], builtin_count: int, editing: dict | None,
               csrf: str, message: str = "", error: str = "", theme: str = "",
               suggest: bool = False, auth_enabled: bool = False) -> str:
    """Manage custom user !bangs that override the built-in Kagi bang dataset."""
    def _row(b: dict) -> str:
        trig = b["trigger"]
        return f"""<div class="brow">
      <div class="binfo">
        <span class="btrig">!{escape(trig)}</span>
        <b>{escape(b["name"])}</b>
        <span class="burl">{escape(b["template"])}</span>
      </div>
      <div class="dcontrols">
        <a class="btnlink" href="/settings/bangs?edit={escape(trig)}">Edit</a>
        <form method="post" action="/settings/bangs" class="dinline">
          <input type="hidden" name="csrf" value="{escape(csrf)}">
          <input type="hidden" name="action" value="delete">
          <input type="hidden" name="trigger" value="{escape(trig)}">
          <button type="submit" class="kdel"
                  onclick="return confirm('Delete custom bang !{escape(trig)}?')">Delete</button>
        </form>
      </div>
    </div>"""

    rows_html = "".join(_row(b) for b in custom_bangs) or (
        '<p class="empty">No custom bangs yet. Add shortcuts for your own sites, '
        'self-hosted services, or overrides of built-in bangs below.</p>'
    )
    ed_trig = editing["trigger"] if editing else ""
    ed_name = editing["name"] if editing else ""
    ed_tmpl = editing["template"] if editing else ""
    form_title = f"Edit !{ed_trig}" if editing else "Add custom bang"
    cancel = ' <a href="/settings/bangs" class="btnlink">Cancel</a>' if editing else ""
    msg_html = f'<p class="ok-msg">{escape(message)}</p>' if message else ""
    err_html = f'<p class="warn">{escape(error)}</p>' if error else ""

    body = f"""<header class="top"><div class="wrap inner">
  <a class="brand" href="/"><svg class="mk" viewBox="0 0 512 512" aria-hidden="true"><path d="M96 112H416L384 160H128Z"/><path d="M128 160H176L164 400H120Z"/><path d="M232 160H280L276 400H236Z"/><path d="M336 160H384L392 400H348Z"/></svg>trivet</a>
  {_search_form("", suggest=suggest)}
  {_nav(auth_enabled)}
</div></header>
<div class="wrap"><div class="prefs" style="max-width:760px">
  {_settings_tabs("bangs")}
  <h1>Custom bangs</h1>
  <p style="color:var(--muted);font-size:13px;margin-top:-6px">
  Type <code>!trigger query</code> in the search box to jump directly to a site with zero
  API cost. Custom bangs override the {builtin_count:,} built-in Kagi bangs, and typing
  <code>!</code> in the search box autocompletes both locally.</p>
  {msg_html}{err_html}
  <form class="cform" method="post" action="/settings/bangs" style="margin-top:14px">
    <h2 class="sect" style="margin-top:0">{escape(form_title)}</h2>
    <input type="hidden" name="csrf" value="{escape(csrf)}">
    <input type="hidden" name="action" value="save">
    <div class="cgrid">
      <label class="cfield"><span>Trigger (without !)</span>
        <input type="text" name="trigger" value="{escape(ed_trig)}" placeholder="e.g. notes or hn"
               {'readonly' if editing else ''} required></label>
      <label class="cfield"><span>Label</span>
        <input type="text" name="name" value="{escape(ed_name)}" placeholder="e.g. My Notes" required></label>
    </div>
    <label class="cfield"><span>URL template (use <code>%s</code> or <code>{{{{{{s}}}}}}</code> for the query)</span>
      <input type="url" name="template" value="{escape(ed_tmpl)}"
             placeholder="https://hn.algolia.com/?q=%s" required></label>
    <div style="display:flex;gap:8px;align-items:center;margin-top:4px">
      <button type="submit" class="primary">{'Save changes' if editing else 'Save bang'}</button>{cancel}
    </div>
  </form>
  <h2 class="sect">Your custom bangs ({len(custom_bangs)})</h2>
  <div class="blist">{rows_html}</div>
  <p style="margin-top:18px;font-size:13px;display:flex;gap:14px;flex-wrap:wrap">
    <a href="/preferences">← Preferences</a>
    <a href="/settings/capsules">Capsules →</a>
    <a href="/settings/domains">Personal domains →</a>
  </p>
</div></div>"""

    extra = """
.sect{font-size:12px;font-weight:600;letter-spacing:.06em;text-transform:uppercase;
  color:var(--muted);margin:20px 0 8px}
.blist{display:flex;flex-direction:column;gap:8px}
.brow{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;
  border:1px solid var(--line);border-radius:10px;padding:10px 12px}
.binfo{display:flex;align-items:center;gap:9px;flex-wrap:wrap;min-width:0;flex:1}
.btrig{font-family:ui-monospace,SFMono-Regular,monospace;font-size:12.5px;font-weight:600;
  color:var(--accent);background:color-mix(in srgb,var(--accent) 11%,transparent);
  border-radius:6px;padding:2px 7px}
.burl{font-family:ui-monospace,SFMono-Regular,monospace;font-size:11.5px;color:var(--muted);
  word-break:break-all}
.dcontrols{display:flex;gap:6px;align-items:center}
.dinline{display:inline-flex;margin:0}
.dcontrols button,.cform button{border:1px solid var(--line);background:var(--chip);color:var(--fg);
  border-radius:7px;padding:6px 10px;font:inherit;font-size:12.5px;cursor:pointer}
.cform button.primary{background:var(--accent);border-color:var(--accent);color:var(--accent-fg);font-weight:600;padding:9px 16px}
.btnlink{display:inline-flex;align-items:center;border:1px solid var(--line);background:var(--chip);
  color:var(--fg);border-radius:7px;padding:6px 10px;font-size:12.5px;text-decoration:none}
.btnlink:hover{border-color:var(--accent);text-decoration:none}
.kdel{color:var(--danger);border-color:color-mix(in srgb,var(--danger) 40%,transparent)}
.cform{border:1px solid var(--line);border-radius:10px;padding:14px 16px;
  display:flex;flex-direction:column;gap:10px}
.cgrid{display:grid;grid-template-columns:1fr 1fr;gap:10px}
.cfield{display:flex !important;flex-direction:column !important;align-items:stretch !important;
  gap:4px !important;padding:0 !important;font-size:12.5px !important}
.cfield span{color:var(--muted);font-size:12px}
.cfield input{border:1px solid var(--line);border-radius:7px;background:var(--field);
  color:var(--fg);padding:7px 9px;font:inherit;font-size:13px;min-width:0}
.empty{color:var(--muted);font-size:13px;padding:6px 0}
.warn{margin:10px 0 0;padding:9px 11px;border-left:2px solid #b45309;border-radius:0 8px 8px 0;
  background:color-mix(in srgb,#b45309 10%,transparent);font-size:12.5px;color:var(--muted)}
.ok-msg{margin:10px 0 0;padding:9px 11px;border-left:2px solid var(--accent);border-radius:0 8px 8px 0;
  background:color-mix(in srgb,var(--accent) 8%,transparent);font-size:12.5px}
@media (max-width:640px){
  .cgrid{grid-template-columns:1fr}
  .cfield input{font-size:16px}
}
"""
    return layout("Custom bangs · trivet", body, theme).replace("</style>", extra + "</style>")


def about(engines: list[Spec], theme: str = "", suggest: bool = False,
          auth_enabled: bool = False) -> str:
    def caps(s: Spec) -> str:
        bits = []
        if s.image_fn is not None:
            bits.append("images")
        if s.news_fn is not None:
            bits.append("news")
        if s.time_range:
            bits.append("time filter")
        if s.safesearch:
            bits.append("safe search")
        return ", ".join(bits) if bits else "—"

    rows = "".join(
        f"<tr><td><b>{escape(s.label)}</b></td><td>{escape(s.blurb)}</td>"
        f"<td>{escape(caps(s))}</td></tr>"
        for s in engines)
    body = f"""<header class="top"><div class="wrap inner">
  <a class="brand" href="/"><svg class="mk" viewBox="0 0 512 512" aria-hidden="true"><path d="M96 112H416L384 160H128Z"/><path d="M128 160H176L164 400H120Z"/><path d="M232 160H280L276 400H236Z"/><path d="M336 160H384L392 400H348Z"/></svg>trivet</a>
  {_search_form("", suggest=suggest)}
  {_nav(auth_enabled, skip="about")}
</div></header>
<div class="wrap"><div class="prefs">
  <h1>About <span class="sub" style="font-size:12px">{escape(VERSION)}</span></h1>
  <p>A search engine for humans. Each query fans out to independent search
  APIs, and the results are fused with Reciprocal Rank Fusion: an ordering built
  from each engine's ranks, not from scores that are not comparable between
  vendors. A result several engines agree on outranks a single engine's top hit.</p>
  <table style="width:100%;border-collapse:collapse;font-size:13.5px">{rows}</table>
  <p style="color:var(--muted);font-size:12.5px;margin-top:18px">
  Duplicate URLs are collapsed before ranking. Syndicated copies of the same
  article are noted under the result, not merged away.</p>
</div></div>"""
    return layout("About · trivet", body, theme)


def opensearch_xml(base: str, suggest_url: str = "") -> str:
    escaped_base = escape(base)
    suggest_tag = (
        f'\n  <Url type="application/x-suggestions+json" template="{escape(suggest_url)}"/>'
        if suggest_url else ""
    )
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<OpenSearchDescription xmlns="http://a9.com/-/spec/opensearch/1.1/">\n'
        '  <ShortName>trivet</ShortName>\n'
        '  <Description>Trivet over agentic search indexes</Description>\n'
        f'  <Url type="text/html" template="{escaped_base}/search?q={{searchTerms}}"/>'
        f'{suggest_tag}\n'
        f'  <Image height="16" width="16" type="image/svg+xml">{escaped_base}/favicon.svg</Image>\n'
        '  <InputEncoding>UTF-8</InputEncoding>\n'
        '</OpenSearchDescription>'
    )


OPENSEARCH = """<?xml version="1.0" encoding="UTF-8"?>
<OpenSearchDescription xmlns="http://a9.com/-/spec/opensearch/1.1/">
  <ShortName>trivet</ShortName>
  <Description>Trivet over agentic search indexes</Description>
  <Url type="text/html" template="{base}/search?q={{searchTerms}}"/>
  <InputEncoding>UTF-8</InputEncoding>
</OpenSearchDescription>"""

FAVICON = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" fill="#1a4fd6"><path d="M4 7H28L26 10H6Z"/><path d="M8 10H13L12 26H7Z"/><path d="M14 10H18V26H14Z"/><path d="M19 10H24L25 26H20Z"/></svg>"""
