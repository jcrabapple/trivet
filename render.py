"""HTML rendering for the human-facing search UI.

Server-rendered on purpose: the page works with JS off, every result state is a
URL you can bookmark or share, and there is no build step.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import math
import os
import re
import time
from datetime import datetime, timezone
from email.utils import format_datetime, parsedate_to_datetime
from html import escape
from urllib.parse import urlencode, urlsplit

from _version import __version__ as VERSION
import capsules
import domains
from merge import MergedHit
from providers import (BY_NAME, CAPABILITY_LABELS, CAPABILITY_MODES, SPECS,
                       EngineResult, RECOMMENDED, RECOMMENDED_CAVEAT,
                       RECOMMENDED_NOTE, Spec, fmt_news_age, fmt_video_age,
                       spec_capabilities, specs_for_capability,
                       supports_capability)
import smallweb
import thumb_proxy

TIME_LABELS = (("any", "Any time"), ("day", "Past day"), ("week", "Past week"),
               ("month", "Past month"), ("year", "Past year"))

CSS = """
:root{
  --bg:#fff; --fg:#1b1d21; --muted:#59606d; --line:#e3e6ea; --field:#fff;
  --card:#f8f9fb; --link:#1a4fd6; --visited:#6b3fb5; --chip:#f3f5f8;
  --accent:#1a4fd6; --accent-fg:#fff; --warn:#b45309; --danger:#b42318; --ok:#127a4b;
  --focus-ring:var(--accent); --focus-width:2px; --focus-offset:2px;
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
a{color:var(--link);text-decoration:underline;text-underline-offset:2px}
a:hover{text-decoration:underline}
a:visited{color:var(--visited)}
a:focus-visible,button:focus-visible,input:focus-visible,select:focus-visible,
textarea:focus-visible,summary:focus-visible,[tabindex]:not([tabindex="-1"]):focus-visible{
  outline:var(--focus-width) solid var(--focus-ring);outline-offset:var(--focus-offset)
}
.wrap{max-width:860px;margin:0 auto;padding:0 18px}
.sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;
  clip:rect(0,0,0,0);white-space:nowrap;border:0}
.skip-link{position:fixed;top:-100px;left:12px;z-index:1000;
  padding:8px 14px;border-radius:8px;background:var(--accent);color:var(--accent-fg);
  font-size:13.5px;font-weight:600;text-decoration:none;
  box-shadow:0 4px 14px rgba(0,0,0,.2)}
.skip-link:visited{color:var(--accent-fg)}
.skip-link:focus,.skip-link:focus-visible{top:10px;outline:2px solid var(--fg);outline-offset:2px;
  text-decoration:none}
main:focus-visible{outline:var(--focus-width) solid var(--focus-ring);outline-offset:var(--focus-offset)}
form.search{display:flex;align-items:center}
form.search .sb{position:relative;display:flex;align-items:center;flex:1;min-width:0}
form.search input[type=search]{flex:1;background:var(--field);
  border:1px solid color-mix(in srgb,var(--fg) 15%,transparent);
  color:var(--fg);padding:11px 44px 11px 16px;border-radius:24px;font-size:15px;
  min-width:0;transition:border-color .12s}
form.search input[type=search]:focus{border-color:var(--accent)}
form.search button{position:absolute;right:5px;width:34px;height:34px;padding:0;
  display:inline-flex;align-items:center;justify-content:center;
  background:transparent;border:0;border-radius:50%;color:var(--muted);cursor:pointer}
form.search button:hover,form.search button:focus-visible{color:var(--accent);
  background:color-mix(in srgb,var(--accent) 10%,transparent)}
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
  font-family:ui-monospace,SFMono-Regular,Cascadia Mono,Roboto Mono,Liberation Mono,DejaVu Sans Mono,monospace;text-decoration:none}
.brand .mk{width:1.05em;height:1.05em;fill:var(--accent);flex:0 0 auto}
.brand:hover{text-decoration:none}
.brand span{color:var(--accent)}
.home .brand .mk{width:1em;height:1em}
header.top{border-bottom:1px solid var(--line);padding:14px 0}
header.top.has-tabs{padding-bottom:0}
header.top .inner{display:flex;gap:18px;align-items:center}
header.top form.search{flex:1}
header.top .nav{display:flex;gap:14px;font-size:13px;color:var(--muted);white-space:nowrap}
header.top .nav a{color:var(--muted);text-decoration:none}
header.top .nav a:hover{color:var(--fg);text-decoration:none}
header.top .nav a.on{color:var(--accent);font-weight:600}
.tabs{display:flex;gap:22px;margin-top:10px;font-size:13.5px}
.tabs a{padding:4px 2px 9px;color:var(--muted);border-bottom:2px solid transparent;
  margin-bottom:-1px;font-weight:500;text-decoration:none}
.tabs a:hover{color:var(--fg);text-decoration:none}
.tabs a.on{color:var(--accent);border-bottom-color:var(--accent);font-weight:600}
.home{padding:16vh 0 0;text-align:center}
.home .brand{font-size:38px;display:block;margin-bottom:6px}
.home .tag{color:var(--muted);font-size:14px;font-weight:400;margin:0 0 26px}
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
.setup-banner{max-width:520px;margin:18px auto 0;padding:10px 14px;border-radius:10px;
  border:1px solid color-mix(in srgb,var(--warn) 38%,var(--line));
  border-left:3px solid var(--warn);
  background:color-mix(in srgb,var(--warn) 8%,var(--bg));
  font-size:13px;line-height:1.45;color:var(--fg)}
.setup-banner a{color:var(--accent);font-weight:600;white-space:nowrap}
.status{display:grid;grid-template-columns:minmax(0,1fr) auto auto;align-items:center;
  gap:6px 10px;color:var(--muted);font-size:12px;margin:10px 0 4px}
.status-main{display:flex;align-items:baseline;flex-wrap:wrap;gap:0 6px;min-width:0}
.status .count{color:var(--muted);min-width:0}
.status .count span{white-space:nowrap}
.status .ssep{color:var(--muted);opacity:.6}
.status .hit{color:var(--ok);white-space:nowrap}
.status .refresh{position:relative;color:var(--muted);text-decoration:none;font-size:12px;
  white-space:nowrap;display:inline-flex;align-items:center;gap:3px;min-height:26px;
  padding:2px 6px;border-radius:6px}
.status .refresh:hover{color:var(--fg);background:var(--chip);text-decoration:none}
.status-tools{display:inline-flex;align-items:center;gap:10px;min-width:0}
.status .exports{display:inline-flex;align-items:center;gap:6px;white-space:nowrap}
.status .exports a{display:inline-flex;align-items:center;gap:4px;color:var(--muted);
  text-decoration:none;font-size:12px;padding:2px 3px;border-radius:4px}
.status .exports a:hover{color:var(--fg);text-decoration:none}
.status .exports svg{width:12px;height:12px;flex:0 0 auto;opacity:.75}
.status .export-sep{color:var(--muted);opacity:.55;user-select:none}
.status .status-div{display:inline-block;width:1px;height:12px;background:var(--line);flex:0 0 auto}
.status .hidden-note{color:var(--muted)}
.status .hidden-note a{color:var(--link);text-decoration:underline;text-underline-offset:2px}
.diag{display:contents}
.diag summary{position:relative;display:inline-flex;align-items:center;gap:5px;cursor:pointer;
  color:var(--muted);font-size:12px;list-style:none;white-space:nowrap;
  min-height:26px;padding:2px 8px;border:1px solid var(--line);border-radius:99px;
  background:transparent}
.diag summary::-webkit-details-marker{display:none}
.diag summary:hover,.diag[open] summary{color:var(--fg);background:var(--chip);
  border-color:color-mix(in srgb,var(--fg) 22%,var(--line))}
.diag .dtxt{font-size:12px;font-weight:500;color:inherit}
.diag .plus{display:inline-flex;align-items:center;justify-content:center;
  width:14px;height:14px;border:1px solid color-mix(in srgb,var(--fg) 22%,transparent);
  border-radius:50%;font-size:11px;line-height:1;color:var(--muted)}
.diag .plus::before{content:"+"}
.diag[open] .plus::before{content:"\u2212"}
.diag::details-content{grid-column:1 / -1;grid-row:2}
.diagbody{grid-column:1 / -1;grid-row:2;margin-top:4px;padding:10px 12px;
  border:1px solid var(--line);border-radius:9px;
  background:color-mix(in srgb,var(--chip) 60%,transparent);width:100%}
.diagline{color:var(--muted);font-size:11.5px;margin-bottom:6px}
.tgrid{display:grid;grid-template-columns:1fr auto;gap:3px 14px;font-size:12px;
  font-variant-numeric:tabular-nums}
.trow{display:contents}
.tgrid b{color:var(--fg);font-weight:600}
.tgrid .fail{color:var(--danger)}
.tgrid .skip{color:var(--muted)}
.tnote{grid-column:1 / -1;color:var(--muted);font-size:11px;margin-top:4px}
.diaglinks{display:flex;gap:14px;flex-wrap:wrap;margin-top:8px;font-size:12px}
.diaglinks a{color:var(--muted);text-decoration:none}
.diaglinks a:hover,.diaglinks a:focus-visible{color:var(--fg);text-decoration:underline}
/* compact dropdown filters: Capsule, Time, and Engines */
.filters{position:relative;display:flex;gap:7px;align-items:center;
  flex-wrap:wrap;margin:10px 0 0;padding-bottom:10px;
  border-bottom:1px solid var(--line);font-size:13px}
.filters a{text-decoration:none}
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
.fdd-foot a:hover,.fdd-foot a:focus-visible{color:var(--fg);background:transparent;text-decoration:underline}
article.res{padding:17px 0 18px;border-bottom:1px solid var(--line);transition:background .1s,box-shadow .1s}
article.res:last-of-type{border-bottom:0}
article.res.kb-active{position:relative;z-index:1;background:color-mix(in srgb,var(--accent) 7%,transparent);
  box-shadow:0 0 0 2px var(--accent),inset 3px 0 0 var(--accent);border-bottom-color:transparent;
  margin:4px -12px;padding:15px 12px 16px;border-radius:10px}
mark.hl{background:transparent;color:var(--fg);font-weight:600}
dialog.ipreview{border:1px solid var(--line);border-radius:14px;padding:14px;max-width:min(820px,94vw);
  max-height:90vh;background:var(--bg);color:var(--fg);box-shadow:0 20px 60px rgba(0,0,0,.38)}
dialog.ipreview::backdrop{background:rgba(10,12,16,.66)}
dialog.ipreview .ipimg{display:block;max-width:100%;max-height:66vh;margin:0 auto;border-radius:8px;
  object-fit:contain;background:var(--chip)}
dialog.ipreview .iphead{display:flex;align-items:center;gap:8px;margin-bottom:10px}
dialog.ipreview .iptitle{font-size:14px;font-weight:600;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;flex:1}
dialog.ipreview .ipnav,dialog.ipreview .ipclose{border:1px solid var(--line);background:var(--chip);color:var(--fg);
  border-radius:7px;padding:4px 10px;font:inherit;font-size:12.5px;cursor:pointer}
dialog.ipreview .ipnav:disabled{opacity:.45;cursor:default}
dialog.ipreview .ipnote{margin:8px 0 0;font-size:12px;color:var(--muted);text-align:center}
dialog.ipreview .ipfoot{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-top:10px;
  font-size:12.5px;color:var(--muted)}
dialog.ipreview .ipprov{font-size:11.5px;color:var(--muted)}
dialog.ipreview .ipfoot a{color:var(--link);font-weight:500}
.pers-form,.verb-form{margin:0;display:inline-flex}
.pers-toggle,.verb-toggle{display:inline-flex;align-items:center;gap:6px;min-height:30px;
  padding:4px 11px;border-radius:16px;font:inherit;font-size:12.5px;line-height:1.25;
  border:1px solid var(--line);background:var(--field);color:var(--fg);
  font-weight:500;text-decoration:none;white-space:nowrap;cursor:pointer}
.pers-toggle:hover,.verb-toggle:hover{border-color:color-mix(in srgb,var(--fg) 28%,var(--line));
  background:var(--chip);color:var(--fg);text-decoration:none}
.verb-toggle.is-active{border-color:color-mix(in srgb,var(--accent) 45%,var(--line));
  background:color-mix(in srgb,var(--accent) 8%,var(--bg));color:var(--accent);font-weight:600}
.verb-toggle.is-active:hover{border-color:color-mix(in srgb,var(--accent) 60%,var(--line));
  background:color-mix(in srgb,var(--accent) 13%,var(--bg));color:var(--accent)}
.pers-toggle.is-off{border-color:color-mix(in srgb,var(--warn) 45%,var(--line));
  background:color-mix(in srgb,var(--warn) 8%,var(--bg));color:var(--warn);font-weight:600}
.sw-badge{font-size:10.5px;border-radius:9px;padding:0 6px;line-height:1.6;white-space:nowrap;
  border:1px solid color-mix(in srgb,var(--ok) 38%,transparent);
  color:var(--ok);background:color-mix(in srgb,var(--ok) 8%,transparent)}
.quick{border:1px solid color-mix(in srgb,var(--accent) 24%,var(--line));
  background:color-mix(in srgb,var(--accent) 4%,var(--bg));border-radius:12px;
  padding:15px 17px;margin:18px 0 8px;overflow-wrap:anywhere}
.quick.qloading,.quick.qpending{min-height:156px;display:flex;flex-direction:column}
.quick.qpending .qload{font-size:13.5px;color:var(--muted);margin:2px 0 0;display:flex;align-items:center;gap:8px}
.qskel{display:flex;flex-direction:column;gap:9px;margin-top:10px}
.qskel-line{height:12px;border-radius:6px;background:color-mix(in srgb,var(--fg) 10%,transparent);
  animation:qpulse 1.3s ease-in-out infinite}
.qskel-line.short{width:62%}
.qskel-line.mid{width:84%}
.qdot{width:8px;height:8px;border-radius:50%;background:var(--accent);opacity:.65;flex:0 0 auto;
  animation:qpulse 1.2s ease-in-out infinite}
@keyframes qpulse{0%,100%{opacity:.25}50%{opacity:.9}}
@media (prefers-reduced-motion:reduce){.qdot,.qskel-line{animation:none;opacity:.65}}
.qfoot{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;
  margin-top:auto;padding-top:10px;font-size:12px;color:var(--muted)}
.qactions{display:inline-flex;align-items:center;gap:8px;flex-wrap:wrap}
.qretry,.qcopy,.qaction{border:1px solid var(--line);background:var(--field);color:var(--fg);
  border-radius:7px;padding:4px 10px;font:inherit;font-size:12px;font-weight:500;
  cursor:pointer;text-decoration:none;display:inline-flex;align-items:center;min-height:28px}
.qretry:hover,.qcopy:hover,.qaction:hover{background:var(--chip);text-decoration:none}
.qcopy{margin-left:auto}
.qerror-row{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap}
.qnoscript{margin:8px 0 0;font-size:12px;color:var(--muted)}
.qa-btn{margin-left:auto;display:inline-flex;align-items:center;gap:6px;min-height:30px;
  padding:4px 11px;border-radius:16px;font-size:12.5px;font-weight:500;white-space:nowrap;
  color:var(--accent);background:color-mix(in srgb,var(--accent) 7%,var(--bg));
  border:1px solid color-mix(in srgb,var(--accent) 32%,var(--line));text-decoration:none;cursor:pointer}
.qa-btn kbd{font:inherit;font-size:10.5px;line-height:1.2;padding:1px 5px;border-radius:4px;
  border:1px solid color-mix(in srgb,var(--accent) 35%,transparent);color:var(--accent);opacity:.85}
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
.qmeta{font-size:11.5px;color:var(--muted);font-variant-numeric:tabular-nums}
.qhead .qmeta:last-child{margin-left:auto}
.qbody{font-size:15px;line-height:1.62}
.qbody p{margin:0 0 10px}.qbody p:last-child{margin-bottom:0}
.qbody a{text-decoration:underline;text-underline-offset:2px}
.qcite{font-size:11px;font-weight:700;line-height:0;margin-left:2px;white-space:nowrap}
.qcluster{white-space:nowrap}
.qcite a{text-decoration:none;padding:0 1px;color:var(--link)}
.qcite a:hover,.qcite a:focus-visible{text-decoration:underline}
.qerror{font-size:13px;color:var(--muted);margin:0}
.qsources{margin-top:11px;border-top:1px solid var(--line);padding-top:8px;font-size:12px}
.qsources summary{cursor:pointer;color:var(--muted);min-height:28px;padding:4px 0;font-weight:500;
  list-style:none;display:inline-flex;align-items:center;gap:5px}
.qsources summary::-webkit-details-marker{display:none}
.qsources summary::after{content:"\25be";font-size:11px;transition:transform .12s}
.qsources[open] summary::after{transform:rotate(180deg)}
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
.dmenu{position:absolute;right:0;top:calc(100% + 4px);z-index:40;min-width:320px;
  max-width:calc(100vw - 24px);
  background:var(--field);border:1px solid var(--line);border-radius:10px;padding:10px;
  box-shadow:0 10px 28px rgba(0,0,0,.18);display:flex;flex-direction:column;gap:4px}
.dmenu-head{display:flex;align-items:center;justify-content:space-between;gap:8px;
  font-size:11.5px;color:var(--fg);font-weight:600;padding:2px 4px 5px;
  border-bottom:1px solid var(--line);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.dmenu-rep{font-size:10.5px;font-weight:500;color:var(--ok)}
.dmenu-rep.bad{color:var(--danger)}
.dmenu-meta{font-size:11px;color:var(--muted);padding:0 4px 4px;line-height:1.4}
.dmenu-tiers{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:4px;margin:2px 0}
.dmenu form{margin:0}
.dmenu .dmenu-tiers button{display:flex;align-items:center;justify-content:center;
  padding:5px 6px;white-space:nowrap;border:1px solid var(--line);border-radius:6px;
  font-size:11px;color:var(--fg);background:var(--chip)}
.dmenu .dmenu-tiers button:hover{border-color:var(--accent);text-decoration:none}
.dmenu .dmenu-tiers button.is-on{background:var(--accent);border-color:var(--accent);
  color:var(--accent-fg);font-weight:600}
.dmenu .dmenu-tiers button.danger.is-on{background:var(--danger);border-color:var(--danger);color:#fff}
.dmenu .dmenu-clear{display:flex;align-items:center;justify-content:center;text-align:center;
  margin-top:4px;padding:6px 10px;border:1px solid var(--line);border-radius:6px;
  background:var(--chip);font-size:11.5px;font-weight:500;color:var(--fg)}
.dmenu .dmenu-clear:hover{border-color:var(--accent);background:var(--chip)}
.dmenu button,.dmenu a{display:flex;align-items:center;justify-content:space-between;width:100%;
  text-align:left;background:transparent;border:0;border-radius:7px;padding:6px 8px;
  font:inherit;font-size:12.5px;color:var(--fg);cursor:pointer;text-decoration:none}
.dmenu button:hover,.dmenu a:hover{background:var(--chip);text-decoration:none}
.dmenu button.is-on{color:var(--accent);font-weight:600}
.dmenu button.danger{color:var(--danger)}
.dmenu .dsep{height:1px;background:var(--line);margin:4px 2px}
.dbanner{display:flex;align-items:center;justify-content:space-between;gap:10px 14px;flex-wrap:wrap;
  margin:10px 0 4px;padding:8px 12px;border-left:3px solid var(--accent);border-radius:0 8px 8px 0;
  background:color-mix(in srgb,var(--accent) 8%,transparent);font-size:12.5px;color:var(--fg)}
.dbanner-msg{min-width:0;line-height:1.4}
.dbanner-acts{display:flex;align-items:center;gap:10px;flex-shrink:0}
.dbanner-undo{margin:0}
.dbanner-undo button{border:1px solid var(--line);background:var(--field);color:var(--fg);
  border-radius:6px;padding:4px 10px;font:inherit;font-size:12px;font-weight:500;cursor:pointer}
.dbanner-undo button:hover{border-color:var(--accent);background:var(--chip)}
.dbanner-link{color:var(--link);font-weight:500;white-space:nowrap;text-decoration:none}
.dbanner-link:hover{text-decoration:underline;text-underline-offset:2px}
.status .blk{color:var(--muted);text-decoration:underline;
  text-decoration-color:color-mix(in srgb,var(--muted) 45%,transparent);text-underline-offset:2px}
.status .blk:hover{color:var(--fg)}
article.res h2{margin:0 0 5px;font-size:20px;font-weight:600;line-height:1.28;letter-spacing:-.005em}
article.res h2 a{color:var(--link);text-decoration:none}
article.res h2 a:hover,article.res h2 a:focus-visible{text-decoration:underline}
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
.ires{margin:0;min-width:0;display:flex;flex-direction:column;gap:6px;border-radius:10px;transition:background .1s,box-shadow .1s}
figure.ires.kb-active{position:relative;z-index:1;background:color-mix(in srgb,var(--accent) 8%,transparent);
  box-shadow:0 0 0 2px var(--accent);margin:-5px;padding:5px;border-radius:12px}
.ithumb{position:relative;display:block;width:100%;padding:0;aspect-ratio:4/3;border-radius:10px;
  overflow:hidden;background:var(--chip);border:1px solid var(--line);cursor:pointer;font:inherit;color:inherit;text-align:left;text-decoration:none}
.ithumb img{width:100%;height:100%;object-fit:cover;display:block;
  transition:transform .16s ease}
.ithumb:hover img{transform:scale(1.02)}
.idim{position:absolute;right:6px;bottom:6px;padding:1px 6px;border-radius:5px;
  background:rgba(15,17,21,.72);color:#f3f5f8;font-size:10.5px;line-height:1.45;
  font-variant-numeric:tabular-nums;pointer-events:none}
.icap{min-width:0;display:flex;flex-direction:column;gap:2px}
.ititle{display:block;width:100%;padding:0;border:0;background:transparent;font:inherit;
  font-size:13px;font-weight:500;line-height:1.35;color:var(--fg);text-align:left;cursor:pointer;
  white-space:nowrap;overflow:hidden;text-overflow:ellipsis;text-decoration:none}
.ititle:hover,.ititle:focus-visible{color:var(--link);text-decoration:underline}
.imeta{display:flex;align-items:center;gap:5px;font-size:11.5px;color:var(--muted);min-width:0;position:relative}
.imeta .dom{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0;flex:1}
.imeta .dact summary{width:20px;height:20px;font-size:12px}
.iagree{color:var(--ok);font-weight:600;font-size:11px;flex:0 0 auto}
.ifull{flex:0 0 auto;color:var(--muted);font-size:11px;
  padding:1px 6px;border:1px solid var(--line);border-radius:6px;text-decoration:none}
.ifull:hover{color:var(--fg);border-color:var(--accent);text-decoration:none}
.vgrid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));
  gap:24px 18px;margin:14px 0 10px}
.vres{margin:0;min-width:0;display:flex;flex-direction:column;border-radius:10px;
  transition:background .1s,box-shadow .1s}
article.vres.kb-active{position:relative;z-index:1;background:color-mix(in srgb,var(--accent) 8%,transparent);
  box-shadow:0 0 0 2px var(--accent);margin:-6px;padding:6px;border-radius:12px}
.vthumb{position:relative;display:block;aspect-ratio:16/9;width:100%;border-radius:10px;
  overflow:hidden;background:var(--chip);border:1px solid var(--line);text-decoration:none}
.vthumb img{width:100%;height:100%;object-fit:cover;display:block;
  transition:transform .16s ease}
.vthumb:hover img{transform:scale(1.02)}
.vthumb-empty{width:100%;height:100%;display:flex;align-items:center;justify-content:center;
  color:var(--muted)}
.vthumb-empty svg{width:34px;height:34px;opacity:.55}
.vdur{position:absolute;right:7px;bottom:7px;padding:2px 6px;border-radius:5px;
  background:rgba(15,17,21,.78);color:#fff;font-size:11px;font-weight:500;
  line-height:1.35;font-variant-numeric:tabular-nums;pointer-events:none}
.vhead{margin:9px 0 0;font-size:15px;font-weight:600;line-height:1.35}
.vtitle{color:var(--link);text-decoration:none;display:-webkit-box;
  -webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden}
.vtitle:hover,.vtitle:focus-visible{text-decoration:underline}
.vtitle:visited{color:var(--visited)}
.vmeta{display:flex;align-items:center;justify-content:space-between;gap:6px;
  margin-top:5px;font-size:12px;color:var(--muted);min-width:0;position:relative}
.vmeta-main{display:flex;align-items:center;gap:5px;min-width:0;flex:1;overflow:hidden}
.vchan{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0}
.vmeta .dact summary{width:22px;height:20px;font-size:12px}
.vsub{margin:3px 0 0;font-size:11.5px;color:var(--muted);line-height:1.35;
  white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
@media (max-width:860px){
  .vgrid{grid-template-columns:repeat(2,minmax(0,1fr));gap:20px 14px}
}
.pages{display:flex;gap:10px;justify-content:space-between;align-items:center;
  margin:26px 0 12px;font-size:14px}
.pages a,.pages span{padding:8px 14px;border-radius:8px;border:1px solid var(--line)}
.pages a{text-decoration:none}
.pages a:hover,.pages a:focus-visible{text-decoration:underline}
.pages .cur{background:var(--chip);font-weight:600;border-color:transparent}
.pages .nums{display:flex;gap:6px;flex:1;justify-content:center;border:0;padding:0}
.pages .pos{display:none;flex:1;text-align:center;color:var(--muted);border:0;padding:0}
.pages .side.gap{visibility:hidden}
@media (max-width:480px){
  .pages .nums{display:none}
  .pages .pos{display:flex;align-items:center;justify-content:center}
  .pages a.side,.pages span.side{min-height:44px;min-width:44px}
}
.pages .side{display:inline-flex;align-items:center;min-height:40px;min-width:40px;
  justify-content:center}
.errbox{border:1px solid var(--line);border-radius:8px;padding:9px 12px;margin:12px 0;
  font-size:13px;color:var(--fg);background:color-mix(in srgb,var(--danger) 5%,var(--bg))}
.errbox b{color:var(--danger);font-weight:600}
.errbox a{color:var(--link);text-decoration:underline;text-underline-offset:2px}
.errbox .sep{color:var(--muted);margin:0 4px}
.errbox.categorized{display:flex;flex-direction:column;gap:6px;padding:10px 12px}
.errrow{display:flex;align-items:center;justify-content:space-between;gap:8px 12px;flex-wrap:wrap}
.err-main{min-width:0;line-height:1.4}
.err-auth b{color:var(--danger)}
.err-warn b{color:var(--warn)}
.err-fail b{color:var(--danger)}
.err-action{white-space:nowrap;font-size:12.5px;font-weight:600}
.err-hint{color:var(--muted);font-size:12px}
.none{padding:40px 0;color:var(--muted)}
.none-title{font-size:16px;color:var(--fg);margin:0 0 6px}
.none-hint{font-size:13.5px;color:var(--muted);margin:0 0 14px}
.none-actions{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-top:12px}
.none-actions a{display:inline-flex;align-items:center;min-height:34px;padding:5px 12px;
  border-radius:8px;border:1px solid var(--line);background:var(--field);
  color:var(--fg);font-size:13px;text-decoration:none}
.none-actions a:hover{background:var(--chip);text-decoration:none}
.none-actions a.primary{background:var(--accent);border-color:var(--accent);
  color:var(--accent-fg);font-weight:600}
.setup-card{max-width:540px;margin:22px 0 8px;padding:20px;border:1px solid var(--line);
  border-radius:12px;background:var(--field)}
.setup-title{margin:0 0 8px;font-size:16px;font-weight:600;line-height:1.35;color:var(--fg)}
.setup-desc{margin:0 0 16px;font-size:13.5px;line-height:1.55;color:var(--muted)}
.setup-list{border:1px solid var(--line);border-radius:8px;background:var(--card);
  margin:0 0 18px;overflow:hidden}
.setup-row{display:flex;align-items:center;justify-content:space-between;gap:12px;
  padding:10px 14px;flex-wrap:wrap}
.setup-row+.setup-row{border-top:1px solid var(--line)}
.setup-eng{font-size:14px;font-weight:500;color:var(--fg)}
.setup-env{font:12px/1.3 ui-monospace,SFMono-Regular,monospace;color:var(--muted);
  background:var(--field);border:1px solid var(--line);border-radius:6px;padding:2px 8px}
.setup-actions{display:flex;flex-wrap:wrap;align-items:center;gap:10px}
.setup-actions a{display:inline-flex;align-items:center;justify-content:center;min-height:38px;
  padding:8px 16px;border-radius:8px;border:1px solid var(--line);background:var(--field);
  color:var(--fg);font-size:13.5px;font-weight:500;text-decoration:none}
.setup-actions a:hover{background:var(--chip);text-decoration:none}
.setup-actions a.primary{background:var(--accent);border-color:var(--accent);
  color:var(--accent-fg);font-weight:600}
.setup-actions a.primary:hover{filter:brightness(.94);text-decoration:none}
footer{border-top:1px solid var(--line);margin-top:34px;padding:16px 0 40px;
  color:var(--muted);font-size:12.5px;display:flex;gap:16px;flex-wrap:wrap}
footer a{color:var(--muted);text-decoration:none}
footer a:hover,footer a:focus-visible{text-decoration:underline}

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
  header.top .nav{order:2;margin-left:auto;gap:4px 12px;font-size:12.5px;
    flex-wrap:wrap;justify-content:flex-end;white-space:normal}
  header.top .nav a{padding:4px 0;white-space:nowrap}
  header.top form.search{order:3;flex:1 1 100%;width:100%}
  form.search input[type=search]{flex:1 1 100%;min-width:0;font-size:16px;
    padding:11px 44px 11px 16px;border-radius:22px}
  header.top form.search button{width:38px;height:38px}
  .status{grid-template-columns:minmax(0,1fr) auto;margin:8px 0 2px;font-size:12px;gap:4px 8px}
  .status-main{grid-column:1;grid-row:1}
  .diag summary{grid-column:2;grid-row:1}
  .status-tools{grid-column:1 / -1;grid-row:2;gap:8px}
  .diag::details-content,.diagbody{grid-row:3}
  .status .exports{gap:4px}
  .status .refresh::after,.diag summary::after{content:"";position:absolute;inset:-8px -4px}
  /* compact dropdown bar wraps cleanly on phones; open menus span full width so
     they never clip past a 320-390px viewport edge */
  .filters{gap:6px;margin:8px 0 0;padding:4px 0 9px}
  .filters a:focus-visible{outline-offset:1px}
  .fdd{position:static}
  .fdd summary,.pers-toggle,.verb-toggle,.qa-btn{min-height:30px;padding:4px 10px;font-size:12.5px}
  .qa-btn{margin-left:0}
  .qa-btn kbd{display:none}
  .fdd-menu{left:0;right:0;min-width:0;max-width:none;top:calc(100% - 2px)}
  .fdd-menu a,.fdd-check{min-height:38px}
  article.res{padding:15px 0 16px}
  article.res.kb-active{margin:3px -8px;padding:13px 8px 14px}
  article.res h2{font-size:18px;line-height:1.3}
  article.res p{font-size:14px;
    overflow:hidden}
  .src{font-size:12px}
  .e{font-size:10px}
  .igrid{grid-template-columns:repeat(2,minmax(0,1fr));gap:14px 10px}
  .ithumb{border-radius:8px}
  .ititle{font-size:12.5px}
  .ifull{padding:2px 7px;min-height:24px;display:inline-flex;align-items:center}
  .vgrid{grid-template-columns:1fr;gap:20px}
  .vthumb{border-radius:8px}
  .vhead{font-size:15px}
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
.slist{list-style:none;margin:0;padding:0}
.slist>li{margin:0;padding:0}
.srow-title{display:inline;margin:0;font-size:inherit;font-weight:700;line-height:inherit}
.kbd{font-size:11px;color:var(--muted);border:1px solid var(--line);border-radius:4px;
  padding:0 5px;margin-left:8px}
.kb-help{position:fixed;right:20px;bottom:20px;z-index:90;width:328px;max-width:calc(100vw - 28px);
  background:var(--field);color:var(--fg);border:1px solid var(--line);border-radius:12px;
  padding:14px 16px;box-shadow:0 12px 32px rgba(0,0,0,.18);font-size:12.5px;line-height:1.4}
.kb-help[hidden]{display:none}
.kb-help-head{display:flex;align-items:center;justify-content:space-between;gap:8px;
  padding-bottom:8px;margin-bottom:10px;border-bottom:1px solid var(--line)}
.kb-help-head h3{margin:0;font-size:12.5px;font-weight:600;color:var(--fg)}
.kb-help-close{display:inline-flex;align-items:center;justify-content:center;width:22px;height:22px;
  border:0;border-radius:5px;background:transparent;color:var(--muted);font-size:15px;line-height:1;cursor:pointer}
.kb-help-close:hover{background:var(--chip);color:var(--fg)}
.kb-help dl{margin:0;display:flex;flex-direction:column;gap:7px}
.kb-help .kb-row{display:flex;align-items:center;justify-content:space-between;gap:12px}
.kb-help dt{color:var(--muted);font-size:12px}
.kb-help dd{margin:0;display:flex;align-items:center;gap:4px;color:var(--muted);font-size:11px;white-space:nowrap}
.kb-help .kbd{display:inline-flex;align-items:center;justify-content:center;min-width:22px;height:22px;
  padding:0 6px;margin-left:0;font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;
  font-size:11px;font-weight:500;line-height:1;color:var(--fg);background:var(--chip);
  border:1px solid var(--line);border-bottom-width:2px;border-radius:5px}
.kb-help-foot{margin:10px 0 0;padding-top:8px;border-top:1px solid var(--line);font-size:11px;color:var(--muted)}
@media (forced-colors: active){
  :root{--focus-ring:Highlight}
  a:focus-visible,button:focus-visible,input:focus-visible,select:focus-visible,
  textarea:focus-visible,summary:focus-visible,[tabindex]:not([tabindex="-1"]):focus-visible{
    outline:2px solid Highlight;outline-offset:2px
  }
}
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


APP_JS = r"""
// click beacon: send before navigation so the click is attributed to this
// impression and position; capture phase runs before the anchor navigates
const sendClick = (el) => {
  const imp = document.body.dataset.imp;
  if(!imp || !el || !el.dataset.pos) return;
  const payload = JSON.stringify({impression_id: imp, position: +el.dataset.pos, url: el.href});
  if (navigator.sendBeacon) {
    navigator.sendBeacon('/api/click', new Blob([payload], {type: 'application/json'}));
  } else {
    fetch('/api/click', {method:'POST', headers:{'Content-Type':'application/json'}, body:payload, keepalive:true});
  }
};
const resultLink = (e) => (e.target.closest && e.target.closest('article.res h2 a'));
document.addEventListener('click', e => sendClick(resultLink(e)), true);
document.addEventListener('auxclick', e => sendClick(resultLink(e)), true);
const isEditable = (el) => {
  if (!el) return false;
  const tag = el.tagName || '';
  return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || !!el.isContentEditable;
};
const kbHelp = document.getElementById('kb-help');
const kbHelpClose = document.getElementById('kb-help-close');
if (kbHelpClose && kbHelp) kbHelpClose.addEventListener('click', () => { kbHelp.hidden = true; });
const kbCardLink = (card) => card && (card.querySelector('h2 a') || card.querySelector('.ititle') || card.querySelector('.vtitle'));
const clearKbActive = () => {
  const cur = document.querySelector('article.res.kb-active, figure.ires.kb-active, article.vres.kb-active');
  if (!cur) return false;
  cur.classList.remove('kb-active');
  cur.removeAttribute('aria-selected');
  const link = kbCardLink(cur);
  if (link && document.activeElement === link) link.blur();
  return true;
};
addEventListener('keydown', e => {
  if (document.querySelector('dialog[open]')) return;
  if (e.ctrlKey || e.metaKey || e.altKey) return;
  const active = document.activeElement;
  const tag = (active && active.tagName) || '';
  const typing = isEditable(e.target) || isEditable(active);
  const interactive = tag === 'A' || tag === 'BUTTON' || tag === 'SUMMARY' || (active && active.getAttribute && active.getAttribute('role') === 'button');
  if (e.key === 'Escape') {
    let closedMenu = false;
    document.querySelectorAll('details.dact[open],details.fdd[open]').forEach(d => {
      const hadFocus = active && d.contains(active);
      d.open = false;
      closedMenu = true;
      if (hadFocus) { const s = d.querySelector('summary'); if (s) s.focus(); }
    });
    if (closedMenu) return;
    if (kbHelp && !kbHelp.hidden) { kbHelp.hidden = true; return; }
    if (clearKbActive()) return;
    const i = document.querySelector('input[type=search]');
    if (i) i.blur();
    return;
  }
  if (typing) return;
  if (e.key === '/') {
    const i = document.querySelector('input[type=search]');
    if (i) { e.preventDefault(); i.focus(); i.select(); }
  } else if (e.key === '?') {
    if (kbHelp) { e.preventDefault(); kbHelp.hidden = !kbHelp.hidden; }
  } else if (e.key === 'j' || e.key === 'ArrowDown' || e.key === 'k' || e.key === 'ArrowUp') {
    const cards = [...document.querySelectorAll('article.res, figure.ires, article.vres')];
    if (!cards.length) return;
    e.preventDefault();
    let idx = cards.findIndex(c => c.classList.contains('kb-active'));
    if (idx >= 0) {
      cards[idx].classList.remove('kb-active');
      cards[idx].removeAttribute('aria-selected');
    }
    const down = e.key === 'j' || e.key === 'ArrowDown';
    idx = down ? (idx + 1) % cards.length : (idx <= 0 ? cards.length - 1 : idx - 1);
    cards[idx].classList.add('kb-active');
    cards[idx].setAttribute('aria-selected', 'true');
    const link = kbCardLink(cards[idx]);
    if (link) link.focus({preventScroll: true});
    cards[idx].scrollIntoView({block: 'nearest'});
  } else if (e.key === 'Enter' || e.key === 't' || e.key === 'o') {
    const card = document.querySelector('article.res.kb-active, figure.ires.kb-active, article.vres.kb-active');
    const cur = kbCardLink(card);
    if (!cur) return;
    if (interactive && active !== cur) return;
    if (!cur.href) {
      if (e.key === 'Enter') {
        e.preventDefault();
        cur.click();
      } else {
        const thumb = card && card.querySelector('.ithumb[data-page-url]');
        if (thumb && thumb.dataset.pageUrl) {
          e.preventDefault();
          window.open(thumb.dataset.pageUrl, '_blank', 'noopener');
        }
      }
      return;
    }
    e.preventDefault();
    sendClick(cur);
    if (e.key === 't' || e.key === 'o' || e.shiftKey || cur.target === '_blank') {
      window.open(cur.href, '_blank', 'noopener');
    } else {
      window.location.href = cur.href;
    }
  } else if (e.key === '1' || e.key === '2' || e.key === '3' || e.key === '4') {
    const tabs = document.querySelectorAll('.tabs a');
    const t = tabs[Number(e.key) - 1];
    if (t) { e.preventDefault(); window.location.href = t.href; }
  } else if (e.key === 'q') {
    const qa = document.getElementById('qa-trigger');
    if (qa && !qa.hidden) { e.preventDefault(); qa.click(); return; }
    const card = document.querySelector('#qa-slot .quick');
    if (card) { e.preventDefault(); card.scrollIntoView({behavior: 'smooth', block: 'nearest'}); }
  }
});
// Progressive inline lightbox for image search thumbnails
(() => {
  const dlg=document.getElementById('ipreview');
  if(!dlg||!dlg.showModal) return;
  const img=dlg.querySelector('.ipimg'), title=dlg.querySelector('.iptitle'),
        meta=dlg.querySelector('.ipmeta'), provEl=dlg.querySelector('.ipprov'),
        flagEl=dlg.querySelector('.ipflag'), noteEl=dlg.querySelector('.ipnote'),
        pageA=dlg.querySelector('.ippage'), fullA=dlg.querySelector('.ipfull'),
        prevBtn=dlg.querySelector('.ipprev'), nextBtn=dlg.querySelector('.ipnext');
  const getTiles=()=>[...document.querySelectorAll('.igrid .ithumb[data-thumb]')];
  let curIdx=-1, lastTrigger=null, loadToken=0, touchX=null;
  const showTile=(idx)=>{
    const tiles=getTiles();
    if(!tiles.length) return;
    curIdx=(idx+tiles.length)%tiles.length;
    const a=tiles[curIdx];
    const tok=++loadToken;
    const thumb=a.dataset.thumb||a.dataset.previewSrc||'';
    const preview=a.dataset.preview||thumb;
    img.src=thumb;
    img.alt=a.dataset.title||'';
    if(noteEl) noteEl.hidden=true;
    if(preview&&preview!==thumb){
      const pre=new Image();
      pre.onload=()=>{ if(tok===loadToken) img.src=preview; };
      pre.onerror=()=>{ if(tok===loadToken&&noteEl) noteEl.hidden=false; };
      pre.src=preview;
    }
    const titleText=(a.dataset.title||'').trim();
    title.textContent=titleText?(a.dataset.title||''):'';
    if(titleText){
      dlg.setAttribute('aria-labelledby','ipreview-title');
      dlg.removeAttribute('aria-label');
    }else{
      dlg.removeAttribute('aria-labelledby');
      dlg.setAttribute('aria-label','Image preview');
    }
    meta.textContent=[a.dataset.domain,a.dataset.dim].filter(Boolean).join(' · ');
    if(provEl){
      const eng=a.dataset.engines||'';
      provEl.textContent=eng?('Found by '+eng):'';
      provEl.hidden=!eng;
    }
    if(flagEl){
      const fc=a.dataset.flagCat||'', fl=a.dataset.flagLabel||'';
      if(fc&&fl){
        flagEl.textContent=fl;
        flagEl.dataset.cat=fc;
        flagEl.title=a.dataset.flagTitle||fl;
        flagEl.hidden=false;
      }else{
        flagEl.hidden=true;
        flagEl.textContent='';
        delete flagEl.dataset.cat;
      }
    }
    pageA.href=a.dataset.pageUrl||'#';
    fullA.href=a.dataset.fullUrl||'#';
    const multi=tiles.length>1;
    if(prevBtn) prevBtn.disabled=!multi;
    if(nextBtn) nextBtn.disabled=!multi;
    if(!dlg.open) dlg.showModal();
  };
  document.addEventListener('click',e=>{
    const trigger=e.target.closest&&e.target.closest('.igrid .ithumb[data-thumb], .igrid .ititle');
    if(!trigger||e.metaKey||e.ctrlKey||e.shiftKey||e.altKey||e.button!==0) return;
    const fig=trigger.closest('.ires');
    const thumb=fig&&fig.querySelector('.ithumb[data-thumb]');
    if(!thumb) return;
    const tiles=getTiles();
    const idx=tiles.indexOf(thumb);
    if(idx<0) return;
    e.preventDefault();
    lastTrigger=trigger;
    showTile(idx);
  });
  if(prevBtn) prevBtn.addEventListener('click',()=>showTile(curIdx-1));
  if(nextBtn) nextBtn.addEventListener('click',()=>showTile(curIdx+1));
  dlg.addEventListener('keydown',e=>{
    if(e.key==='ArrowLeft'){ e.preventDefault(); showTile(curIdx-1); }
    else if(e.key==='ArrowRight'){ e.preventDefault(); showTile(curIdx+1); }
  });
  dlg.addEventListener('touchstart',e=>{
    if(e.touches&&e.touches.length===1) touchX=e.touches[0].clientX;
  },{passive:true});
  dlg.addEventListener('touchend',e=>{
    if(touchX===null||!e.changedTouches||!e.changedTouches.length) return;
    const dx=e.changedTouches[0].clientX-touchX;
    touchX=null;
    if(Math.abs(dx)>50) showTile(curIdx+(dx<0?1:-1));
  },{passive:true});
  dlg.addEventListener('click',e=>{if(e.target===dlg) dlg.close();});
  dlg.addEventListener('close',()=>{ if(lastTrigger&&lastTrigger.isConnected&&lastTrigger.focus) lastTrigger.focus(); });
  const closeBtn=dlg.querySelector('.ipclose');
  if(closeBtn) closeBtn.addEventListener('click',()=>dlg.close());
})();
document.addEventListener('click',e=>{
  const confirmBtn=e.target.closest&&e.target.closest('button[data-confirm]');
  if(confirmBtn&&!confirmBtn.disabled){
    const msg=confirmBtn.dataset.confirm;
    if(msg&&!window.confirm(msg)) e.preventDefault();
    return;
  }
  const copyBtn=e.target.closest&&e.target.closest('[data-copy-target]');
  if(copyBtn){
    const input=document.getElementById(copyBtn.getAttribute('data-copy-target'));
    if(!input) return;
    const done=()=>{
      const prev=copyBtn.textContent.trim();
      copyBtn.textContent='Copied';
      setTimeout(()=>{ copyBtn.textContent=prev; },1500);
    };
    if(navigator.clipboard&&navigator.clipboard.writeText){
      navigator.clipboard.writeText(input.value).then(done,()=>{
        input.focus(); input.select(); document.execCommand('copy'); done();
      });
    }else{
      input.focus(); input.select(); document.execCommand('copy'); done();
    }
    return;
  }
  const cur=e.target.closest&&e.target.closest('details.dact,details.fdd');
  document.querySelectorAll('details.dact[open],details.fdd[open]').forEach(d=>{if(d!==cur) d.open=false;});
});
// Progressive quick answers: non-blocking load, AbortController, Copy, and in-place Retry
(() => {
  const slot = document.getElementById('qa-slot');
  if (!slot) return;
  let activeCtrl = null, ticket = 0, inFlight = false, lastApiUrl = '', lastFallback = '', lastLabel = '', lastPrefs = '/preferences';
  const withNoCache = (url) => {
    if (!url) return '';
    return /[?&]nocache=/.test(url) ? url : (url + (url.includes('?') ? '&' : '?') + 'nocache=1');
  };
  const setTriggerBusy = (busy) => {
    const trig = document.getElementById('qa-trigger');
    if (trig) trig.setAttribute('aria-busy', busy ? 'true' : 'false');
  };
  const renderPending = (label, prefsHref) => {
    slot.replaceChildren();
    const aside = document.createElement('aside');
    aside.className = 'quick qpending qloading';
    aside.setAttribute('aria-busy', 'true');
    const head = document.createElement('div');
    head.className = 'qhead';
    const h2 = document.createElement('h2');
    h2.textContent = 'Quick answer';
    head.append(h2);
    if (label) {
      const sep = document.createElement('span');
      sep.className = 'qsep'; sep.setAttribute('aria-hidden', 'true'); sep.textContent = '·';
      const eng = document.createElement('span');
      eng.className = 'qengine'; eng.textContent = label;
      head.append(sep, eng);
    }
    const meta = document.createElement('span');
    meta.className = 'qmeta'; meta.textContent = 'loading…';
    head.append(meta);
    const load = document.createElement('p');
    load.className = 'qload';
    const dot = document.createElement('span');
    dot.className = 'qdot'; dot.setAttribute('aria-hidden', 'true');
    const txt = document.createElement('span');
    txt.textContent = 'Loading answer… Web results are ready below.';
    load.append(dot, txt);
    const skel = document.createElement('div');
    skel.className = 'qskel'; skel.setAttribute('aria-hidden', 'true');
    for (const cls of ['qskel-line', 'qskel-line mid', 'qskel-line short']) {
      const bar = document.createElement('div'); bar.className = cls; skel.append(bar);
    }
    const foot = document.createElement('div');
    foot.className = 'qfoot';
    const sw = document.createElement('a');
    sw.className = 'qaction'; sw.href = prefsHref || '/preferences'; sw.textContent = 'Switch provider';
    foot.append(sw);
    aside.append(head, load, skel, foot);
    slot.append(aside);
  };
  const renderError = (msg, retryUrl, fallbackHref, label, prefsHref) => {
    slot.replaceChildren();
    const aside = document.createElement('aside');
    aside.className = 'quick';
    aside.setAttribute('aria-labelledby', 'quick-answer-title');
    aside.dataset.answerUrl = retryUrl || '';
    aside.dataset.fallbackUrl = fallbackHref || '';
    aside.dataset.engineLabel = label || '';
    aside.dataset.prefsUrl = prefsHref || '/preferences';
    const head = document.createElement('div');
    head.className = 'qhead';
    const h2 = document.createElement('h2');
    h2.id = 'quick-answer-title'; h2.textContent = 'Quick answer';
    head.append(h2);
    if (label) {
      const sep = document.createElement('span');
      sep.className = 'qsep'; sep.setAttribute('aria-hidden', 'true'); sep.textContent = '·';
      const eng = document.createElement('span');
      eng.className = 'qengine'; eng.textContent = label;
      head.append(sep, eng);
    }
    const row = document.createElement('div');
    row.className = 'qerror-row';
    const p = document.createElement('p');
    p.className = 'qerror';
    p.textContent = msg || 'Could not load quick answer. Web results are unaffected.';
    row.append(p);
    const foot = document.createElement('div');
    foot.className = 'qfoot';
    const acts = document.createElement('div');
    acts.className = 'qactions';
    if (retryUrl) {
      const retry = document.createElement('button');
      retry.type = 'button'; retry.className = 'qretry'; retry.dataset.answerRetry = '1';
      retry.textContent = 'Retry';
      acts.append(retry);
    }
    const sw = document.createElement('a');
    sw.className = 'qaction'; sw.href = prefsHref || '/preferences'; sw.textContent = 'Switch provider';
    acts.append(sw);
    foot.append(acts);
    aside.append(head, row, foot);
    slot.append(aside);
  };
  const copyCardText = (card) => {
    const paras = [...card.querySelectorAll('.qbody p')].map(p => p.textContent.trim()).filter(Boolean);
    const seen = new Set(), urls = [];
    for (const a of card.querySelectorAll('.qsources ol a[href]')) {
      const u = a.href;
      if (u && !seen.has(u)) { seen.add(u); urls.push(u); }
    }
    let text = paras.join('\n\n');
    if (urls.length) text += (text ? '\n\n' : '') + 'Sources:\n' + urls.join('\n');
    return text;
  };
  const loadAnswer = (url, fallbackHref, label, prefsHref, force) => {
    if (!url || (inFlight && !force)) return;
    if (activeCtrl) activeCtrl.abort();
    const myTicket = ++ticket;
    activeCtrl = (typeof AbortController !== 'undefined') ? new AbortController() : null;
    inFlight = true;
    lastApiUrl = url;
    lastFallback = fallbackHref || '';
    lastLabel = label || '';
    lastPrefs = prefsHref || '/preferences';
    setTriggerBusy(true);
    renderPending(lastLabel, lastPrefs);
    const fetchOpts = {headers: {'Accept': 'application/json'}};
    if (activeCtrl) fetchOpts.signal = activeCtrl.signal;
    fetch(url, fetchOpts)
      .then(async r => {
        let d = null;
        try { d = await r.json(); } catch (_) { d = null; }
        return {ok: r.ok, d};
      })
      .then(({ok, d}) => {
        if (myTicket !== ticket) return;
        if (d && typeof d.html === 'string' && d.html) {
          const tpl = document.createElement('template');
          tpl.innerHTML = d.html;
          slot.replaceChildren(tpl.content);
          const trig = document.getElementById('qa-trigger');
          if (trig) trig.hidden = true;
        } else {
          throw new Error((d && d.error) || (ok ? 'Empty answer received.' : 'Could not load quick answer.'));
        }
      })
      .catch(err => {
        if (err && err.name === 'AbortError') return;
        if (myTicket !== ticket) return;
        renderError((err && err.message) || 'Could not load quick answer.',
                    lastApiUrl, lastFallback, lastLabel, lastPrefs);
      })
      .finally(() => {
        if (myTicket === ticket) { inFlight = false; setTriggerBusy(false); }
      });
  };
  window.addEventListener('pagehide', () => { if (activeCtrl) activeCtrl.abort(); });
  const pending = slot.querySelector('.qpending[data-answer-url]');
  if (pending) {
    loadAnswer(pending.dataset.answerUrl, pending.dataset.fallbackUrl || '',
               pending.dataset.engineLabel || '', pending.dataset.prefsUrl || '/preferences', true);
  }
  document.addEventListener('click', e => {
    const copyBtn = e.target.closest && e.target.closest('.qcopy');
    if (copyBtn) {
      const card = copyBtn.closest('.quick');
      if (!card) return;
      const text = copyCardText(card);
      const setLabel = (lbl) => {
        copyBtn.textContent = lbl;
        setTimeout(() => { copyBtn.textContent = 'Copy'; }, 1500);
      };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(() => setLabel('Copied'), () => {
          const ta = document.createElement('textarea');
          ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
          document.body.append(ta); ta.select();
          try { setLabel(document.execCommand('copy') ? 'Copied' : 'Copy failed'); }
          catch (_) { setLabel('Copy failed'); }
          ta.remove();
        });
      } else {
        const ta = document.createElement('textarea');
        ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
        document.body.append(ta); ta.select();
        try { setLabel(document.execCommand('copy') ? 'Copied' : 'Copy failed'); }
        catch (_) { setLabel('Copy failed'); }
        ta.remove();
      }
      return;
    }
    const retryBtn = e.target.closest && e.target.closest('button[data-answer-retry], .qretry');
    if (retryBtn) {
      const card = retryBtn.closest('.quick');
      const api = (card && card.dataset.answerUrl) || lastApiUrl;
      if (!api) return;
      loadAnswer(withNoCache(api), (card && card.dataset.fallbackUrl) || lastFallback,
                 (card && card.dataset.engineLabel) || lastLabel,
                 (card && card.dataset.prefsUrl) || lastPrefs, true);
      return;
    }
    const btn = e.target.closest && e.target.closest('a.qa-btn[data-answer-url]');
    if (!btn || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
    e.preventDefault();
    loadAnswer(btn.dataset.answerUrl, btn.href,
               btn.dataset.engineLabel || '', btn.dataset.prefsUrl || '/preferences', false);
  });
})();
"""


def _asset_hash(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()[:12]


CSS_HASH = _asset_hash(CSS)
AUTOSUGGEST_JS_HASH = _asset_hash(AUTOSUGGEST_JS)
APP_JS_HASH = _asset_hash(APP_JS)

CSS_URL = f"/static/app.{CSS_HASH}.css"
AUTOSUGGEST_JS_URL = f"/static/autosuggest.{AUTOSUGGEST_JS_HASH}.js"
APP_JS_URL = f"/static/app.{APP_JS_HASH}.js"

STATIC_ASSETS: dict[str, tuple[bytes, str, str]] = {
    f"app.{CSS_HASH}.css": (
        CSS.encode("utf-8"), "text/css; charset=utf-8", f'"{CSS_HASH}"'),
    f"autosuggest.{AUTOSUGGEST_JS_HASH}.js": (
        AUTOSUGGEST_JS.encode("utf-8"), "text/javascript; charset=utf-8", f'"{AUTOSUGGEST_JS_HASH}"'),
    f"app.{APP_JS_HASH}.js": (
        APP_JS.encode("utf-8"), "text/javascript; charset=utf-8", f'"{APP_JS_HASH}"'),
}


KB_SHORTCUTS: tuple[tuple[str, tuple[tuple[str, ...], ...]], ...] = (
    ("Next result", (("j",), ("↓",))),
    ("Previous result", (("k",), ("↑",))),
    ("Open result", (("Enter",),)),
    ("Open in new tab", (("Shift", "Enter"), ("t",), ("o",))),
    ("Switch tabs", (("1",), ("2",), ("3",), ("4",))),
    ("Quick answer", (("q",),)),
    ("Focus search", (("/",),)),
    ("Toggle shortcuts", (("?",),)),
    ("Close or clear", (("Esc",),)),
)


def _format_kb_keys(groups: tuple[tuple[str, ...], ...], *, inline: bool = False) -> str:
    join_chord = "+" if inline else "<span>+</span>"
    join_alt = "/" if inline else "<span>/</span>"
    rendered = [
        join_chord.join(f'<kbd class="kbd">{escape(k)}</kbd>' for k in chord)
        for chord in groups
    ]
    return join_alt.join(rendered)


def _render_kb_help_html() -> str:
    rows = "\n".join(
        f'    <div class="kb-row"><dt>{escape(label)}</dt>'
        f'<dd>{_format_kb_keys(groups)}</dd></div>'
        for label, groups in KB_SHORTCUTS
    )
    return f"""
<aside id="kb-help" class="kb-help" role="dialog" aria-label="Keyboard shortcuts" hidden>
  <div class="kb-help-head">
    <h3>Keyboard shortcuts</h3>
    <button type="button" id="kb-help-close" class="kb-help-close" aria-label="Close keyboard shortcuts">&times;</button>
  </div>
  <dl>
{rows}
  </dl>
  <p class="kb-help-foot">Press Esc to close</p>
</aside>"""


def _render_kb_inline_html() -> str:
    items = " · ".join(
        f'{_format_kb_keys(groups, inline=True)} {escape(label.lower())}'
        for label, groups in KB_SHORTCUTS
    )
    return f'<p class="sub kb-ref">Keyboard shortcuts on results: {items}.</p>'


KB_HELP_HTML = _render_kb_help_html()


def layout(
    title: str,
    body: str,
    theme: str = "",
    impression_id: str = "",
    extra_css: str = "",
    include_suggest: bool = False,
    include_app_js: bool = True,
    rss_url: str = "",
) -> str:
    theme_attr = f' data-theme="{escape(theme)}"' if theme in ("light", "dark") else ""
    extra_style = f"\n<style>{extra_css}</style>" if extra_css else ""
    rss_tag = (
        f'\n<link rel="alternate" type="application/rss+xml" title="{escape(title)}" '
        f'href="{escape(rss_url)}">'
        if rss_url else ""
    )
    help_html = KB_HELP_HTML if include_app_js else ""
    scripts = []
    if include_suggest:
        scripts.append(f'<script src="{AUTOSUGGEST_JS_URL}" defer></script>')
    if include_app_js:
        scripts.append(f'<script src="{APP_JS_URL}" defer></script>')
    scripts_html = ("\n" + "\n".join(scripts)) if scripts else ""
    return f"""<!doctype html>
<html lang="en"{theme_attr}><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{escape(title)}</title>
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="search" type="application/opensearchdescription+xml" title="trivet"
      href="/opensearch.xml">{rss_tag}
<link rel="stylesheet" href="{CSS_URL}">{extra_style}</head>
<body data-imp="{escape(impression_id)}">{body}{help_html}{scripts_html}</body></html>"""


def _page(
    title: str,
    main_html: str,
    *,
    header: str = "",
    footer: str = "",
    theme: str = "",
    impression_id: str = "",
    extra_css: str = "",
    main_attrs: str = "",
    include_suggest: bool = False,
    include_app_js: bool = True,
    rss_url: str = "",
) -> str:
    """Shared document shell with skip link, optional top-level header/footer, and <main>."""
    skip = '<a class="skip-link" href="#main">Skip to main content</a>'
    attrs = f" {main_attrs.strip()}" if main_attrs.strip() else ""
    parts = [skip]
    if header:
        parts.append(header)
    parts.append(f'<main id="main" class="wrap" tabindex="-1"{attrs}>\n{main_html}\n</main>')
    if footer:
        parts.append(f'<div class="wrap">{footer}</div>')
    return layout(
        title,
        "\n".join(parts),
        theme=theme,
        impression_id=impression_id,
        extra_css=extra_css,
        include_suggest=include_suggest,
        include_app_js=include_app_js,
        rss_url=rss_url,
    )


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
                 capsule: str = "", *, time_range: str = "any",
                 ss: str = "moderate", engines_on: set[str] | None = None,
                 per: int | None = None, img_size: str = "",
                 duration: str = "",
                 personalized: bool = True,
                 order: str = "relevance",
                 verbatim: bool = False) -> str:
    # The submit stays a real button so Enter and keyboard users work with JS off;
    # autocomplete only enhances that form when both the preference and provider exist.
    hidden: list[str] = []
    if mode in ("images", "news", "videos"):
        hidden.append(f'<input type="hidden" name="tab" value="{escape(mode)}">')
    if mode == "web" and capsule:
        hidden.append(f'<input type="hidden" name="capsule" value="{escape(capsule)}">')
    if mode == "images" and img_size:
        hidden.append(f'<input type="hidden" name="size" value="{escape(img_size)}">')
    if mode == "videos" and duration:
        hidden.append(f'<input type="hidden" name="duration" value="{escape(duration)}">')
    if time_range and time_range != "any":
        hidden.append(f'<input type="hidden" name="time" value="{escape(time_range)}">')
    if ss and ss != "moderate":
        hidden.append(f'<input type="hidden" name="ss" value="{escape(ss)}">')
    if engines_on:
        hidden.append(f'<input type="hidden" name="engines" value="{escape(",".join(sorted(engines_on)))}">')
    default_per = 24 if mode == "images" else (18 if mode == "videos" else 10)
    if per is not None and per != default_per:
        hidden.append(f'<input type="hidden" name="per" value="{int(per)}">')
    if not personalized:
        hidden.append('<input type="hidden" name="personalized" value="0">')
    if mode != "images" and order in ("recency", "website"):
        hidden.append(f'<input type="hidden" name="order" value="{escape(order)}">')
    if mode != "images" and verbatim:
        hidden.append('<input type="hidden" name="verbatim" value="1">')
    hidden_html = "".join(hidden)
    combo_attrs = (' role="combobox" aria-autocomplete="list" aria-expanded="false"'
                   ' aria-controls="query-suggestions"' if suggest else "")
    popup = ('<div id="query-suggestions" class="suggestions" role="listbox"'
             ' aria-label="Search suggestions" hidden></div>' if suggest else "")
    enabled = ' data-suggest="1"' if suggest else ""
    return f"""<form class="search" action="/search" method="get" role="search"{enabled}>{hidden_html}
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


def _tabs(q: str, time_range: str, ss: str, mode: str = "web",
          personalized: bool = True, order: str = "relevance",
          verbatim: bool = False) -> str:
    """Primary Web / Images / News / Videos mode switcher.

    Switching tabs intentionally drops per-tab `engines` and `per` overrides so
    moving from Images or Videos back to Web restores the user's full web engine set.
    """
    def href(target: str) -> str:
        params: dict[str, str] = {"q": q}
        if target in ("images", "news", "videos"):
            params["tab"] = target
        if time_range and time_range != "any":
            params["time"] = time_range
        if ss and ss != "moderate":
            params["ss"] = ss
        if not personalized:
            params["personalized"] = "0"
        if target != "images":
            if order in ("recency", "website"):
                params["order"] = order
            if verbatim:
                params["verbatim"] = "1"
        return "/search?" + urlencode(params)

    def link(key: str, label: str) -> str:
        cur = ' class="on" aria-current="page"' if mode == key else ""
        return f'<a{cur} href="{escape(href(key))}">{label}</a>'

    return (f'<nav class="tabs" aria-label="Search type">'
            f'{link("web", "Web")}{link("images", "Images")}{link("news", "News")}{link("videos", "Videos")}'
            f'</nav>')


_BRAND = (
    '<a class="brand" href="/"><svg class="mk" viewBox="0 0 512 512" aria-hidden="true">'
    '<path d="M96 112H416L384 160H128Z"/>'
    '<path d="M128 160H176L164 400H120Z"/>'
    '<path d="M232 160H280L276 400H236Z"/>'
    '<path d="M336 160H384L392 400H348Z"/>'
    '</svg>trivet</a>'
)


def home(enabled: list[Spec], configured: list[Spec], theme: str = "",
         suggest: bool = False, has_keys: bool = True) -> str:
    off = len(configured) - len(enabled)
    pills = " ".join(_engine_pill(s) for s in enabled)
    more = (f'<a class="more" href="/preferences" title="{off} more available"'
            f' aria-label="{off} more engines available">+</a>' if off > 0 else "")
    engines_block = (f'<span class="pills">{pills}</span>{more}' if enabled else
                     '<a href="/settings/keys">No engines yet. Add an API key</a>')
    setup_banner = (
        '<aside class="setup-banner" aria-label="API key setup">'
        'Firecrawl works without a key but rate-limits back-to-back searches. '
        '<a href="/settings/keys">Add API keys →</a></aside>'
        if enabled and not has_keys else ""
    )
    main_html = f"""<div class="home">
  <h1 class="sr-only">Trivet search</h1>
  {_BRAND}
  <div class="tag">A search engine over agentic indexes.</div>
  {_search_form("", suggest=suggest)}
  <div class="engines">{engines_block}</div>
  {setup_banner}
</div>"""
    footer = """<footer style="justify-content:center;border:0;margin-top:26px">
  <a href="/settings/keys">API keys</a><a href="/preferences">Preferences</a>
  <a href="/settings/capsules">Capsules</a><a href="/settings/domains">Domains</a>
  <a href="/settings/bangs">Bangs</a><a href="/stats">Engine stats</a><a href="/about">About</a>
</footer>"""
    return _page("trivet", main_html, footer=footer, theme=theme, include_suggest=suggest)


IMAGE_SIZE_LABELS = (
    ("", "All sizes"),
    ("large", "Large (≥1000px)"),
    ("wide", "Wide"),
    ("portrait", "Portrait"),
    ("square", "Square"),
)
VIDEO_DURATION_LABELS = (
    ("", "Any length"),
    ("short", "Short (<5m)"),
    ("medium", "Medium (5–20m)"),
    ("long", "Long (>20m)"),
)
ORDER_LABELS = (
    ("relevance", "Relevance"),
    ("recency", "Recency"),
    ("website", "Website"),
)
_HL_STOP = {
    "a", "an", "the", "of", "for", "to", "in", "on", "and", "or", "is", "are",
    "was", "were", "be", "with", "how", "what", "why", "when", "vs", "it",
    "this", "that", "from", "by", "at", "as", "into", "about",
}


NAV_ITEMS = (
    ("/settings/keys", "API keys"),
    ("/preferences", "Preferences"),
    ("/stats", "Engine stats"),
    ("/about", "About"),
)


def _nav(current: str = "", auth_enabled: bool = False,
         prefs_href: str = "/preferences") -> str:
    links: list[str] = []
    for href, label in NAV_ITEMS:
        target = prefs_href if href == "/preferences" else href
        cur = ' class="on" aria-current="page"' if current == href else ""
        links.append(f'<a{cur} href="{escape(target)}">{escape(label)}</a>')
    if auth_enabled:
        links.append('<a href="/logout">Log out</a>')
    return f'<nav class="nav" aria-label="Primary">{"".join(links)}</nav>'


def _top_header(current: str = "", auth_enabled: bool = False,
                q: str = "", suggest: bool = False) -> str:
    return f"""<header class="top"><div class="wrap inner">
  {_BRAND}
  {_search_form(q, suggest=suggest)}
  {_nav(current, auth_enabled)}
</div></header>"""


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


def _settings_list(items: list[str], list_class: str, empty_text: str = "") -> str:
    """Wrap non-empty settings rows in a semantic ul/li list; otherwise render p.empty."""
    if not items:
        return f'<p class="empty">{escape(empty_text)}</p>' if empty_text else ""
    lis = "".join(f"<li>{item}</li>" for item in items)
    return f'<ul class="slist {escape(list_class)}" role="list">{lis}</ul>'


def _action_aria_label(label: str, item: str, *, context: str = "") -> str:
    """Build a WCAG 2.5.3-compliant aria-label starting with the exact visible label."""
    parts = [label.strip()]
    if context:
        parts.append(context.strip())
    parts.append(item)
    return " ".join(p for p in parts if p)


def _settings_action_button(
    label: str,
    item: str,
    *,
    context: str = "",
    cls: str = "",
    btn_type: str = "",
    name: str = "",
    value: str = "",
    formnovalidate: bool = False,
    disabled: bool = False,
    title: str = "",
    confirm: str = "",
) -> str:
    """Render a settings row button with an escaped item-scoped aria-label."""
    aria = _action_aria_label(label, item, context=context)
    attrs: list[str] = []
    if btn_type:
        attrs.append(f'type="{escape(btn_type)}"')
    if cls:
        attrs.append(f'class="{escape(cls)}"')
    if name:
        attrs.append(f'name="{escape(name)}"')
    if value:
        attrs.append(f'value="{escape(value)}"')
    if formnovalidate:
        attrs.append("formnovalidate")
    if title:
        attrs.append(f'title="{escape(title)}"')
    if confirm:
        attrs.append(f'data-confirm="{escape(confirm)}"')
    attrs.append(f'aria-label="{escape(aria)}"')
    if disabled:
        attrs.append("disabled")
    return f'<button {" ".join(attrs)}>{escape(label)}</button>'


def _settings_action_link(
    label: str,
    item: str,
    href: str,
    *,
    context: str = "",
    cls: str = "btnlink",
) -> str:
    """Render a settings row link with an escaped item-scoped aria-label."""
    aria = _action_aria_label(label, item, context=context)
    cls_attr = f' class="{escape(cls)}"' if cls else ""
    return (
        f'<a{cls_attr} href="{escape(href)}" '
        f'aria-label="{escape(aria)}">{escape(label)}</a>'
    )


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


def _search_params(q: str, engines_on: set[str], time_range: str, ss: str, per: int,
                   mode: str = "web", *, page: int | None = None,
                   capsule: str = "", img_size: str = "", duration: str = "",
                   web_override: bool = False, personalized: bool = True,
                   order: str = "relevance", verbatim: bool = False,
                   **overrides: object) -> dict[str, object]:
    params: dict[str, object] = {
        "q": q,
        "tab": mode if mode in ("images", "news", "videos") else "",
        "capsule": capsule if mode == "web" else "",
        "size": img_size if mode == "images" else "",
        "duration": duration if mode == "videos" else "",
        "page": page,
        "engines": ",".join(sorted(engines_on)),
        "time": time_range,
        "ss": ss,
        "per": per,
        "web": 1 if web_override else "",
        "personalized": "0" if not personalized else "",
        "order": order if (mode != "images" and order in ("recency", "website")) else "",
        "verbatim": "1" if (mode != "images" and verbatim) else "",
    }
    params.update(overrides)
    return {k: v for k, v in params.items() if v}


def _search_url(q: str, engines_on: set[str], time_range: str, ss: str, per: int,
                mode: str = "web", *, page: int | None = None,
                capsule: str = "", img_size: str = "", duration: str = "",
                web_override: bool = False, personalized: bool = True,
                order: str = "relevance", verbatim: bool = False,
                **overrides: object) -> str:
    return "/search?" + urlencode(_search_params(
        q, engines_on, time_range, ss, per, mode,
        page=page, capsule=capsule, img_size=img_size, duration=duration,
        web_override=web_override, personalized=personalized,
        order=order, verbatim=verbatim, **overrides,
    ))


def _filters(q: str, engines_on: set[str], all_engines: list[Spec],
             time_range: str, ss: str, per: int, mode: str = "web",
             capsule=None, all_capsules: list | None = None,
             extra_html: str = "", img_size: str = "", duration: str = "",
             web_override: bool = False, personalized: bool = True,
             show_personalized: bool = False,
             order: str = "relevance", verbatim: bool = False) -> str:
    cap_slug = getattr(capsule, "slug", "") if capsule else ""
    time_map = dict(TIME_LABELS)
    order_map = dict(ORDER_LABELS)
    cur_order = order if (mode != "images" and order in order_map) else "relevance"
    cur_verbatim = bool(verbatim) and mode != "images"

    def base_params(**over) -> dict[str, object]:
        kw: dict[str, object] = {
            "capsule": cap_slug,
            "img_size": img_size,
            "duration": duration,
            "web_override": web_override,
            "personalized": personalized,
            "order": cur_order,
            "verbatim": cur_verbatim,
        }
        kw.update(over)
        return _search_params(q, engines_on, time_range, ss, per, mode, **kw)

    def base(**over):
        return "/search?" + urlencode(base_params(**over))

    dropdowns: list[str] = []
    aria_cur = ' aria-current="true"'

    # 1. Capsule dropdown (Web mode)
    if mode == "web" and all_capsules:
        cap_label = capsule.name if capsule else "All web"
        cap_active = " is-active" if capsule else ""
        reset_time = ("any" if (capsule and capsule.time_range and time_range == capsule.time_range)
                      else time_range)
        all_web_cur = aria_cur if not cap_slug else ""
        cap_items = [
            f'<a class="{"on" if not cap_slug else ""}"{all_web_cur} href="{escape(base(capsule="", time=reset_time))}">'
            f'<span>All web</span><span aria-hidden="true">{"✓" if not cap_slug else ""}</span></a>'
        ]
        for c in all_capsules:
            on = cap_slug == c.slug
            on_cur = aria_cur if on else ""
            over_time = "" if (c.time_range and not on) else time_range
            cap_items.append(
                f'<a class="{"on" if on else ""}"{on_cur} href="{escape(base(capsule=c.slug, time=over_time))}" '
                f'title="{escape(c.description or c.name)}">'
                f'<span>{escape(c.name)}</span><span aria-hidden="true">{"✓" if on else ""}</span></a>'
            )
        cap_items.append('<div class="fsep"></div>')
        cap_items.append('<a class="fmanage" href="/settings/capsules">Manage capsules →</a>')
        dropdowns.append(
            f'<details class="fdd{cap_active}">'
            f'<summary>'
            f'<span class="fdd-lbl">Capsule</span> '
            f'<span class="fdd-val">{escape(cap_label)}</span>'
            f'<span class="fdd-chev" aria-hidden="true">▾</span></summary>'
            f'<div class="fdd-menu">{"".join(cap_items)}</div></details>'
        )

    # 1b. Duration dropdown (Videos mode — placed first to match Videos filter bar)
    if mode == "videos":
        dur_map = dict(VIDEO_DURATION_LABELS)
        dur_label = dur_map.get(duration, "Any length")
        dur_active = " is-active" if duration else ""
        dur_items = [
            f'<a class="{"on" if duration == key else ""}"{aria_cur if duration == key else ""} href="{escape(base(duration=key))}">'
            f'<span>{escape(lbl)}</span><span aria-hidden="true">{"✓" if duration == key else ""}</span></a>'
            for key, lbl in VIDEO_DURATION_LABELS
        ]
        dropdowns.append(
            f'<details class="fdd{dur_active}">'
            f'<summary>'
            f'<span class="fdd-lbl">Duration</span> '
            f'<span class="fdd-val">{escape(dur_label)}</span>'
            f'<span class="fdd-chev" aria-hidden="true">▾</span></summary>'
            f'<div class="fdd-menu">{"".join(dur_items)}</div></details>'
        )

    # 2. Time dropdown
    time_label = time_map.get(time_range, "Any time")
    time_active = " is-active" if time_range and time_range != "any" else ""
    time_items = [
        f'<a class="{"on" if time_range == key else ""}"{aria_cur if time_range == key else ""} href="{escape(base(time=key))}">'
        f'<span>{escape(label)}</span><span aria-hidden="true">{"✓" if time_range == key else ""}</span></a>'
        for key, label in TIME_LABELS
    ]
    dropdowns.append(
        f'<details class="fdd{time_active}">'
        f'<summary>'
        f'<span class="fdd-lbl">Time</span> '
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
            f'<a class="{"on" if img_size == key else ""}"{aria_cur if img_size == key else ""} href="{escape(base(size=key))}">'
            f'<span>{escape(lbl)}</span><span aria-hidden="true">{"✓" if img_size == key else ""}</span></a>'
            for key, lbl in IMAGE_SIZE_LABELS
        ]
        dropdowns.append(
            f'<details class="fdd{size_active}">'
            f'<summary>'
            f'<span class="fdd-lbl">Size</span> '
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
    if mode in ("images", "news", "videos"):
        hidden_fields.append(f'<input type="hidden" name="tab" value="{escape(mode)}">')
    if mode == "web" and cap_slug:
        hidden_fields.append(f'<input type="hidden" name="capsule" value="{escape(cap_slug)}">')
    if mode == "images" and img_size:
        hidden_fields.append(f'<input type="hidden" name="size" value="{escape(img_size)}">')
    if mode == "videos" and duration:
        hidden_fields.append(f'<input type="hidden" name="duration" value="{escape(duration)}">')
    if time_range and time_range != "any":
        hidden_fields.append(f'<input type="hidden" name="time" value="{escape(time_range)}">')
    if ss and ss != "moderate":
        hidden_fields.append(f'<input type="hidden" name="ss" value="{escape(ss)}">')
    if per:
        hidden_fields.append(f'<input type="hidden" name="per" value="{per}">')
    if web_override:
        hidden_fields.append('<input type="hidden" name="web" value="1">')
    if not personalized:
        hidden_fields.append('<input type="hidden" name="personalized" value="0">')
    if mode != "images" and cur_order in ("recency", "website"):
        hidden_fields.append(f'<input type="hidden" name="order" value="{escape(cur_order)}">')
    if cur_verbatim:
        hidden_fields.append('<input type="hidden" name="verbatim" value="1">')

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
        f'<summary>'
        f'<span class="fdd-lbl">Engines</span> '
        f'<span class="fdd-val">{escape(eng_summary)}</span>'
        f'<span class="fdd-chev" aria-hidden="true">▾</span></summary>'
        f'<div class="fdd-menu">'
        f'<form class="fdd-form" method="get" action="/search">'
        f'{"".join(hidden_fields)}{"".join(checks)}'
        f'<div class="fdd-foot">{reset_link}<button type="submit">Apply</button></div>'
        f'</form></div></details>'
    )

    # 4. Order dropdown and Verbatim toggle (Web and News modes only)
    verb_html = ""
    if mode != "images":
        order_label = order_map.get(cur_order, "Relevance")
        order_active = " is-active" if cur_order != "relevance" else ""
        order_items = [
            f'<a class="{"on" if cur_order == key else ""}"{aria_cur if cur_order == key else ""} href="{escape(base(order=key))}">'
            f'<span>{escape(label)}</span><span aria-hidden="true">{"✓" if cur_order == key else ""}</span></a>'
            for key, label in ORDER_LABELS
        ]
        dropdowns.append(
            f'<details class="fdd{order_active}">'
            f'<summary>'
            f'<span class="fdd-lbl">Order</span> '
            f'<span class="fdd-val">{escape(order_label)}</span>'
            f'<span class="fdd-chev" aria-hidden="true">▾</span></summary>'
            f'<div class="fdd-menu">{"".join(order_items)}</div></details>'
        )
        verb_params = base_params(verbatim=not cur_verbatim)
        verb_hidden = "".join(
            f'<input type="hidden" name="{escape(str(k))}" value="{escape(str(v))}">'
            for k, v in verb_params.items()
        )
        verb_cls = "verb-toggle is-active" if cur_verbatim else "verb-toggle"
        verb_pressed = "true" if cur_verbatim else "false"
        verb_label = "Verbatim: On" if cur_verbatim else "Verbatim"
        verb_title = ("Exact query matching is active — click to turn off verbatim mode"
                      if cur_verbatim else "Match exact query text locally without synonym expansion")
        verb_html = (
            f'<form class="verb-form" method="get" action="/search">{verb_hidden}'
            f'<button type="submit" class="{verb_cls}" '
            f'aria-pressed="{verb_pressed}" title="{escape(verb_title)}">'
            f'<span>{verb_label}</span></button></form>'
        )

    pers_html = ""
    if show_personalized:
        pers_params = base_params(personalized=not personalized)
        pers_hidden = "".join(
            f'<input type="hidden" name="{escape(str(k))}" value="{escape(str(v))}">'
            for k, v in pers_params.items()
        )
        pers_cls = "pers-toggle on" if personalized else "pers-toggle is-off"
        pers_pressed = "true" if personalized else "false"
        pers_label = "Personalized" if personalized else "Personalized: Off"
        pers_title = ("Personal domain rules are active — click to show unpersonalized results"
                      if personalized else "Showing unpersonalized results — click to re-enable domain rules")
        pers_html = (
            f'<form class="pers-form" method="get" action="/search">{pers_hidden}'
            f'<button type="submit" class="{pers_cls}" '
            f'aria-pressed="{pers_pressed}" title="{escape(pers_title)}">'
            f'<span>{pers_label}</span></button></form>'
        )
    return f'<div class="filters">{"".join(dropdowns)}{verb_html}{pers_html}{extra_html}</div>'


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


def _smallweb_badge(is_small: bool) -> str:
    if not is_small:
        return ""
    return '<span class="sw-badge" title="Independent site on Kagi\'s Small Web list">Small Web</span>'


def _site_query(q: str, host: str, *, exclude: bool = False) -> str:
    prefix = "-site:" if exclude else "site:"
    stripped = re.sub(
        r"(?:^|\s)-?site:" + re.escape(host) + r"(?=\s|$)",
        " ", q or "", flags=re.I,
    )
    base_q = " ".join(stripped.split()).strip()
    return f"{base_q} {prefix}{host}".strip()


def _domain_menu(domain: str, user_rule: str = "", csrf: str = "",
                 next_url: str = "", more_site_url: str = "",
                 exclude_site_url: str = "", page_url: str = "",
                 rep=None, is_small: bool = False,
                 matched_domain: str = "") -> str:
    if not domain:
        return ""
    if rep is not None and getattr(rep, "flagged", False):
        rep_label = FLAG_LABELS.get(rep.category, rep.category)
        rep_html = f'<span class="dmenu-rep bad">{escape(rep_label)}</span>'
    else:
        rep_html = '<span class="dmenu-rep">No flags</span>'
    parts: list[str] = [f'<div class="dmenu-head"><span>{escape(domain)}</span>{rep_html}</div>']
    meta_bits: list[str] = []
    if rep is not None and getattr(rep, "flagged", False) and (rep.detail or rep.source):
        meta_bits.append(f'Reputation: {escape(rep.detail or rep.source)}')
    meta_bits.append("Small Web: Independent site" if is_small else "Small Web: No")
    inherited = bool(matched_domain and matched_domain != domain)
    if inherited:
        meta_bits.append(f'Rule inherited from {escape(matched_domain)}')
    parts.append(f'<div class="dmenu-meta">{" · ".join(meta_bits)}</div>')
    if csrf:
        def _btn(act: str, label: str, extra_cls: str = "") -> str:
            active = (not user_rule) if act == "normal" else (user_rule == act)
            cls_bits = []
            if active:
                cls_bits.append("is-on")
            if extra_cls:
                cls_bits.append(extra_cls)
            cls = f' class="{" ".join(cls_bits)}"' if cls_bits else ""
            pressed = "true" if active else "false"
            return (f'<button type="submit" name="action" value="{act}"{cls} '
                    f'aria-pressed="{pressed}">{label}</button>')

        matched_input = (
            f'<input type="hidden" name="matched_domain" value="{escape(matched_domain)}">'
            if inherited else ""
        )
        parts.append(
            f'<form method="post" action="/domains/action">'
            f'<input type="hidden" name="csrf" value="{escape(csrf)}">'
            f'<input type="hidden" name="domain" value="{escape(domain)}">'
            f'{matched_input}'
            f'<input type="hidden" name="next" value="{escape(next_url or "/settings/domains")}">'
            f'<div class="dmenu-tiers" role="group" aria-label="Domain ranking tier">'
            f'{_btn("block", "Block", "danger")}'
            f'{_btn("lower", "Lower")}'
            f'{_btn("normal", "Normal")}'
            f'{_btn("raise", "Raise")}'
            f'{_btn("pin", "Pin")}'
            f'</div></form>'
        )
        if inherited:
            parts.append(
                f'<form method="post" action="/domains/action" class="dmenu-clear-form">'
                f'<input type="hidden" name="csrf" value="{escape(csrf)}">'
                f'<input type="hidden" name="domain" value="{escape(matched_domain)}">'
                f'<input type="hidden" name="action" value="normal">'
                f'<input type="hidden" name="next" value="{escape(next_url or "/settings/domains")}">'
                f'<button type="submit" class="dmenu-clear">'
                f'Clear inherited rule ({escape(matched_domain)})</button></form>'
            )
    if more_site_url or exclude_site_url or page_url:
        if csrf:
            parts.append('<div class="dsep"></div>')
    if more_site_url:
        parts.append(f'<a href="{escape(more_site_url)}">More from this site</a>')
    if exclude_site_url:
        parts.append(f'<a href="{escape(exclude_site_url)}">Exclude this site</a>')
    if page_url and _safe_href(page_url) != "#":
        wb_href = f"https://web.archive.org/web/*/{page_url}"
        parts.append(
            f'<a href="{escape(wb_href)}" target="_blank" rel="noopener">Wayback Machine ↗</a>'
        )
    parts.append('<a href="/settings/domains">Manage domains →</a>')
    return (f'<details class="dact"><summary aria-label="Domain actions for {escape(domain)}" '
            f'title="Domain options">···</summary>'
            f'<div class="dmenu">{"".join(parts)}</div></details>')


def _provenance_labels(hit_engines: list[str] | set[str] | tuple[str, ...],
                       engines: dict[str, Spec]) -> list[str]:
    """Return known engine display labels in stable Spec order."""
    order = {s.name: i for i, s in enumerate(engines.values())}
    return [engines[e].label for e in sorted(hit_engines, key=lambda n: order.get(n, 99))
            if e in engines]


def _result(hit: MergedHit, engines: dict[str, Spec], position: int = 0,
            rep=None, new_tab: bool = False, mode: str = "web",
            user_rule: str = "", matched_domain: str = "", csrf: str = "",
            next_url: str = "", more_site_url: str = "",
            exclude_site_url: str = "", indie_badge: str = "",
            is_small: bool = False, query: str = "") -> str:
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
    names = _provenance_labels(hit.engines, engines)
    provenance = (f'<div class="prov">Found by {escape(" · ".join(names))}</div>'
                  if names else "")
    # Same page, different query string: that is a URL variant, not a reprint, and
    # saying otherwise reads as a broken duplicate to a human.
    dupe = ""
    if len(hit.duplicates) >= 2:
        dupe = f'<div class="dupes">{len(hit.duplicates) + 1} URLs merged</div>'
    indie_html = (
        f'<span class="urule" data-act="raise" title="Verified independent site">{escape(indie_badge)}</span>'
        if indie_badge else _smallweb_badge(is_small)
    )
    menu = _domain_menu(hit.domain, user_rule=user_rule, csrf=csrf,
                        next_url=next_url, more_site_url=more_site_url,
                        exclude_site_url=exclude_site_url, page_url=hit.url,
                        rep=rep, is_small=is_small, matched_domain=matched_domain)
    snip_html = f'<p>{_highlight_snippet(hit.snippet, query)}</p>' if hit.snippet else ""
    return f"""<article class="res">
  <div class="src">{src_lead}{indie_html}{_user_rule_badge(user_rule)}{_flag(rep)}<span class="date">{date}</span>{menu}</div>
  <h2><a href="{escape(_safe_href(hit.url))}" rel="noopener"{' target="_blank"' if new_tab else ''} data-pos="{position}">{escape(hit.title)}</a></h2>
  {snip_html}
  {provenance}
  {dupe}
</article>"""


def _image_result(hit: MergedHit, engines: dict[str, Spec],
                  rep=None, new_tab: bool = False,
                  user_rule: str = "", matched_domain: str = "",
                  csrf: str = "", next_url: str = "",
                  more_site_url: str = "", exclude_site_url: str = "",
                  is_small: bool = False) -> str:
    src = thumb_proxy.proxy_path(hit.thumb_url or hit.image_url)
    if not src:
        return ""
    preview_src = thumb_proxy.proxy_path(hit.image_url or hit.thumb_url) or src
    names = _provenance_labels(hit.engines, engines)
    eng_txt = " · ".join(names)
    prov = "Found by " + eng_txt if eng_txt else ""
    agree = (f'<span class="iagree" title="{escape(prov)}">{len(names)}×</span>'
             if len(names) > 1 else "")
    dim_txt = f"{hit.width}×{hit.height}" if hit.width and hit.height else ""
    dim = f'<span class="idim">{dim_txt}</span>' if dim_txt else ""
    page_href = _safe_href(hit.url)
    full_href = _safe_href(hit.image_url or hit.url)
    prov_attr = f' title="{escape(prov)}"' if prov else ""
    flag_attrs = ""
    if rep is not None and getattr(rep, "flagged", False):
        fl = FLAG_LABELS.get(rep.category, rep.category)
        ft = "Flagged as " + fl + (" by " + (rep.detail or rep.source) if (rep.detail or rep.source) else "")
        flag_attrs = (f' data-flag-cat="{escape(rep.category)}"'
                      f' data-flag-label="{escape(fl)}"'
                      f' data-flag-title="{escape(ft)}"')
    menu = _domain_menu(hit.domain, user_rule=user_rule, csrf=csrf,
                        next_url=next_url, more_site_url=more_site_url,
                        exclude_site_url=exclude_site_url, page_url=hit.url,
                        rep=rep, is_small=is_small, matched_domain=matched_domain)
    return f"""<figure class="ires"{prov_attr}>
  <button type="button" class="ithumb" aria-haspopup="dialog"
     data-thumb="{escape(src)}" data-preview="{escape(preview_src)}"
     data-preview-src="{escape(preview_src)}" data-page-url="{escape(page_href)}"
     data-full-url="{escape(full_href)}" data-title="{escape(hit.title)}"
     data-domain="{escape(hit.domain)}" data-dim="{escape(dim_txt)}"
     data-engines="{escape(eng_txt)}"{flag_attrs}>
    <img src="{escape(src)}" alt="{escape(hit.title)}" loading="lazy" decoding="async">
    {dim}
  </button>
  <figcaption class="icap">
    <button type="button" class="ititle" aria-haspopup="dialog">{escape(hit.title)}</button>
    <div class="imeta">
      <span class="dom">{escape(hit.domain)}</span>{_smallweb_badge(is_small)}{_user_rule_badge(user_rule)}{_flag(rep)}{agree}
      <a class="ifull" href="{escape(full_href)}" target="_blank" rel="noopener"
         aria-label="Open full image from {escape(hit.domain)}">Full</a>{menu}
    </div>
  </figcaption>
</figure>"""


def _video_result(hit: MergedHit, engines: dict[str, Spec], position: int = 0,
                  rep=None, new_tab: bool = False,
                  user_rule: str = "", matched_domain: str = "",
                  csrf: str = "", next_url: str = "",
                  more_site_url: str = "", exclude_site_url: str = "",
                  is_small: bool = False) -> str:
    src = thumb_proxy.proxy_path(hit.thumb_url) if hit.thumb_url else ""
    page_href = _safe_href(hit.url)
    target = ' target="_blank"' if new_tab else ""
    if src:
        thumb_inner = f'<img src="{escape(src)}" alt="{escape(hit.title)}" loading="lazy" decoding="async">'
    else:
        thumb_inner = (
            '<div class="vthumb-empty" aria-hidden="true">'
            '<svg viewBox="0 0 24 24" fill="currentColor"><path d="M8 5v14l11-7z"/></svg>'
            '</div>'
        )
    dur_html = f'<span class="vdur">{escape(hit.duration)}</span>' if hit.duration else ""
    creator = hit.channel or (hit.source_name if hit.source_name.lower() != hit.domain.lower() else "")
    chan_dom = f"{creator} · {hit.domain}" if creator else hit.domain
    names = _provenance_labels(hit.engines, engines)
    age_txt = fmt_video_age(hit.published) if hit.published else ""
    sub_parts = [p for p in (age_txt, *names) if p]
    sub_html = f'<p class="vsub">{escape(" · ".join(sub_parts))}</p>' if sub_parts else ""
    menu = _domain_menu(hit.domain, user_rule=user_rule, csrf=csrf,
                        next_url=next_url, more_site_url=more_site_url,
                        exclude_site_url=exclude_site_url, page_url=hit.url,
                        rep=rep, is_small=is_small, matched_domain=matched_domain)
    return f"""<article class="vres">
  <a class="vthumb" href="{escape(page_href)}" rel="noopener"{target} data-pos="{position}">
    {thumb_inner}
    {dur_html}
  </a>
  <h2 class="vhead"><a class="vtitle" href="{escape(page_href)}" rel="noopener"{target} data-pos="{position}">{escape(hit.title)}</a></h2>
  <div class="vmeta">
    <div class="vmeta-main"><span class="vchan" title="{escape(chan_dom)}">{escape(chan_dom)}</span>{_smallweb_badge(is_small)}{_user_rule_badge(user_rule)}{_flag(rep)}</div>
    {menu}
  </div>
  {sub_html}
</article>"""


_ANSWER_TOKEN = re.compile(
    r"\[([^\]\n]{1,300})\]\((https?://[^\s)]+)\)|((?:\[\d{1,2}\])+)|(\*\*[^*\n]{1,300}\*\*)")


def _canonical_citations(citations: list) -> tuple[list[tuple[object, str]], dict[int, int]]:
    """Deduplicate valid citations and map original 1-based indexes to canonical 1-based indexes."""
    visible: list[tuple[object, str]] = []
    index_map: dict[int, int] = {}
    url_to_canon: dict[str, int] = {}
    for orig_idx, citation in enumerate(citations, start=1):
        href = _safe_href(getattr(citation, "url", ""))
        if href == "#":
            continue
        if href in url_to_canon:
            index_map[orig_idx] = url_to_canon[href]
            continue
        canon_idx = len(visible) + 1
        url_to_canon[href] = canon_idx
        index_map[orig_idx] = canon_idx
        visible.append((citation, href))
    return visible, index_map


def _answer_inline(text: str, visible_sources: list[tuple[object, str]],
                   index_map: dict[int, int], target: str) -> str:
    """Escape vendor prose while preserving only links, renumbered [n] citations and bold."""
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
            seen_in_cluster: set[int] = set()
            for marker in re.findall(r"\d{1,2}", number):
                canon_idx = index_map.get(int(marker))
                if canon_idx is None or canon_idx in seen_in_cluster:
                    continue
                seen_in_cluster.add(canon_idx)
                source, href = visible_sources[canon_idx - 1]
                cluster.append(
                    f'<sup class="qcite"><a href="{escape(href)}" '
                    f'rel="noopener"{target} aria-label="Source {canon_idx}: {escape(source.title)}">'
                    f'[{canon_idx}]</a></sup>')
            if cluster:
                out.append(f'<span class="qcluster">{"".join(cluster)}</span>')
        elif bold:
            out.append(f"<strong>{escape(bold[2:-2])}</strong>")
        pos = match.end()
    out.append(escape(text[pos:]).replace("\n", "<br>"))
    return "".join(out)


def _quick_answer(answer, new_tab: bool = False, *, query: str = "",
                  sync_url: str = "", prefs_url: str = "/preferences") -> str:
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
    copy_btn = '<button type="button" class="qcopy">Copy</button>' if answer.ok else ""
    head = (f'<div class="qhead"><h2 id="quick-answer-title">Quick answer</h2>'
            f'<span class="qsep" aria-hidden="true">·</span>'
            f'<span class="qengine">{escape(label)}</span>'
            f'<span class="qmeta" title="{timing_title}">{escape(timing)}</span>{copy_btn}</div>')
    if not answer.ok:
        api_url = ""
        if query:
            api_url = "/api/answer?" + urlencode({"q": query, "engine": answer.engine})
        retry_sync = ""
        if sync_url:
            sep = "&" if "?" in sync_url else "?"
            nojs_url = sync_url if "nocache=" in sync_url else f"{sync_url}{sep}nocache=1"
            retry_sync = f'<noscript><p class="qnoscript"><a href="{escape(nojs_url)}">Retry without JavaScript</a></p></noscript>'
        prefs_href = prefs_url or "/preferences"
        retry_btn = '<button type="button" class="qretry" data-answer-retry="1">Retry</button>' if api_url else ""
        data_attrs = (
            f' data-answer-query="{escape(query)}"'
            f' data-answer-engine="{escape(answer.engine)}"'
            f' data-answer-label="{escape(label)}"'
            f' data-answer-prefs="{escape(prefs_href)}"'
            f' data-answer-url="{escape(api_url)}"'
        )
        return (f'<aside class="quick" aria-labelledby="quick-answer-title"{data_attrs}>{head}'
                f'<div class="qerror-row"><p class="qerror">{escape(label)} could not answer: '
                f'{escape(answer.error or "unknown error")} Web results are unaffected.</p></div>'
                f'<div class="qfoot"><div class="qactions">{retry_btn}'
                f'<a class="qaction" href="{escape(prefs_href)}">Switch provider</a></div></div>'
                f'{retry_sync}</aside>')
    visible_sources, index_map = _canonical_citations(answer.citations)
    paragraphs = re.split(r"\n\s*\n", answer.text.strip())
    content = "".join(f'<p>{_answer_inline(p, visible_sources, index_map, target)}</p>'
                      for p in paragraphs if p.strip())
    sources = ""
    if visible_sources:
        rows = "".join(
            f'<li><a href="{escape(href)}" rel="noopener"{target}>'
            f'{escape(c.title)}</a><span class="qdomain">{escape(urlsplit(href).netloc)}</span></li>'
            for c, href in visible_sources)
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


def _quick_answer_pending(engine: str, api_url: str, fallback_url: str,
                          prefs_url: str = "/preferences") -> str:
    spec = BY_NAME.get(engine)
    label = spec.label if spec else engine
    return (
        f'<aside class="quick qpending qloading" aria-labelledby="quick-answer-title" '
        f'aria-busy="true" data-answer-url="{escape(api_url)}" '
        f'data-fallback-url="{escape(fallback_url)}" '
        f'data-engine-label="{escape(label)}" data-prefs-url="{escape(prefs_url)}">'
        f'<div class="qhead"><h2 id="quick-answer-title">Quick answer</h2>'
        f'<span class="qsep" aria-hidden="true">·</span>'
        f'<span class="qengine">{escape(label)}</span>'
        f'<span class="qmeta">loading…</span></div>'
        f'<p class="qload"><span class="qdot" aria-hidden="true"></span>'
        f'<span>Loading answer… Web results are ready below.</span></p>'
        f'<div class="qskel" aria-hidden="true">'
        f'<div class="qskel-line"></div><div class="qskel-line mid"></div>'
        f'<div class="qskel-line short"></div></div>'
        f'<div class="qfoot"><a class="qaction" href="{escape(prefs_url)}">Switch provider</a></div>'
        f'<noscript><p class="qnoscript">JavaScript is off — '
        f'<a href="{escape(fallback_url)}">load quick answer →</a> '
        f'(reuses cached web results).</p></noscript></aside>'
    )


def _unwrap_cooldown_reason(error: str | None) -> str:
    norm = (error or "").strip()
    m = re.match(r"^cooldown\s*\([^·]*·\s*(.+)\)$", norm, re.I)
    return m.group(1).strip() if m else norm


def classify_error(error: str | None) -> str:
    """Classify raw or cooldown-wrapped engine error strings into recovery buckets."""
    low = _unwrap_cooldown_reason(error).lower()
    if any(tok in low for tok in ("http 401", "http 403", "unauthorized", "forbidden", "api key", "invalid key")):
        return "auth"
    if any(tok in low for tok in ("http 402", "http 429", "quota", "rate limit", "credit", "payment")):
        return "quota"
    if "timeout" in low or "timed out" in low or "http 408" in low or "http 504" in low:
        return "timeout"
    return "general"


def _describe_engine_error(label: str, error: str | None) -> str:
    raw = (error or "").strip()
    low = raw.lower()
    inner = _unwrap_cooldown_reason(raw)
    inner_low = inner.lower()
    if low.startswith("cooldown"):
        if "http 401" in inner_low or "http 403" in inner_low:
            return f"{label} rejected its API key and is paused"
        if "http 402" in inner_low:
            return f"{label} ran out of credits and is paused"
        if "http 429" in inner_low:
            return f"{label} hit its rate limit and is paused"
        if "timeout" in inner_low:
            return f"{label} timed out repeatedly and is paused"
        return f"{label} is temporarily paused after recent errors"
    if "http 401" in inner_low or "http 403" in inner_low:
        return f"{label} rejected its API key"
    if "http 402" in inner_low:
        return f"{label} ran out of credits"
    if "http 429" in inner_low:
        return f"{label} is rate limiting requests"
    if re.search(r"\bhttp 5\d\d\b", inner_low):
        return f"{label} is temporarily unavailable"
    if inner_low.startswith("http "):
        return f"{label} returned an error ({inner})"
    if "timeout" in inner_low or "timed out" in inner_low:
        return f"{label} timed out"
    if any(tok in inner_low for tok in ("connect", "network", "readerror", "remoteprotocol", "proxy", "ssl")):
        return f"Could not reach {label}"
    return f"{label} returned an error"


def _fmt_cooldown_detail(r: EngineResult) -> str:
    inner = _unwrap_cooldown_reason(r.error) or "failed"
    cd = getattr(r, "cooldown_s", None)
    if cd and cd > 0:
        mins = max(1, (int(cd) + 59) // 60)
        return f"{inner} · paused {mins}m"
    return inner


def _error_banner(failed: list[EngineResult], by_name: dict[str, Spec],
                  refresh_url: str) -> str:
    if not failed:
        return ""
    rows: list[str] = []
    for r in failed:
        label = by_name[r.name].label if r.name in by_name else r.name
        cat = classify_error(r.error)
        desc = _describe_engine_error(label, r.error)
        cd = getattr(r, "cooldown_s", None)
        pause = f" (paused {max(1, (int(cd) + 59) // 60)}m)" if (cd and cd > 0) else ""
        if cat == "auth":
            rows.append(
                f'<div class="errrow err-auth"><span class="err-main"><b>Auth:</b> '
                f'{escape(desc)}{escape(pause)}.</span>'
                f'<a class="err-action" href="/settings/keys">Manage API keys</a></div>'
            )
        elif cat == "quota":
            rows.append(
                f'<div class="errrow err-warn"><span class="err-main"><b>Quota / rate limit:</b> '
                f'{escape(desc)}{escape(pause)}.</span>'
                f'<a class="err-action" href="{escape(refresh_url)}">Retry</a></div>'
            )
        elif cat == "timeout":
            rows.append(
                f'<div class="errrow err-warn"><span class="err-main"><b>Timeout:</b> '
                f'{escape(desc)}{escape(pause)}.</span>'
                f'<a class="err-action" href="{escape(refresh_url)}">Retry</a></div>'
            )
        else:
            rows.append(
                f'<div class="errrow err-fail"><span class="err-main"><b>Unavailable:</b> '
                f'{escape(desc)}{escape(pause)}.</span>'
                f'<a class="err-action" href="{escape(refresh_url)}">Retry</a></div>'
            )
    return f'<div class="errbox categorized" role="status">{"".join(rows)}</div>'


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


def _quote_query(q: str, parsed_query=None) -> tuple[str, str]:
    """Build a quoted query for upstream exact-phrase retry, preserving non-phrase operators."""
    clean = getattr(parsed_query, "clean_query", "") if parsed_query is not None else ""
    bare = " ".join((clean or q).replace('"', " ").split())
    if not bare:
        return q, q
    parts: list[str] = [f'"{bare}"']
    if parsed_query is not None:
        path_map = dict(getattr(parsed_query, "include_paths", ()) or ())
        for d in getattr(parsed_query, "include_domains", ()) or ():
            parts.append(f"site:{d}{path_map.get(d, '')}")
        for d in getattr(parsed_query, "exclude_domains", ()) or ():
            parts.append(f"-site:{d}")
        for t in getattr(parsed_query, "exclude_terms", ()) or ():
            parts.append(f'-"{t}"' if " " in t else f"-{t}")
        if getattr(parsed_query, "after", ""):
            parts.append(f"after:{parsed_query.after}")
        if getattr(parsed_query, "before", ""):
            parts.append(f"before:{parsed_query.before}")
    return " ".join(parts), bare


def _join_list(items: list[str]) -> str:
    if not items:
        return ""
    if len(items) == 1:
        return items[0]
    if len(items) == 2:
        return f"{items[0]} and {items[1]}"
    return ", ".join(items[:-1]) + f", and {items[-1]}"


def _zero_engine_setup_card(
    mode: str,
    q: str,
    *,
    total_engines: list[Spec] | None,
    time_range: str,
    ss: str,
    personalized: bool,
    order: str,
    verbatim: bool,
) -> str:
    cap_mode = mode if mode in CAPABILITY_MODES else "web"
    titles = {
        "videos": "Video search needs an API key",
        "images": "Image search needs an API key",
        "news": "News search needs an API key",
        "web": "Web search needs an API key",
    }
    base_descs = {
        "videos": "Add a key for a video-capable engine to search videos:",
        "images": "Add a key for an image-capable engine to search images:",
        "news": "Add a key for a news-capable engine to search news:",
        "web": "Add a key for a search engine to search the web:",
    }
    cta_labels = {
        "videos": "Configure video API keys",
        "images": "Configure image API keys",
        "news": "Configure news API keys",
        "web": "Configure API keys",
    }
    covered = (
        [
            CAPABILITY_LABELS[m]
            for m in CAPABILITY_MODES
            if m != cap_mode and any(supports_capability(s, m) for s in total_engines)
        ]
        if total_engines
        else []
    )
    prefix = f"Your current setup covers {_join_list(covered)}. " if covered else ""
    desc = prefix + base_descs[cap_mode]

    capable_specs = specs_for_capability(cap_mode, SPECS)
    rows_html = []
    for spec in capable_specs:
        env_name = spec.env[0] if spec.env else ""
        env_html = f'<code class="setup-env">{escape(env_name)}</code>' if env_name else ""
        rows_html.append(
            f'<div class="setup-row">'
            f'<span class="setup-eng">{escape(spec.label)}</span>'
            f'{env_html}</div>'
        )
    list_html = f'<div class="setup-list">{"".join(rows_html)}</div>' if rows_html else ""

    keys_href = f"/settings/keys?capability={cap_mode}"
    actions = [f'<a class="primary" href="{escape(keys_href)}">{escape(cta_labels[cap_mode])}</a>']
    if cap_mode != "web":
        web_params: dict[str, str] = {"q": q} if q else {}
        if time_range and time_range != "any":
            web_params["time"] = time_range
        if ss and ss != "moderate":
            web_params["ss"] = ss
        if not personalized:
            web_params["personalized"] = "0"
        if order in ("recency", "website"):
            web_params["order"] = order
        if verbatim:
            web_params["verbatim"] = "1"
        web_href = ("/search?" + urlencode(web_params)) if q else "/"
        actions.append(f'<a href="{escape(web_href)}">Search Web instead</a>')

    return (
        f'<section class="setup-card" aria-labelledby="setup-heading">'
        f'<h2 class="setup-title" id="setup-heading">{escape(titles[cap_mode])}</h2>'
        f'<p class="setup-desc">{escape(desc)}</p>'
        f'{list_html}'
        f'<div class="setup-actions">{"".join(actions)}</div>'
        f'</section>'
    )


def _footer_engine_count(mode: str, tab_count: int, total_count: int | None) -> str:
    if mode in ("images", "news", "videos"):
        tab_noun = {"images": "image", "news": "news", "videos": "video"}[mode]
        tab_part = f"{tab_count} {tab_noun} {'engine' if tab_count == 1 else 'engines'}"
        if total_count is not None and total_count != tab_count:
            total_part = f"{total_count} {'engine' if total_count == 1 else 'engines'} total"
            return f"{tab_part} · {total_part}"
        return f"{tab_part} available"
    return f"{tab_count} {'engine' if tab_count == 1 else 'engines'} available"


def results_page(*, q: str, hits: list[MergedHit], page: int, per: int,
                 total_unique: int, elapsed: float, results: list[EngineResult],
                 engines_on: set[str], all_engines: list[Spec], time_range: str,
                 ss: str, theme: str = "", error: str = "",
                 total_engines: list[Spec] | None = None,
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
                 answer_available: bool = False,
                 nocache: bool = False,
                 img_size: str = "",
                 duration: str = "",
                 web_override: bool = False,
                 personalized: bool = True,
                 order: str = "relevance",
                 verbatim: bool = False,
                 auth_enabled: bool = False,
                 domain_flash: dict | None = None,
                 feed_token: str = "") -> str:
    by_name = {s.name: s for s in all_engines}
    cap_slug = getattr(capsule, "slug", "") if (capsule and mode == "web") else ""
    order = order if (mode != "images" and order in ("relevance", "recency", "website")) else "relevance"
    verbatim = bool(verbatim) and mode != "images"
    failed = [r for r in results if not r.ok and r.error and r.error != "no key"]
    ok = [r for r in results if r.ok]

    refresh_url = (
        _search_url(q, engines_on, time_range, ss, per, mode, page=page,
                    capsule=cap_slug, img_size=img_size, duration=duration,
                    web_override=web_override, personalized=personalized,
                    order=order, verbatim=verbatim) + "&nocache=1"
    )
    unpers_url = _search_url(q, engines_on, time_range, ss, per, mode, page=1,
                             capsule=cap_slug, img_size=img_size, duration=duration,
                             web_override=web_override, personalized=False,
                             order=order, verbatim=verbatim)
    fail_box = _error_banner(failed, by_name, refresh_url)

    has_engines = bool(all_engines)
    if not engines_on:
        answered = "no engines queried"
    elif len(ok) == len(engines_on):
        noun = "engine" if len(ok) == 1 else "engines"
        answered = f'all {len(ok)} {noun} answered'
    else:
        answered = f'{len(ok)} of {len(engines_on)} engines answered'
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
    elif mode == "videos":
        unit = "video" if total_unique == 1 else "videos"
    else:
        unit = "result" if total_unique == 1 else "results"
    count_plain = f"{total_unique:,} {unit}"
    if capsule and mode == "web":
        count_plain += f" in {escape(capsule.name)}"
    if page > 1:
        count_plain += f" · page {page}"
    if blocked_count > 0 and personalized:
        count_plain += (
            f' · <span class="hidden-note"><a class="blk" href="/settings/domains">'
            f'{blocked_count:,} blocked</a> (<a href="{escape(unpers_url)}">show unpersonalized</a>)</span>'
        )
    elif not personalized:
        count_plain += ' · <span class="hidden-note">unpersonalized</span>'
    answer_hint = answered

    pager_html = f'<span class="pager">page {page}</span>' if page > 1 else ""
    refresh_link = (
        f'<a class="refresh" href="{escape(refresh_url)}" '
        f'title="Search the engines again instead of using the cache">↻ Refresh</a>'
    )
    rss_overrides: dict[str, object] = {"format": "rss"}
    if feed_token:
        rss_overrides["token"] = feed_token
    rss_url = (
        _search_url(q, engines_on, time_range, ss, per, mode, page=None,
                    capsule=cap_slug, img_size=img_size, duration=duration,
                    web_override=web_override, personalized=personalized,
                    order=order, verbatim=verbatim,
                    **rss_overrides)
        if q else ""
    )
    csv_url = (
        _search_url(q, engines_on, time_range, ss, per, mode,
                    page=page if page > 1 else None,
                    capsule=cap_slug, img_size=img_size, duration=duration,
                    web_override=web_override, personalized=personalized,
                    order=order, verbatim=verbatim,
                    format="csv")
        if q else ""
    )
    json_url = (
        _search_url(q, engines_on, time_range, ss, per, mode,
                    page=page if page > 1 else None,
                    capsule=cap_slug, img_size=img_size, duration=duration,
                    web_override=web_override, personalized=personalized,
                    order=order, verbatim=verbatim,
                    format="json")
        if q else ""
    )
    rss_icon = (
        '<svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
        'stroke-width="2" stroke-linecap="round" stroke-linejoin="round">'
        '<path d="M4 11a9 9 0 0 1 9 9"/><path d="M4 4a16 16 0 0 1 16 16"/>'
        '<circle cx="5" cy="19" r="1.5" fill="currentColor" stroke="none"/></svg>'
    )
    exports_html = (
        f'<span class="exports" aria-label="Export search results">'
        f'<a href="{escape(rss_url)}" title="Export as RSS">{rss_icon}<span>RSS</span></a>'
        f'<span class="export-sep" aria-hidden="true">·</span>'
        f'<a href="{escape(csv_url)}" title="Export as CSV">CSV</a>'
        f'<span class="export-sep" aria-hidden="true">·</span>'
        f'<a href="{escape(json_url)}" title="Export as JSON">JSON</a>'
        f'</span>'
        f'<span class="status-div" aria-hidden="true"></span>'
        if q else ""
    )

    reps = reps or {}
    user_rules = user_rules or {}
    next_url = current_url or _search_url(q, engines_on, time_range, ss, per, mode,
                                          page=page, capsule=cap_slug, img_size=img_size,
                                          duration=duration,
                                          web_override=web_override, personalized=personalized,
                                          order=order, verbatim=verbatim)
    prefs_href = f"/preferences?{urlencode({'next': next_url})}" if next_url else "/preferences"
    all_engine_names = {s.name for s in all_engines}
    total_pages = max(1, math.ceil(total_unique / max(1, per)))

    if mode == "images":
        img_tiles: list[str] = []
        for h in hits:
            matched_rule = domains.match_rule(h.domain, user_rules) if personalized else None
            matched_dom = matched_rule[0] if matched_rule else ""
            rule_act = matched_rule[1] if matched_rule else ""
            more_url = _search_url(_site_query(q, h.domain), engines_on, time_range, ss, per,
                                   mode, page=1, personalized=personalized)
            excl_url = _search_url(_site_query(q, h.domain, exclude=True), engines_on, time_range,
                                   ss, per, mode, page=1, personalized=personalized)
            img_tiles.append(_image_result(
                h, by_name, reps.get(h.domain), new_tab,
                user_rule=rule_act, matched_domain=matched_dom, csrf=csrf,
                next_url=next_url, more_site_url=more_url, exclude_site_url=excl_url,
                is_small=smallweb.is_small(h.domain)))
        tiles = "".join(img_tiles)
        body_hits = f'<div class="igrid">{tiles}</div>' if tiles else ""
    elif mode == "videos":
        vid_cards: list[str] = []
        for i, h in enumerate(hits, start=1):
            matched_rule = domains.match_rule(h.domain, user_rules) if personalized else None
            matched_dom = matched_rule[0] if matched_rule else ""
            rule_act = matched_rule[1] if matched_rule else ""
            more_url = _search_url(_site_query(q, h.domain), engines_on, time_range, ss, per,
                                   mode, page=1, duration=duration, personalized=personalized,
                                   order=order, verbatim=verbatim)
            excl_url = _search_url(_site_query(q, h.domain, exclude=True), engines_on, time_range,
                                   ss, per, mode, page=1, duration=duration, personalized=personalized,
                                   order=order, verbatim=verbatim)
            vid_cards.append(_video_result(
                h, by_name, (page - 1) * per + i, reps.get(h.domain), new_tab,
                user_rule=rule_act, matched_domain=matched_dom, csrf=csrf,
                next_url=next_url, more_site_url=more_url, exclude_site_url=excl_url,
                is_small=smallweb.is_small(h.domain)))
        cards = "".join(vid_cards)
        body_hits = f'<section class="vgrid" aria-label="Video search results">{cards}</section>' if cards else ""
    else:
        rendered_hits: list[str] = []
        for i, h in enumerate(hits, start=1):
            matched_rule = domains.match_rule(h.domain, user_rules) if personalized else None
            matched_dom = matched_rule[0] if matched_rule else ""
            rule_act = matched_rule[1] if matched_rule else ""
            more_url = _search_url(_site_query(q, h.domain), engines_on, time_range, ss, per,
                                   mode, page=1, personalized=personalized,
                                   order=order, verbatim=verbatim)
            excl_url = _search_url(_site_query(q, h.domain, exclude=True), engines_on, time_range,
                                   ss, per, mode, page=1, personalized=personalized,
                                   order=order, verbatim=verbatim)
            indie_badge = ""
            if capsule and getattr(capsule, "kind", "") == "indie":
                is_ver, in_ds = capsules.is_indie_hit(h.domain, h.url)
                if in_ds:
                    indie_badge = "indie directory"
                elif is_ver:
                    indie_badge = "indie web"
            rendered_hits.append(_result(
                h, by_name, (page - 1) * per + i, reps.get(h.domain),
                new_tab, mode=mode, user_rule=rule_act, matched_domain=matched_dom,
                csrf=csrf, next_url=next_url, more_site_url=more_url,
                exclude_site_url=excl_url, indie_badge=indie_badge,
                is_small=smallweb.is_small(h.domain), query=q))
        body_hits = "".join(rendered_hits)

    if not body_hits and not instant_only:
        kind = {"images": "images", "news": "news articles", "videos": "videos"}.get(mode, "results")
        if not all_engines:
            body_hits = _zero_engine_setup_card(
                mode, q, total_engines=total_engines,
                time_range=time_range, ss=ss, personalized=personalized,
                order=order, verbatim=verbatim,
            )
        elif failed and not ok:
            body_hits = (f'<div class="none"><p class="none-title">All search engines failed for <b>{escape(q)}</b>.</p>'
                         f'<p class="none-hint">Check your API keys or retry this search.</p>'
                         f'<div class="none-actions">'
                         f'<a class="primary" href="{escape(refresh_url)}">Retry</a>'
                         f'<a href="/settings/keys">API key settings</a></div></div>')
        elif page > 1:
            back_page = min(page - 1, total_pages)
            back_url = _search_url(q, engines_on, time_range, ss, per, mode,
                                   page=back_page, capsule=cap_slug, img_size=img_size,
                                   duration=duration,
                                   web_override=web_override, personalized=personalized,
                                   order=order, verbatim=verbatim)
            actions = [f'<a class="primary" href="{escape(back_url)}">Back to page {back_page}</a>']
            if verbatim:
                unverb_url = _search_url(q, engines_on, time_range, ss, per, mode, page=1,
                                         capsule=cap_slug, img_size=img_size, duration=duration,
                                         web_override=web_override, personalized=personalized,
                                         order=order, verbatim=False)
                actions.append(f'<a href="{escape(unverb_url)}">Turn off Verbatim</a>')
            if capsule and mode == "web":
                actions.append(f'<a href="{escape(_search_url(q, engines_on, time_range, ss, per, mode, page=1, personalized=personalized, order=order, verbatim=verbatim))}">Search all web</a>')
            if mode == "images" and img_size:
                actions.append(f'<a href="{escape(_search_url(q, engines_on, time_range, ss, per, mode, page=1, web_override=web_override, personalized=personalized))}">All sizes</a>')
            if mode == "videos" and duration:
                actions.append(f'<a href="{escape(_search_url(q, engines_on, time_range, ss, per, mode, page=1, web_override=web_override, personalized=personalized, order=order, verbatim=verbatim))}">Any length</a>')
            if time_range != "any":
                actions.append(f'<a href="{escape(_search_url(q, engines_on, "any", ss, per, mode, page=1, capsule=cap_slug, img_size=img_size, duration=duration, web_override=web_override, personalized=personalized, order=order, verbatim=verbatim))}">Any time</a>')
            if all_engine_names - engines_on:
                actions.append(f'<a href="{escape(_search_url(q, all_engine_names, time_range, ss, per, mode, page=1, capsule=cap_slug, img_size=img_size, duration=duration, web_override=web_override, personalized=personalized, order=order, verbatim=verbatim))}">All engines</a>')
            if blocked_count > 0 and personalized:
                actions.append(f'<a href="{escape(unpers_url)}">Show unpersonalized</a>')
            actions.append(f'<a href="{escape(_search_url(q, engines_on, time_range, ss, per, mode, page=1, capsule=cap_slug, img_size=img_size, duration=duration, web_override=web_override, personalized=personalized, order=order, verbatim=verbatim) + "&nocache=1")}">Refresh results</a>')
            in_cap = f' in <b>{escape(capsule.name)}</b>' if (capsule and mode == "web") else ""
            hint = (f"You are past page {total_pages} of {total_pages}."
                    if total_unique > 0 else "Try returning to page 1 or broadening your filters.")
            body_hits = (f'<div class="none exhausted"><p class="none-title">No more {kind} for <b>{escape(q)}</b>{in_cap}.</p>'
                         f'<p class="none-hint">{hint}</p>'
                         f'<div class="none-actions">{"".join(actions)}</div></div>')
        elif verbatim and mode != "images":
            unverb_url = _search_url(q, engines_on, time_range, ss, per, mode, page=1,
                                     capsule=cap_slug, img_size=img_size, duration=duration,
                                     web_override=web_override, personalized=personalized,
                                     order=order, verbatim=False)
            quoted_q, bare_q = _quote_query(q, parsed_query)
            quoted_url = _search_url(quoted_q, engines_on, time_range, ss, per, mode, page=1,
                                     capsule=cap_slug, img_size=img_size, duration=duration,
                                     web_override=web_override, personalized=personalized,
                                     order=order, verbatim=False)
            actions = [
                f'<a class="primary" href="{escape(unverb_url)}">Turn off Verbatim</a>',
                f'<a href="{escape(quoted_url)}">Search &ldquo;{escape(bare_q)}&rdquo; upstream</a>',
            ]
            if capsule and mode == "web":
                actions.append(f'<a href="{escape(_search_url(q, engines_on, time_range, ss, per, mode, page=1, personalized=personalized, order=order, verbatim=verbatim))}">Search all web</a>')
            if mode == "videos" and duration:
                actions.append(f'<a href="{escape(_search_url(q, engines_on, time_range, ss, per, mode, page=1, web_override=web_override, personalized=personalized, order=order, verbatim=verbatim))}">Any length</a>')
            if blocked_count > 0 and personalized:
                actions.append(f'<a href="{escape(unpers_url)}">Show unpersonalized</a>')
            if time_range != "any":
                actions.append(f'<a href="{escape(_search_url(q, engines_on, "any", ss, per, mode, page=1, capsule=cap_slug, img_size=img_size, duration=duration, web_override=web_override, personalized=personalized, order=order, verbatim=verbatim))}">Any time</a>')
            if all_engine_names - engines_on:
                actions.append(f'<a href="{escape(_search_url(q, all_engine_names, time_range, ss, per, mode, page=1, capsule=cap_slug, img_size=img_size, duration=duration, web_override=web_override, personalized=personalized, order=order, verbatim=verbatim))}">All engines</a>')
            actions.append(f'<a href="{escape(refresh_url)}">Refresh results</a>')
            body_hits = (f'<div class="none"><p class="none-title">No verbatim {kind} for <b>{escape(q)}</b>.</p>'
                         f'<p class="none-hint">None of the cached candidates contained the exact query text.</p>'
                         f'<div class="none-actions">{"".join(actions)}</div></div>')
        elif capsule and mode == "web":
            all_web_url = _search_url(q, engines_on, time_range, ss, per, mode, page=1,
                                      personalized=personalized, order=order, verbatim=verbatim)
            extra_note = ""
            if getattr(capsule, "kind", "") == "indie" and smallweb_size == 0:
                extra_note = " The Indie Web directory has not finished downloading yet."
            actions = [f'<a class="primary" href="{escape(all_web_url)}">Search all web →</a>']
            if blocked_count > 0 and personalized:
                actions.append(f'<a href="{escape(unpers_url)}">Show unpersonalized</a>')
                actions.append('<a href="/settings/domains">Domain rules</a>')
            if time_range != "any":
                actions.append(f'<a href="{escape(_search_url(q, engines_on, "any", ss, per, mode, page=1, capsule=cap_slug, img_size=img_size, web_override=web_override, personalized=personalized, order=order, verbatim=verbatim))}">Any time</a>')
            if all_engine_names - engines_on:
                actions.append(f'<a href="{escape(_search_url(q, all_engine_names, time_range, ss, per, mode, page=1, capsule=cap_slug, img_size=img_size, web_override=web_override, personalized=personalized, order=order, verbatim=verbatim))}">All engines</a>')
            actions.append(f'<a href="{escape(refresh_url)}">Refresh results</a>')
            body_hits = (f'<div class="none"><p class="none-title">No results for <b>{escape(q)}</b> in <b>{escape(capsule.name)}</b>.</p>'
                         f'{f"<p class=none-hint>{extra_note.strip()}</p>" if extra_note else ""}'
                         f'<div class="none-actions">{"".join(actions)}</div></div>')
        elif blocked_count > 0 and personalized:
            body_hits = (f'<div class="none"><p class="none-title">All results for <b>{escape(q)}</b> were hidden by your domain rules.</p>'
                         f'<div class="none-actions">'
                         f'<a class="primary" href="{escape(unpers_url)}">Show unpersonalized results</a>'
                         f'<a href="/settings/domains">Manage domain rules</a>'
                         f'<a href="{escape(refresh_url)}">Refresh results</a></div></div>')
        else:
            actions = []
            if mode == "images" and img_size:
                actions.append(f'<a href="{escape(_search_url(q, engines_on, time_range, ss, per, mode, page=1, web_override=web_override, personalized=personalized))}">All sizes</a>')
            if mode == "videos" and duration:
                actions.append(f'<a href="{escape(_search_url(q, engines_on, time_range, ss, per, mode, page=1, web_override=web_override, personalized=personalized, order=order, verbatim=verbatim))}">Any length</a>')
            if time_range != "any":
                actions.append(f'<a href="{escape(_search_url(q, engines_on, "any", ss, per, mode, page=1, capsule=cap_slug, img_size=img_size, duration=duration, web_override=web_override, personalized=personalized, order=order, verbatim=verbatim))}">Any time</a>')
            if all_engine_names - engines_on:
                actions.append(f'<a href="{escape(_search_url(q, all_engine_names, time_range, ss, per, mode, page=1, capsule=cap_slug, img_size=img_size, duration=duration, web_override=web_override, personalized=personalized, order=order, verbatim=verbatim))}">All engines</a>')
            actions.append(f'<a href="{escape(refresh_url)}">Refresh results</a>')
            body_hits = (f'<div class="none"><p class="none-title">No {kind} for <b>{escape(q)}</b>.</p>'
                         f'<p class="none-hint">Try fewer words, a wider time range, or more engines.</p>'
                         f'<div class="none-actions">{"".join(actions)}</div></div>')

    # pagination bounded by total_pages
    prev_link = next_link = ""
    nums: list[str] = []
    if not instant_only and (hits or page > 1):
        if page > 1:
            prev_page = min(page - 1, total_pages)
            prev_link = (f'<a class="side" rel="prev" href="'
                         f'{escape(_search_url(q, engines_on, time_range, ss, per, mode, page=prev_page, capsule=cap_slug, img_size=img_size, duration=duration, web_override=web_override, personalized=personalized, order=order, verbatim=verbatim))}">← Previous</a>')
        start_p = max(1, min(page, total_pages) - 2)
        end_p = min(total_pages, page + 2)
        for p in range(start_p, end_p + 1):
            if p == page:
                nums.append(f'<span class="cur" aria-current="page">{p}</span>')
            else:
                nums.append(f'<a href="{escape(_search_url(q, engines_on, time_range, ss, per, mode, page=p, capsule=cap_slug, img_size=img_size, duration=duration, web_override=web_override, personalized=personalized, order=order, verbatim=verbatim))}">{p}</a>')
        if page < total_pages:
            next_link = (f'<a class="side" rel="next" href="'
                         f'{escape(_search_url(q, engines_on, time_range, ss, per, mode, page=page + 1, capsule=cap_slug, img_size=img_size, duration=duration, web_override=web_override, personalized=personalized, order=order, verbatim=verbatim))}">Next →</a>')
    pages = ([prev_link or '<span class="side gap"></span>'],
             [f'<span class="nums">{"".join(nums)}</span>',
              f'<span class="pos">page {page} / {total_pages}</span>'],
             [next_link or '<span class="side gap"></span>'])

    web_fallback_url = (
        _search_url(q, engines_on, time_range, ss, per, mode, page=1,
                    personalized=personalized, order=order, verbatim=verbatim) + "&web=1"
        if instant_only else ""
    )
    instant_html = _instant_card(instant_answer, web_url=web_fallback_url)
    diag_open = " open" if (total_unique == 0 or (results and not ok)) else ""
    status_html = "" if (instant_only or not has_engines) else f"""  <div class="status">
    <div class="status-main">
      <span class="count">{count_plain}</span>
      <span class="ssep" aria-hidden="true">·</span>
      {timing}
    </div>
    <div class="status-tools">
      {exports_html}{refresh_link}
    </div>
    <details class="diag"{diag_open}>
      <summary aria-label="Search details: {answer_hint}">
        <span class="dtxt">Details</span><span class="plus" aria-hidden="true"></span>
      </summary>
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
    show_pages = bool(has_engines and not instant_only and (hits or page > 1))
    pages_html = (
        f'<nav class="pages" aria-label="Result pages">{"".join(pages[0] + pages[1] + pages[2])}</nav>'
        if show_pages else ""
    )

    ops_html = ""
    if parsed_query is not None and getattr(parsed_query, "has_operators", False):
        chip_bits: list[str] = []
        for k, v in parsed_query.summary_chips():
            reduced = _strip_operator(q, k, v)
            rm_html = ""
            if reduced and reduced != q:
                rm_href = _search_url(reduced, engines_on, time_range, ss, per, mode,
                                      page=1, capsule=cap_slug, img_size=img_size,
                                      duration=duration,
                                      web_override=web_override, personalized=personalized,
                                      order=order, verbatim=verbatim)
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
    qa_fallback_url = (_search_url(q, engines_on, time_range, ss, per, mode,
                                   page=page, capsule=cap_slug, personalized=personalized,
                                   order=order, verbatim=verbatim) + "&answer=1")
    if nocache:
        qa_fallback_url += "&nocache=1"

    if quick_answer is not None:
        qa_slot_inner = _quick_answer(quick_answer, new_tab, query=q,
                                      sync_url=qa_fallback_url, prefs_url=prefs_href)
    elif answer_pending and answer_engine_name:
        qa_slot_inner = _quick_answer_pending(answer_engine_name, qa_api_url,
                                              qa_fallback_url, prefs_url=prefs_href)
    else:
        qa_slot_inner = ""

    qa_btn_html = ""
    if (answer_available and mode == "web" and page == 1 and not instant_only
            and answer_engine_name and quick_answer is None and not answer_pending):
        spec = BY_NAME.get(answer_engine_name)
        eng_lbl = spec.label if spec else answer_engine_name
        qa_btn_html = (
            f'<a id="qa-trigger" class="qa-btn" href="{escape(qa_fallback_url)}" '
            f'data-answer-url="{escape(qa_api_url)}" '
            f'data-engine-label="{escape(eng_lbl)}" '
            f'data-prefs-url="{escape(prefs_href)}" '
            f'title="Generate a cited quick answer via {escape(eng_lbl)} (shortcut: q)">'
            f'✦ Quick answer<kbd>q</kbd></a>'
        )

    link_target = ' target="_blank"' if new_tab else ""
    img_dialog = (
        '<dialog id="ipreview" class="ipreview" aria-labelledby="ipreview-title">'
        '<div class="iphead"><span id="ipreview-title" class="iptitle"></span>'
        '<button type="button" class="ipnav ipprev" aria-label="Previous image">←</button>'
        '<button type="button" class="ipnav ipnext" aria-label="Next image">→</button>'
        '<button type="button" class="ipclose">Close</button></div>'
        '<img class="ipimg" src="" alt="">'
        '<p class="ipnote" hidden>Showing thumbnail — full preview unavailable via proxy.</p>'
        '<div class="ipfoot"><span class="ipmeta"></span>'
        '<span class="flag ipflag" hidden></span>'
        '<span class="ipprov" hidden></span>'
        f'<a class="ippage" href="#"{link_target} rel="noopener">Open page →</a>'
        f'<a class="ipfull" href="#"{link_target} rel="noopener">Full image ↗</a>'
        '</div></dialog>'
        if (mode == "images" and hits) else ""
    )
    top_err = f'<div class="errbox" role="alert">{escape(error)}</div>' if error else ""
    domain_banner_html = ""
    if domain_flash and domain_flash.get("domain"):
        f_dom = str(domain_flash["domain"])
        f_act = str(domain_flash.get("action") or "")
        f_prev_act = str(domain_flash.get("prev_action") or "")
        f_prev_note = str(domain_flash.get("prev_note") or "")
        f_is_undo = bool(domain_flash.get("undo"))
        if f_act in domains.VALID_ACTIONS:
            lbl = domains.ACTION_LABELS.get(f_act, f_act).lower()
            if f_is_undo:
                f_msg = f'Restored <b>{escape(f_dom)}</b> as {escape(lbl)}.'
            else:
                f_msg = f'Marked <b>{escape(f_dom)}</b> as {escape(lbl)}.'
        else:
            if f_is_undo:
                f_msg = f'Removed rule for <b>{escape(f_dom)}</b>.'
            else:
                f_msg = f'Cleared rule for <b>{escape(f_dom)}</b>.'
        undo_form = ""
        if csrf and not f_is_undo:
            undo_act = f_prev_act if f_prev_act in domains.VALID_ACTIONS else "normal"
            undo_form = (
                f'<form method="post" action="/domains/action" class="dbanner-undo">'
                f'<input type="hidden" name="csrf" value="{escape(csrf)}">'
                f'<input type="hidden" name="domain" value="{escape(f_dom)}">'
                f'<input type="hidden" name="action" value="{escape(undo_act)}">'
                f'<input type="hidden" name="note" value="{escape(f_prev_note)}">'
                f'<input type="hidden" name="undo" value="1">'
                f'<input type="hidden" name="next" value="{escape(next_url)}">'
                f'<button type="submit">Undo</button></form>'
            )
        domain_banner_html = (
            f'<div class="dbanner" role="status">'
            f'<span class="dbanner-msg">{f_msg}</span>'
            f'<div class="dbanner-acts">{undo_form}'
            f'<a class="dbanner-link" href="/settings/domains">Manage domains →</a>'
            f'</div></div>'
        )

    header = f"""<header class="top has-tabs"><div class="wrap inner">
  {_BRAND}
  {_search_form(q, mode, suggest=suggest, capsule=cap_slug,
                time_range=time_range, ss=ss, engines_on=engines_on,
                per=per, img_size=img_size, duration=duration, personalized=personalized,
                order=order, verbatim=verbatim)}
  {_nav("/search", auth_enabled, prefs_href=prefs_href)}
</div><div class="wrap">{_tabs(q, time_range, ss, mode, personalized=personalized, order=order, verbatim=verbatim)}</div></header>"""
    h1_text = f"Search results for {q}" if q else "Search results"
    filters_html = (
        _filters(q, engines_on, all_engines, time_range, ss, per, mode, capsule=capsule, all_capsules=all_capsules, extra_html=qa_btn_html, img_size=img_size, duration=duration, web_override=web_override, personalized=personalized, show_personalized=bool(user_rules or blocked_count > 0 or not personalized), order=order, verbatim=verbatim)
        if has_engines else ""
    )
    main_html = f"""  <h1 class="sr-only">{escape(h1_text)}</h1>
  {top_err}
  {filters_html}
  {ops_html}
{status_html}
  {domain_banner_html}
  {fail_box}
  {instant_html}
  <div id="qa-slot" aria-live="polite">{qa_slot_inner}</div>
  {body_hits}
  {img_dialog}
  {pages_html}"""
    footer_count = _footer_engine_count(
        mode, len(all_engines), len(total_engines) if total_engines is not None else None
    )
    footer = f"""<footer><span>trivet</span><span>{escape(footer_count)}</span>
  <span>RRF fusion</span><a href="/settings/keys">API keys</a>
  <a href="{escape(prefs_href)}">Preferences</a>
  <a href="/settings/capsules">Capsules</a><a href="/settings/domains">Domains</a>
  <a href="/settings/bangs">Bangs</a><a href="/stats">Engine stats</a></footer>"""
    title_prefix = f"{q} · {capsule.name}" if (q and capsule and mode == "web") else q
    return _page(f"{title_prefix} · trivet" if title_prefix else "trivet", main_html,
                 header=header, footer=footer, theme=theme,
                 impression_id=impression_id, include_suggest=suggest,
                 rss_url=rss_url)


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
    main_html = f"""<div class="home" style="padding-top:18vh">
  {_BRAND}
  <h1 class="tag">Too many searches. Wait a minute and try again.</h1>
  <p style="color:var(--muted);font-size:13px;max-width:420px;margin:14px auto 0">
  Every query spends real money against a paid API, so the instance limits how
  many one client can issue per minute.</p>
  <p><a href="/">Back to search</a></p>
</div>"""
    return _page("Slow down · trivet", main_html, theme=theme,
                 include_suggest=False, include_app_js=False)


def _human_age(seconds: float) -> str:
    if seconds < 60:
        return f"{int(seconds)}s"
    if seconds < 3600:
        return f"{int(seconds // 60)}m"
    if seconds < 172800:
        return f"{int(seconds // 3600)}h"
    return f"{int(seconds // 86400)}d"


def login(next_path: str = "/", error: str = "", theme: str = "",
          session_days: int = 90) -> str:
    err = (f'<p class="err">{escape(error)}</p>' if error else "")
    days = max(1, int(session_days))
    day_label = "1 day" if days == 1 else f"{days} days"
    main_html = f"""<div class="home" style="padding-top:14vh">
  {_BRAND}
  <h1 class="tag">Sign in to search.</h1>
  <form class="search login" method="post" action="/login" style="max-width:420px;margin:0 auto">
    <input type="hidden" name="next" value="{escape(next_path)}">
    <div class="sb">
      <input type="password" name="password" placeholder="Password" autofocus
             autocomplete="current-password" aria-label="Password" required>
    </div>
    <button type="submit" class="solid">Sign in</button>
  </form>
  {err}
  <p class="hint">Stays signed in on this browser for {day_label}.</p>
</div>"""
    extra = """
.login .sb{flex:1}
.login input{background:var(--field);border:1px solid color-mix(in srgb,var(--fg) 15%,transparent);
  color:var(--fg);padding:11px 16px;border-radius:24px;font-size:16px;min-width:0;
  transition:border-color .12s}
.login input:focus{border-color:var(--accent)}
.login button.solid{position:static;width:auto;height:auto;flex:0 0 auto;white-space:nowrap;
  padding:11px 20px;border-radius:24px;background:var(--accent);color:var(--accent-fg);
  font-size:14px;font-weight:600;display:inline-flex;align-items:center;justify-content:center}
.login button.solid:hover{background:var(--accent);color:var(--accent-fg);opacity:.92}
.home .err{color:var(--danger);font-size:13px;margin-top:14px}
.home .hint{color:var(--muted);font-size:12px;margin-top:22px}
"""
    return _page("Sign in · trivet", main_html, theme=theme,
                 extra_css=extra, include_suggest=False, include_app_js=False)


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
        cd = getattr(r, "cooldown_s", None)
        if not r.ok and cd and cd > 0:
            value = f'<span class="fail">{escape(_fmt_cooldown_detail(r))}</span>'
        elif getattr(r, "skipped", False):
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
        cd = getattr(r, "cooldown_s", None)
        if not r.ok and cd and cd > 0:
            bits.append(f'{escape(label)} <span class="fail">{escape(_fmt_cooldown_detail(r))}</span>')
        elif getattr(r, "skipped", False):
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
            parts = [f"{bk[k]} {k}" for k in ("web", "news", "images", "videos", "suggest", "answer") if bk.get(k)]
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
  <div class="tablewrap" tabindex="0" role="region" aria-label="Monthly usage and estimated spend"><table class="stats"><thead><tr><th>Engine</th><th>calls</th>
    <th>breakdown</th><th>est. spend</th><th>monthly quota</th></tr></thead>
    <tbody>{''.join(m_rows)}</tbody></table></div>"""

    other = 168 if hours <= 24 else 24
    other_label = "7 days" if hours <= 24 else "24 hours"
    header = _top_header("/stats", auth_enabled, suggest=suggest)
    main_html = f"""<div class="prefs" style="max-width:860px">
  <div class="stabs"><span class="cur">Engine speed &amp; spend</span><a href="/stats/feedback">Feedback &amp; eval</a></div>
  <h1>Engine speed · {window}</h1>
  <p style="color:var(--muted);font-size:13px;margin-top:-6px">
    Wall-clock per engine call, measured server-side. Bar is p95 relative to the slowest engine.</p>
  {breaker_html}
  <div class="tablewrap" tabindex="0" role="region" aria-label="Engine latency statistics"><table class="stats"><thead><tr><th>Engine</th><th>calls</th>
    <th>p50</th><th>p95</th><th>mean</th><th>max</th><th>success</th><th>p95</th>
    <th>last error</th></tr></thead><tbody>{body_rows}</tbody></table></div>
  <p style="margin-top:12px;font-size:13px">
    <a href="/stats?hours={other}">Show {other_label}</a> ·
    <a href="/settings/keys">API keys &amp; health →</a></p>
  {monthly_html}
</div>"""
    extra = """
/* nine columns will not fit a phone; scroll the table rather than squeeze it */
.tablewrap{overflow-x:auto;-webkit-overflow-scrolling:touch;
  background:linear-gradient(to right,var(--bg) 30%,transparent),
    linear-gradient(to left,var(--bg) 30%,transparent) 100% 0,
    radial-gradient(farthest-side at 0 50%,rgba(0,0,0,.14),transparent),
    radial-gradient(farthest-side at 100% 50%,rgba(0,0,0,.14),transparent) 100% 0;
  background-repeat:no-repeat;background-size:40px 100%,40px 100%,14px 100%,14px 100%;
  background-attachment:local,local,scroll,scroll}
.tablewrap:focus-visible{border-radius:6px}
html[data-theme="dark"] .tablewrap{
  background:linear-gradient(to right,var(--bg) 30%,transparent),
    linear-gradient(to left,var(--bg) 30%,transparent) 100% 0,
    radial-gradient(farthest-side at 0 50%,rgba(0,0,0,.42),transparent),
    radial-gradient(farthest-side at 100% 50%,rgba(0,0,0,.42),transparent) 100% 0;
  background-repeat:no-repeat;background-size:40px 100%,40px 100%,14px 100%,14px 100%;
  background-attachment:local,local,scroll,scroll}
.stabs{display:flex;gap:14px;font-size:13px;border-bottom:1px solid var(--line);margin-bottom:16px;padding-bottom:8px}
.stabs .cur{font-weight:600;color:var(--fg)}
.stabs a{color:var(--muted);text-decoration:none}
.stabs a:hover{color:var(--fg)}
.subh{font-size:16px;margin:26px 0 6px}
.stats{border-collapse:separate;border-spacing:0;width:100%;min-width:640px;font-size:13px;
  font-variant-numeric:tabular-nums}
.stats th{text-align:left;color:var(--muted);font-weight:600;border-bottom:1px solid var(--line);padding:6px 8px}
.stats td{padding:7px 8px;border-bottom:1px solid var(--line)}
.stats th:first-child,.stats td:first-child:not([colspan]){position:sticky;left:0;z-index:2;
  background:var(--bg);white-space:nowrap;box-shadow:inset -1px 0 0 var(--line)}
.stats th:first-child{z-index:3}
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
.timings .skip{color:var(--muted)}
.report{margin:0 0 12px;font-size:11.5px}
.report a{color:var(--muted)}
.report a:hover{color:var(--fg)}
"""
    return _page("Engine speed · trivet", main_html, header=header,
                 theme=theme, extra_css=extra, include_suggest=suggest)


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
        notes_html = f'<div class="sub">{escape(notes)}</div>' if notes else ""
        eval_rows.append(
            f"<tr><td><a href='/debug/rank?{urlencode({'q': q_str})}'><b>{escape(q_str)}</b></a>"
            f"{notes_html}</td>"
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

    header = _top_header("/stats/feedback", auth_enabled, suggest=suggest)
    main_html = f"""<div class="prefs" style="max-width:860px">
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
</div>"""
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
    return _page("Feedback & eval · trivet", main_html, header=header,
                 theme=theme, extra_css=extra, include_suggest=suggest)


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
    header = _top_header("/debug/rank", auth_enabled, q=q, suggest=suggest)
    main_html = f"""  <h1 style="font-size:19px;margin:22px 0 6px">Ranking: <b>{escape(q)}</b></h1>
  <p style="color:var(--muted);font-size:13px;margin:0 0 14px">
    {len(ranked)} candidates{' · cached candidates' if cached else ''}{cap_txt} ·
    weights: {" · ".join(f"{k}={v}" for k, v in weights.items())}
  </p>
  {msg_html}{err_html}{eval_form}
  <div class="tablewrap"><table class="rank"><thead><tr><th>#</th><th>rrf pos</th><th>score</th>{head}<th>result</th></tr></thead>
  <tbody>{''.join(rows)}</tbody></table></div>
  <p style="color:var(--muted);font-size:12px">rrf pos = position under plain RRF fusion.
  ▲ moved up under v1, ▼ moved down. pen = sum of penalties subtracted. aff = personal click affinity delta.</p>"""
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
    return _page(f"Ranking · {q} · trivet", main_html, header=header,
                 theme=theme, extra_css=extra,
                 main_attrs='style="max-width:1220px"', include_suggest=suggest)


def preferences(engines: list[Spec], engines_on: set[str], theme: str, ss: str,
                per: int, q: str = "", new_tab: bool = False,
                deep: str = "auto", serper_available: bool = False,
                suggest: bool = False, answer_engines: list[Spec] | None = None,
                answer: bool = False, answer_engine: str = "",
                answer_auto: bool = False,
                firefox_urls: tuple[str, str] | None = None,
                brave_available: bool = False,
                suggest_engine: str = "auto",
                affinity: bool = False,
                csrf: str = "",
                error: str = "",
                saved: bool = False,
                restored: bool = False,
                next_path: str = "",
                prefs_hash: str = "",
                restore_url: str = "",
                restore_prefill: str = "",
                restore_error: str = "",
                restore_diff: list[tuple[str, str, str]] | None = None,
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
    rec_fast = [s for s in fast_specs if s.name in RECOMMENDED]
    fast_tip = ("Indexed web search. Queries a search index and returns links in well under a "
                "second, so these run on every search.")
    deep_tip = ("Agentic retrieval. These read pages before they answer, so a cold call takes "
                "several seconds. They run only when the fast engines come up short, unless you "
                "choose \u201calways\u201d below.")

    if rec_fast:
        rec_callout = (
            f'<p class="reco"><b>Start here:</b> '
            f'{", ".join(escape(s.label) for s in rec_fast)}. '
            f'{escape(RECOMMENDED_NOTE)}'
            f'<span class="caveat">{escape(RECOMMENDED_CAVEAT)}</span></p>'
        )
    else:
        rec_callout = (
            '<p class="reco">No recommended fast engines have API keys yet. '
            'Add keys for Brave, Parallel, or Google (Serper) to get faster, more complete '
            'web results. <a href="/settings/keys">Manage API keys</a></p>'
        )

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

    notices: list[str] = []
    if saved or restored:
        label_txt = "Preferences restored." if restored else "Preferences saved."
        back_link = (f' <a href="{escape(next_path)}">Back to search results</a>'
                     if next_path else "")
        notices.append(
            f'<div class="saved-banner" role="status">'
            f'<span>{label_txt}</span>{back_link}</div>'
        )
    if error:
        notices.append(f'<p class="warn" role="alert" style="margin:0 0 14px">{escape(error)}</p>')
    if restore_error:
        notices.append(f'<p class="warn" role="alert" style="margin:0 0 14px">{escape(restore_error)}</p>')
    elif restore_prefill:
        if restore_diff is not None and len(restore_diff) == 0:
            notices.append(
                '<section class="restore-banner" role="status" aria-label="Restore preferences confirmation">'
                '<div class="restore-banner-head">'
                '<h2 class="restore-title">No changes to restore</h2>'
                '<div class="restore-actions">'
                '<a class="restore-cancel" href="/preferences">Cancel</a>'
                '</div></div>'
                '<p class="restore-empty">These settings already match your current preferences.</p>'
                '</section>'
            )
        else:
            diff_items = ""
            if restore_diff:
                rows = "".join(
                    f'<li>{escape(lbl)}: {escape(cur)} &rarr; {escape(inc)}</li>'
                    for lbl, cur, inc in restore_diff
                )
                diff_items = f'<ul class="restore-diff">{rows}</ul>'
            notices.append(
                '<section class="restore-banner" role="status" aria-label="Restore preferences confirmation">'
                '<div class="restore-banner-head">'
                '<h2 class="restore-title">Ready to restore preferences</h2>'
                '<form class="restore-actions" action="/preferences" method="post">'
                f'<input type="hidden" name="csrf" value="{escape(csrf)}">'
                '<input type="hidden" name="action" value="restore">'
                f'<input type="hidden" name="restore" value="{escape(restore_prefill)}">'
                '<button type="submit" class="restore-btn">Restore settings</button>'
                '<a class="restore-cancel" href="/preferences">Cancel</a>'
                '</form></div>'
                f'{diff_items}'
                '</section>'
            )

    search_url, suggest_url = firefox_urls if firefox_urls else ("/search?q=%s", "")
    suggest_field = (
        f'<div class="copy-field"><label for="suggestions-url-input">Suggestions URL</label>'
        f'<div class="copy-row"><input id="suggestions-url-input" class="copy-input" type="text" '
        f'readonly value="{escape(suggest_url)}">'
        f'<button type="button" class="copy-btn" data-copy-target="suggestions-url-input">Copy</button></div></div>'
        if suggest_url else ""
    )
    sync_box = f"""<fieldset class="setup-box"><legend>Sync or export preferences</legend>
    <p class="setup-intro">Saved preferences sync to this Trivet instance automatically. Copy this code or link to transfer settings to another instance:</p>
    <div class="copy-field"><label for="restore-url-input">Restore URL</label>
      <div class="copy-row"><input id="restore-url-input" class="copy-input" type="text" readonly value="{escape(restore_url)}">
        <button type="button" class="copy-btn" data-copy-target="restore-url-input">Copy</button></div></div>
    <div class="copy-field"><label for="prefs-hash-input">Preferences code</label>
      <div class="copy-row"><input id="prefs-hash-input" class="copy-input" type="text" readonly value="{escape(prefs_hash)}">
        <button type="button" class="copy-btn" data-copy-target="prefs-hash-input">Copy</button></div></div>
    <form class="copy-field" action="/preferences" method="post">
      <input type="hidden" name="csrf" value="{escape(csrf)}">
      <input type="hidden" name="action" value="restore">
      <label for="restore-hash-input">Restore from code</label>
      <div class="copy-row">
        <input id="restore-hash-input" class="copy-input restore-input" type="text" name="restore"
               value="{escape(restore_prefill)}" placeholder="Paste a preferences code"
               autocomplete="off" spellcheck="false" required>
        <button type="submit" class="restore-btn">Restore</button>
      </div>
    </form>
  </fieldset>""" if prefs_hash else ""

    next_input = f'<input type="hidden" name="next" value="{escape(next_path)}">' if next_path else ""
    prefs_suggest = suggest and (suggest_any or suggest_engine == "local")
    header = _top_header("/preferences", auth_enabled, q=q, suggest=prefs_suggest)
    main_html = f"""<div class="prefs">
  {_settings_tabs("preferences")}
  <h1>Preferences</h1>
  {"".join(notices)}
  <form action="/preferences" method="post">
  <input type="hidden" name="csrf" value="{escape(csrf)}">
  {next_input}
  <fieldset><legend>Engines</legend>
    <div class="egroup"><h2 class="egt">Fast engines
      <span class="help" tabindex="0" role="note" aria-label="What fast engines are: {escape(fast_tip)}">?<span class="tip">{escape(fast_tip)}</span></span>
    </h2>{_group(fast_specs)}{rec_callout}</div>
    <div class="egroup"><h2 class="egt">Deep engines
      <span class="help" tabindex="0" role="note" aria-label="What deep engines are: {escape(deep_tip)}">?<span class="tip">{escape(deep_tip)}</span></span>
    </h2>{_group(deep_specs)}
      <label class="deep-policy">Run deep engines <span class="sub"><select name="deep">
        <option value="auto"{' selected' if deep != "always" else ''}>only when needed</option>
        <option value="always"{' selected' if deep == "always" else ''}>always</option>
      </select></span></label></div>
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
      Quick answer <span class="sub">{'button, q shortcut, and !quick' if answer_engines else 'requires a supported API key'}</span></label>
    <label class="suggest-pref"><input type="checkbox" name="answer_auto" value="1"{' checked' if answer_auto and answer and answer_engines else ''}{'' if answer_engines else ' disabled'}>
      Auto quick answer <span class="sub">{'end a query with ?' if answer_engines else 'requires a supported API key'}</span></label>
    <label>Answer engine <span class="sub"><select name="answer_engine"{'' if answer_engines else ' disabled'}>{answer_sel}</select></span></label>
    <label class="suggest-pref"><input type="checkbox" name="affinity" value="1"{' checked' if affinity else ''}>
      Personal click affinity <span class="sub">gently boost domains you frequently click (<a href="/stats/feedback">inspect</a>)</span></label>
  </fieldset>
  <button type="submit">Save preferences</button>
  <p class="sub" style="margin:8px 0 0;font-size:12px">Saved preferences sync to this Trivet instance so new browsers inherit your defaults.</p>
  {_render_kb_inline_html()}
  </form>
  <fieldset class="setup-box"><legend>Set as default search engine</legend>
    <p class="setup-intro">Most browsers detect Trivet automatically via OpenSearch. To add it manually, copy these URLs:</p>
    <div class="copy-field"><label for="search-url-input">Search URL</label>
      <div class="copy-row"><input id="search-url-input" class="copy-input" type="text" readonly value="{escape(search_url)}">
        <button type="button" class="copy-btn" data-copy-target="search-url-input">Copy</button></div></div>
    {suggest_field}
    <div class="browser-hints">
      <p>Chrome / Brave / Edge: Settings → Search engine → Manage search engines → Add</p>
      <p>Firefox: Right-click the address bar on Trivet and choose Add trivet</p>
      <p>Safari / iOS: Use a browser extension or xSearch with the Search URL above</p>
    </div>
  </fieldset>
  {sync_box}
</div>"""
    extra = """
.saved-banner{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;
  margin:0 0 14px;padding:10px 12px;border-radius:8px;font-size:13px;
  border-left:3px solid var(--ok);background:color-mix(in srgb,var(--ok) 10%,transparent);color:var(--fg)}
.saved-banner a{color:var(--link);font-weight:600;white-space:nowrap}
.restore-banner{margin:0 0 16px;padding:12px 14px;border-radius:8px;
  border:1px solid color-mix(in srgb,var(--ok) 28%,transparent);
  border-left:4px solid var(--ok);
  background:color-mix(in srgb,var(--ok) 9%,transparent);color:var(--fg)}
.restore-banner-head{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
.restore-title{margin:0;font-size:14px;font-weight:600;color:var(--fg)}
.restore-actions{display:flex;align-items:center;gap:12px;flex-shrink:0}
.restore-cancel{font-size:12.5px;color:var(--muted);white-space:nowrap}
.restore-cancel:hover{color:var(--fg)}
.restore-diff{list-style:none;margin:9px 0 0;padding:0;display:grid;
  grid-template-columns:repeat(2,minmax(0,1fr));gap:4px 16px;font-size:12.5px;color:var(--muted);line-height:1.45}
.restore-empty{margin:7px 0 0;font-size:12.5px;color:var(--muted)}
.kb-ref{margin:6px 0 0;font-size:12px;line-height:1.7}
.kb-ref .kbd{margin-left:0;padding:0 4px;font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace}
@media (max-width:520px){
  .restore-diff{grid-template-columns:1fr}
}
.setup-box{margin-top:16px}
.setup-intro{margin:0 0 10px;font-size:12.5px;color:var(--muted);line-height:1.45}
.copy-field{margin:8px 0}
.copy-field label{display:block;font-size:11.5px;color:var(--muted);margin-bottom:3px;padding:0}
.copy-row{display:flex;gap:8px;align-items:center}
.copy-input{flex:1;min-width:0;border:1px solid var(--line);border-radius:7px;background:var(--field);
  color:var(--fg);padding:7px 9px;font:12px/1.35 ui-monospace,SFMono-Regular,monospace}
.prefs button.copy-btn,.prefs button.restore-btn{width:auto;padding:7px 12px;font-size:12.5px;
  border-radius:7px;white-space:nowrap;flex:0 0 auto}
.prefs button.copy-btn{background:var(--chip);color:var(--fg);border:1px solid var(--line);font-weight:500}
.browser-hints{margin-top:10px;font-size:12px;color:var(--muted);line-height:1.5}
.browser-hints p{margin:3px 0}
.prefs .deep-policy{margin-top:8px}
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
.help:hover,.help:focus{border-color:var(--accent);color:var(--fg)}
.help .tip{position:absolute;top:150%;left:0;z-index:20;width:min(280px,78vw);
  visibility:hidden;opacity:0;transition:opacity .12s;padding:9px 11px;border-radius:9px;
  background:var(--card);border:1px solid var(--line);box-shadow:0 8px 24px rgba(0,0,0,.18);
  font-size:12px;font-weight:400;letter-spacing:0;text-transform:none;color:var(--fg);
  line-height:1.45;white-space:normal}
.help:hover .tip,.help:focus .tip{visibility:visible;opacity:1}
.rec{font-size:10px;font-weight:600;letter-spacing:.04em;text-transform:uppercase;
  color:var(--accent);border:1px solid color-mix(in srgb, var(--accent) 45%, transparent);
  border-radius:99px;padding:1px 6px;margin-left:2px;vertical-align:1px}
.reco{margin:8px 0 2px;padding:8px 11px;border-left:3px solid var(--accent);
  background:color-mix(in srgb, var(--accent) 7%, transparent);border-radius:0 8px 8px 0;
  font-size:12.5px;color:var(--muted);line-height:1.5}
.reco b{color:var(--fg)}
.reco a{font-weight:500}
.reco .caveat{display:block;margin-top:4px;font-size:11.5px}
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
    return _page("Preferences · trivet", main_html, header=header,
                 theme=theme, extra_css=extra, include_suggest=prefs_suggest)


def keys_page(engines: list[Spec], status: dict[str, dict], can_store: bool,
              csrf: str, message: str = "", theme: str = "",
              suggest: bool = False, *, health: dict[str, dict] | None = None,
              breakers: dict[str, dict | None] | None = None,
              is_error: bool = False, message_kind: str = "saved",
              auth_enabled: bool = False,
              capability: str = "") -> str:
    """API keys: write-only in the UI, encrypted at rest by secrets_store."""
    health = health or {}
    breakers = breakers or {}
    cap = capability if capability in CAPABILITY_MODES else ""
    shown_engines = specs_for_capability(cap, engines) if cap else list(engines)
    source_labels = {"env": "Environment", ".env": ".env file", "infisical": "Infisical"}
    source_badges = {"env": "env", ".env": ".env", "infisical": "infisical"}
    if is_error and message_kind == "saved":
        message_kind = "error"

    def row(spec: Spec) -> str:
        key_name = spec.env[0] if spec.env else ""
        info = status.get(key_name)
        stored = bool(info and info.get("stored", True))
        src = info.get("source", "saved") if info else ""
        overridden = bool(info and stored and src != "saved")
        active = bool((info and info.get("readable", True)) or spec.key_optional)
        if info:
            if src != "saved":
                badge = source_badges.get(src, src)
                src_label = source_labels.get(src, src)
                sub = (f"from {src_label} · overrides stored key"
                       if overridden else f"from {src_label}")
                state = (f'<div class="kstate-line">'
                         f'<span class="kstate ok">Active ···{escape(info["last4"])}</span>'
                         f'<span class="ktag">{escape(badge)}</span></div>'
                         f'<span class="ksub">{escape(sub)}</span>')
            elif info.get("readable", True):
                age_txt = (f'{_human_age(time.time() - info["updated_at"])} ago'
                           if info.get("updated_at") else "encrypted in database")
                state = (f'<div class="kstate-line">'
                         f'<span class="kstate ok">Saved ···{escape(info["last4"])}</span>'
                         f'<span class="ktag">stored</span></div>'
                         f'<span class="ksub">{escape(age_txt)}</span>')
            else:
                state = (f'<div class="kstate-line">'
                         f'<span class="kstate off">unreadable ···{escape(info["last4"])}</span>'
                         f'<span class="ktag">stored</span></div>'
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
        remove_prompt = (
            "Remove the stored copy? The environment key will remain active."
            if overridden else
            "Remove this key? The engine stops working until a new one is saved."
        )
        remove = (
            _settings_action_button(
                "Remove",
                spec.label,
                context="API key for",
                cls="kdel",
                name="action",
                value="delete",
                formnovalidate=True,
                disabled=not can_store,
                confirm=remove_prompt,
            )
            if stored else ""
        )
        test_btn = (
            _settings_action_button(
                "Test",
                spec.label,
                context="API key for",
                cls="ktest",
                name="action",
                value="test",
                formnovalidate=True,
                title="Run a live 1-result probe and clear any cooldown",
            )
            if active else ""
        )
        save_btn = _settings_action_button(
            "Save",
            spec.label,
            context="API key for",
            name="action",
            value="save",
            disabled=not can_store,
        )
        cap_tags = "".join(
            f'<span class="kcap{" is-match" if c == cap else ""}">{escape(CAPABILITY_LABELS[c])}</span>'
            for c in spec_capabilities(spec)
        )
        cap_hidden = f'\n      <input type="hidden" name="capability" value="{escape(cap)}">' if cap else ""
        return f"""<form class="krow" method="post" action="/settings/keys" autocomplete="off">
      <input type="hidden" name="csrf" value="{escape(csrf)}">
      <input type="hidden" name="key" value="{escape(key_name)}">{cap_hidden}
      <div class="kname"><h2 class="srow-title">{escape(spec.label)}</h2>
        <span class="ksub">{escape(spec.tier)} · {escape(key_name)}</span>
        <div class="kcaps" aria-label="Supported search tabs">{cap_tags}</div></div>
      <div class="kstate-cell">{state}</div>
      <input class="kinput" type="text" name="value" placeholder="paste key"
             aria-label="API key for {escape(spec.label)}"
             autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false"
             data-1p-ignore data-bwignore data-lpignore="true"
             data-protonpass-ignore="true" data-form-type="other" required{disabled}>
      <div class="kacts">{save_btn}{test_btn}{remove}</div>
    </form>"""

    all_active_cls = " on" if not cap else ""
    all_aria = ' aria-current="true"' if not cap else ""
    cap_pills = [
        f'<a class="kcap-pill{all_active_cls}"{all_aria} href="/settings/keys">All</a>'
    ]
    for mode_key in CAPABILITY_MODES:
        active_cls = " on" if cap == mode_key else ""
        aria = ' aria-current="true"' if cap == mode_key else ""
        cap_pills.append(
            f'<a class="kcap-pill{active_cls}"{aria} '
            f'href="/settings/keys?capability={escape(mode_key)}">{escape(CAPABILITY_LABELS[mode_key])}</a>'
        )
    cap_note = ""
    if cap:
        cap_label = CAPABILITY_LABELS[cap]
        cap_note = (
            f'<div class="kcap-note">'
            f'<span>Showing {len(shown_engines)} of {len(engines)} engines supporting '
            f'<b>{escape(cap_label)}</b>.</span>'
            f'<a class="kcap-reset" href="/settings/keys">Show all engines</a>'
            f'</div>'
        )
    cap_bar = (
        f'<div class="kcap-bar">'
        f'<nav class="kcap-pills" aria-label="Filter engines by capability">{"".join(cap_pills)}</nav>'
        f'{cap_note}</div>'
    )
    rows_list = _settings_list([row(s) for s in shown_engines], "keys")
    banner = ""
    if not can_store:
        banner = (
            '<div class="warn" role="status">'
            '<p>Storage is disabled: no <code>TRIVET_SECRET_KEY</code> is set. '
            'Keys can still come from environment variables or a <code>.env</code> file. '
            'To enable saving keys here, generate a secret and restart Trivet:</p>'
            '<pre class="cmd"><code>export TRIVET_SECRET_KEY="$(python3 -c \'import secrets; print(secrets.token_urlsafe(32))\')"</code></pre>'
            '</div>'
        )
    if message:
        if message_kind == "error":
            msg = f'<p class="err-msg" role="alert">{escape(message)}</p>'
        elif message_kind == "removed":
            msg = f'<p class="rm-msg" role="status">{escape(message)}</p>'
        else:
            msg = f'<p class="ok-msg" role="status">{escape(message)}</p>'
    else:
        msg = ""
    header = _top_header("/settings/keys", auth_enabled, suggest=suggest)
    main_html = f"""<div class="prefs" style="max-width:780px">
  {_settings_tabs("keys")}
  <h1>API keys</h1>
  <p style="color:var(--muted);font-size:13px;margin-top:-6px">
  Keys are encrypted with AES-256-GCM before they touch the database, and the page
  only ever shows the last four characters. Leaving a field blank changes nothing.</p>
  {banner}{msg}
  {cap_bar}
  {rows_list}
  <p style="color:var(--muted);font-size:12px;margin-top:16px">
  An engine appears in Preferences as soon as its key is saved. Keys set here win over
  a <code>.env</code> file; an exported environment variable wins over both.</p>
</div>"""
    extra = """
.keys{display:flex;flex-direction:column;gap:10px;margin-top:12px}
.krow{display:grid;grid-template-columns:1.1fr 1.05fr 1.25fr auto;gap:10px;align-items:center;
  border:1px solid var(--line);border-radius:10px;padding:12px 14px;margin:0}
.kname{display:flex;flex-direction:column;gap:2px}
.ksub{color:var(--muted);font-size:11px;font-family:ui-monospace,SFMono-Regular,monospace}
.kstate-cell{display:flex;flex-direction:column;gap:2px}
.kstate-line{display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.kstate{font-size:12.5px;font-variant-numeric:tabular-nums}
.kstate.ok{color:var(--fg);font-weight:500}
.kstate.off{color:var(--muted)}
.ktag{display:inline-flex;align-items:center;font-size:10.5px;padding:1px 6px;border-radius:5px;
  border:1px solid var(--line);background:var(--chip);color:var(--muted);font-weight:500}
.kcaps{display:flex;flex-wrap:wrap;gap:4px;margin-top:4px}
.kcap{display:inline-flex;align-items:center;font-size:10.5px;line-height:1.3;padding:1px 6px;
  border-radius:5px;border:1px solid var(--line);background:var(--chip);color:var(--muted);
  font-weight:500}
.kcap.is-match{border-color:color-mix(in srgb,var(--accent) 45%,transparent);
  background:color-mix(in srgb,var(--accent) 12%,transparent);color:var(--accent);font-weight:600}
.kcap-bar{display:flex;flex-direction:column;gap:8px;margin-top:12px}
.kcap-pills{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
.kcap-pill{display:inline-flex;align-items:center;padding:4px 10px;border-radius:999px;
  border:1px solid var(--line);background:var(--field);color:var(--muted);
  font-size:12.5px;font-weight:500;text-decoration:none}
.kcap-pill:hover{background:var(--chip);color:var(--fg);text-decoration:none}
.kcap-pill.on{background:var(--accent);border-color:var(--accent);color:var(--accent-fg);font-weight:600}
.kcap-note{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;
  padding:8px 12px;border:1px solid var(--line);border-radius:8px;background:var(--card);
  font-size:12.5px;color:var(--muted)}
.kcap-note b{color:var(--fg)}
.kcap-reset{font-weight:600;color:var(--link);text-decoration:underline;text-underline-offset:2px}
.kcool{color:var(--danger);font-size:11px;font-family:ui-monospace,SFMono-Regular,monospace}
.kinput{width:100%;min-width:0;border:1px solid var(--line);border-radius:7px;
  background:var(--field);color:var(--fg);padding:7px 9px;font:inherit;font-size:13px;
  -webkit-text-security:disc}
.kinput:disabled{opacity:.55;cursor:not-allowed}
.kacts{display:flex;gap:6px}
.krow button{border:1px solid var(--line);background:var(--chip);color:var(--fg);
  border-radius:7px;padding:6px 10px;font:inherit;font-size:12.5px;cursor:pointer}
.krow button:disabled{opacity:.55;cursor:not-allowed}
.krow button[value=save]{background:var(--accent);border-color:var(--accent);color:var(--accent-fg);font-weight:600}
.krow button.kdel{background:transparent;color:var(--danger);
  border-color:color-mix(in srgb,var(--danger) 42%,transparent)}
.krow button.kdel:hover:not(:disabled){background:color-mix(in srgb,var(--danger) 10%,transparent)}
.warn{margin:10px 0 0;padding:10px 12px;border-left:3px solid var(--warn);border-radius:0 8px 8px 0;
  background:color-mix(in srgb,var(--warn) 10%,transparent);font-size:12.5px;color:var(--fg)}
.warn p{margin:0}
.warn .cmd{margin:8px 0 0;padding:8px 10px;border:1px solid var(--line);border-radius:7px;
  background:var(--field);color:var(--fg);font:12px/1.4 ui-monospace,SFMono-Regular,monospace;
  overflow-x:auto;user-select:all}
.ok-msg{margin:10px 0 0;padding:9px 12px;border:1px solid color-mix(in srgb,var(--ok) 28%,transparent);
  border-left:3px solid var(--ok);border-radius:6px;
  background:color-mix(in srgb,var(--ok) 8%,transparent);font-size:13px;color:var(--fg)}
.rm-msg{margin:10px 0 0;padding:9px 12px;border:1px solid var(--line);
  border-left:3px solid var(--muted);border-radius:6px;
  background:var(--chip);font-size:13px;color:var(--fg)}
.err-msg{margin:10px 0 0;padding:9px 12px;border:1px solid color-mix(in srgb,var(--danger) 30%,transparent);
  border-left:3px solid var(--danger);border-radius:6px;
  background:color-mix(in srgb,var(--danger) 8%,transparent);font-size:13px;color:var(--danger)}
@media (max-width:640px){
  .krow{grid-template-columns:1fr;gap:8px}
  .kacts{justify-content:flex-start}
}
"""
    return _page("API keys · trivet", main_html, header=header,
                 theme=theme, extra_css=extra, include_suggest=suggest)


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
        update_btn = _settings_action_button(
            "Update", dom, context="rule for", btn_type="submit"
        )
        remove_btn = _settings_action_button(
            "Remove", dom, context="rule for", cls="kdel", btn_type="submit",
            confirm=f"Remove rule for {dom}?",
        )
        return f"""<div class="drow">
      <div class="dinfo">
        <h2 class="srow-title">{escape(dom)}</h2>
        <span class="dtag" data-act="{escape(act)}">{escape(domains.ACTION_LABELS.get(act, act))}</span>
      </div>
      <div class="dcontrols">
        <form method="post" action="/settings/domains" class="dinline">
          <input type="hidden" name="csrf" value="{escape(csrf)}">
          <input type="hidden" name="mode" value="save">
          <input type="hidden" name="domain" value="{escape(dom)}">
          <input type="text" name="note" value="{escape(note)}" maxlength="160"
                 placeholder="Note" aria-label="Note for {escape(dom)}" class="dnote-in">
          <select name="action" aria-label="Action for {escape(dom)}">{opts}</select>
          {update_btn}
        </form>
        <form method="post" action="/settings/domains" class="dinline">
          <input type="hidden" name="csrf" value="{escape(csrf)}">
          <input type="hidden" name="mode" value="delete">
          <input type="hidden" name="domain" value="{escape(dom)}">
          {remove_btn}
        </form>
      </div>
    </div>"""

    rules_list = _settings_list(
        [_row(r) for r in rules],
        "dlist",
        empty_text=(
            "No personal domain rules yet. Use the ··· menu on any search "
            "result or add a domain above."
        ),
    )
    msg_html = f'<p class="ok-msg">{escape(message)}</p>' if message else ""
    err_html = f'<p class="warn">{escape(error)}</p>' if error else ""

    header = _top_header("/settings/domains", auth_enabled, suggest=suggest)
    main_html = f"""<div class="prefs" style="max-width:760px">
  {_settings_tabs("domains")}
  <h1>Personal domains</h1>
  <p style="color:var(--muted);font-size:13px;margin-top:-6px">
  Block, lower, raise, or pin domains across Web, News, and Images. Rules apply at
  ranking time, so changes take effect immediately even on cached queries.</p>
  {msg_html}{err_html}
  <form class="dadd" method="post" action="/settings/domains">
    <input type="hidden" name="csrf" value="{escape(csrf)}">
    <input type="hidden" name="mode" value="save">
    <input type="text" name="domain" placeholder="example.com or sub.github.io"
           aria-label="Domain name" required>
    <select name="action" aria-label="Rule action">{action_opts}</select>
    <input type="text" name="note" maxlength="160" placeholder="Optional note" aria-label="Optional note">
    <button type="submit" class="primary">Add rule</button>
  </form>
  <p class="dadd-hint">Rules apply to whole domains and their subdomains, not URL paths. For shared hosts, enter a specific subdomain (for example, <code>spammer.github.io</code>).</p>
  {rules_list}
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
</div>"""

    extra = """
.dadd{display:grid;grid-template-columns:1.4fr .8fr 1fr auto;gap:8px;margin:14px 0 6px;align-items:center}
.dadd-hint{color:var(--muted);font-size:12px;margin:0 0 16px;line-height:1.45}
.dadd-hint code{font-family:ui-monospace,SFMono-Regular,monospace;font-size:11.5px;color:var(--fg)}
.dadd input,.dadd select,.dinline input,.dinline select,.impform textarea,.impform select{
  border:1px solid var(--line);border-radius:7px;background:var(--field);color:var(--fg);
  padding:7px 9px;font:inherit;font-size:13px;min-width:0}
.dnote-in{width:170px}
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
.dcontrols{display:flex;gap:6px;align-items:center;flex-wrap:wrap}
.dinline{display:flex;gap:6px;align-items:center;margin:0;flex-wrap:wrap}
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
  .dadd input,.dadd select,.dinline input,.dinline select,.impform select{font-size:16px}
  .dnote-in{flex:1 1 160px;width:auto}
  .dadd button,.impform button{width:100%;padding:12px}
}
"""
    return _page("Personal domains · trivet", main_html, header=header,
                 theme=theme, extra_css=extra, include_suggest=suggest)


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
        toggle_btn = _settings_action_button(
            toggle_lbl, c.name, context="capsule", btn_type="submit"
        )
        actions = [
            f'<form method="post" action="/settings/capsules" class="dinline">'
            f'<input type="hidden" name="csrf" value="{escape(csrf)}">'
            f'<input type="hidden" name="action" value="toggle">'
            f'<input type="hidden" name="slug" value="{escape(c.slug)}">'
            f'<input type="hidden" name="enabled" value="{next_en}">'
            f'{toggle_btn}</form>'
        ]
        if not c.builtin:
            actions.append(
                _settings_action_link(
                    "Edit", c.name, f"/settings/capsules?edit={c.slug}", context="capsule"
                )
            )
            delete_btn = _settings_action_button(
                "Delete",
                c.name,
                context="capsule",
                cls="kdel",
                btn_type="submit",
                confirm=f"Delete capsule {c.name}?",
            )
            actions.append(
                f'<form method="post" action="/settings/capsules" class="dinline">'
                f'<input type="hidden" name="csrf" value="{escape(csrf)}">'
                f'<input type="hidden" name="action" value="delete">'
                f'<input type="hidden" name="slug" value="{escape(c.slug)}">'
                f'{delete_btn}</form>'
            )
        cls = "ccard" + ("" if c.enabled else " is-off")
        return f"""<div class="{cls}">
      <div class="chead">
        <div>
          <h3 class="srow-title">{escape(c.name)}</h3>
          <span class="cstate">{escape(status)}</span>
        </div>
        <div class="dcontrols">{"".join(actions)}</div>
      </div>
      {f'<p class="cdesc">{escape(c.description)}</p>' if c.description else ''}
      <div class="cmeta">{escape(" · ".join(meta_bits))}</div>
      <div class="curl"><span>Bookmark / browser URL</span><code>{escape(burl)}</code></div>
    </div>"""

    builtin_list = _settings_list([_cap_card(c) for c in builtins], "clist")
    custom_list = _settings_list(
        [_cap_card(c) for c in customs],
        "clist",
        empty_text="No custom capsules yet. Create one below to scope searches to your favorite sites.",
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

    header = _top_header("/settings/capsules", auth_enabled, suggest=suggest)
    main_html = f"""<div class="prefs" style="max-width:760px">
  {_settings_tabs("capsules")}
  <h1>Capsules</h1>
  <p style="color:var(--muted);font-size:13px;margin-top:-6px">
  Bookmarkable search scopes. Pick a capsule on the results page or add its URL as a
  browser search keyword.</p>
  {msg_html}{err_html}
  <h2 class="sect">Built-in capsules</h2>
  {builtin_list}
  <h2 class="sect">Custom capsules</h2>
  {custom_list}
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
</div>"""

    extra = """
.sect{font-size:12px;font-weight:600;letter-spacing:.06em;text-transform:uppercase;
  color:var(--muted);margin:20px 0 8px}
.clist{display:flex;flex-direction:column;gap:10px}
.ccard{border:1px solid var(--line);border-radius:10px;padding:11px 13px;
  display:flex;flex-direction:column;gap:6px}
.ccard.is-off{border-style:dashed;background:var(--card)}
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
    return _page("Capsules · trivet", main_html, header=header,
                 theme=theme, extra_css=extra, include_suggest=suggest)


def bangs_page(custom_bangs: list[dict], builtin_count: int, editing: dict | None,
               csrf: str, message: str = "", error: str = "", theme: str = "",
               suggest: bool = False, auth_enabled: bool = False) -> str:
    """Manage custom user !bangs that override the built-in Kagi bang dataset."""
    def _row(b: dict) -> str:
        trig = b["trigger"]
        bang_item = f"!{trig}"
        edit_link = _settings_action_link(
            "Edit", bang_item, f"/settings/bangs?edit={trig}", context="bang"
        )
        delete_btn = _settings_action_button(
            "Delete",
            bang_item,
            context="bang",
            cls="kdel",
            btn_type="submit",
            confirm=f"Delete custom bang !{trig}?",
        )
        return f"""<div class="brow">
      <div class="binfo">
        <span class="btrig">!{escape(trig)}</span>
        <h3 class="srow-title">{escape(b["name"])}</h3>
        <span class="burl">{escape(b["template"])}</span>
      </div>
      <div class="dcontrols">
        {edit_link}
        <form method="post" action="/settings/bangs" class="dinline">
          <input type="hidden" name="csrf" value="{escape(csrf)}">
          <input type="hidden" name="action" value="delete">
          <input type="hidden" name="trigger" value="{escape(trig)}">
          {delete_btn}
        </form>
      </div>
    </div>"""

    bangs_list = _settings_list(
        [_row(b) for b in custom_bangs],
        "blist",
        empty_text=(
            "No custom bangs yet. Add shortcuts for your own sites, "
            "self-hosted services, or overrides of built-in bangs below."
        ),
    )
    ed_trig = editing["trigger"] if editing else ""
    ed_name = editing["name"] if editing else ""
    ed_tmpl = editing["template"] if editing else ""
    form_title = f"Edit !{ed_trig}" if editing else "Add custom bang"
    cancel = ' <a href="/settings/bangs" class="btnlink">Cancel</a>' if editing else ""
    msg_html = f'<p class="ok-msg">{escape(message)}</p>' if message else ""
    err_html = f'<p class="warn">{escape(error)}</p>' if error else ""

    header = _top_header("/settings/bangs", auth_enabled, suggest=suggest)
    main_html = f"""<div class="prefs" style="max-width:760px">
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
  {bangs_list}
  <p style="margin-top:18px;font-size:13px;display:flex;gap:14px;flex-wrap:wrap">
    <a href="/preferences">← Preferences</a>
    <a href="/settings/capsules">Capsules →</a>
    <a href="/settings/domains">Personal domains →</a>
  </p>
</div>"""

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
    return _page("Custom bangs · trivet", main_html, header=header,
                 theme=theme, extra_css=extra, include_suggest=suggest)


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
    header = _top_header("/about", auth_enabled, suggest=suggest)
    main_html = f"""<div class="prefs">
  <h1>About <span class="sub" style="font-size:12px">{escape(VERSION)}</span></h1>
  <p>A search engine for humans. Each query fans out to independent search
  APIs, and the results are fused with Reciprocal Rank Fusion: an ordering built
  from each engine's ranks, not from scores that are not comparable between
  vendors. A result several engines agree on outranks a single engine's top hit.</p>
  <table style="width:100%;border-collapse:collapse;font-size:13.5px">{rows}</table>
  <p style="color:var(--muted);font-size:12.5px;margin-top:18px">
  Duplicate URLs are collapsed before ranking. Syndicated copies of the same
  article are noted under the result, not merged away.</p>
</div>"""
    return _page("About · trivet", main_html, header=header, theme=theme,
                 include_suggest=suggest)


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


_XML_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _xml_escape(val: str | None) -> str:
    if not val:
        return ""
    return escape(_XML_CTRL_RE.sub("", str(val)))


def _rss_pubdate(raw: str | None) -> str:
    """Convert an absolute date string to an RFC 2822 GMT date for RSS <pubDate>."""
    if not raw:
        return ""
    text = " ".join(str(raw).strip().split())
    if not text:
        return ""
    dt: datetime | None = None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        pass
    if dt is None and "," in text:
        try:
            dt = parsedate_to_datetime(text)
        except (TypeError, ValueError):
            pass
    if dt is None:
        for fmt in ("%B %d, %Y", "%b %d, %Y", "%d %b %Y", "%d %B %Y"):
            try:
                dt = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
    if dt is None:
        return ""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    try:
        return format_datetime(dt.astimezone(timezone.utc), usegmt=True)
    except (OverflowError, OSError, ValueError):
        return ""


def search_rss_xml(q: str, hits: list[MergedHit], *, link: str = "", mode: str = "web") -> str:
    """Render search results as a valid RSS 2.0 XML document."""
    chan_title = f"{q} · trivet" if q else "trivet"
    chan_desc = f"Trivet {mode} search results for {q}" if q else "Trivet search results"
    chan_link = link or "/search"
    items: list[str] = []
    for h in hits:
        title = h.title or h.url
        url = h.url or ""
        snippet = (h.snippet or "").strip()
        engine_names = [BY_NAME[e].label if e in BY_NAME else e for e in h.engines]
        if engine_names:
            attrib = f"Found by {', '.join(engine_names)}"
            desc = f"{snippet}\n\n{attrib}" if snippet else attrib
        else:
            desc = snippet
        pub = _rss_pubdate(h.published)
        lines = [
            "    <item>",
            f"      <title>{_xml_escape(title)}</title>",
            f"      <link>{_xml_escape(url)}</link>",
            f'      <guid isPermaLink="true">{_xml_escape(url)}</guid>',
            f"      <description>{_xml_escape(desc)}</description>",
        ]
        if pub:
            lines.append(f"      <pubDate>{_xml_escape(pub)}</pubDate>")
        for eng in h.engines:
            lines.append(f"      <category>{_xml_escape(eng)}</category>")
        lines.append("    </item>")
        items.append("\n".join(lines))
    items_block = ("\n" + "\n".join(items)) if items else ""
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<rss version="2.0">\n'
        '  <channel>\n'
        f'    <title>{_xml_escape(chan_title)}</title>\n'
        f'    <link>{_xml_escape(chan_link)}</link>\n'
        f'    <description>{_xml_escape(chan_desc)}</description>'
        f'{items_block}\n'
        '  </channel>\n'
        '</rss>'
    )


_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _csv_safe(val: object) -> str:
    s = "" if val is None else str(val).replace("\x00", "")
    if s and s[0] in _CSV_FORMULA_PREFIXES:
        return "'" + s
    return s


def search_csv(hits: list[MergedHit]) -> str:
    """Render search results as CSV with formula-injection neutralization."""
    buf = io.StringIO(newline="")
    writer = csv.writer(buf)
    writer.writerow(["title", "url", "snippet", "engines", "published", "domain", "source"])
    for h in hits:
        writer.writerow([
            _csv_safe(h.title),
            _csv_safe(h.url),
            _csv_safe(h.snippet),
            _csv_safe(",".join(h.engines)),
            _csv_safe(h.published or ""),
            _csv_safe(h.domain),
            _csv_safe(h.source_name or h.domain),
        ])
    return buf.getvalue()


FAVICON = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" fill="#1a4fd6"><path d="M4 7H28L26 10H6Z"/><path d="M8 10H13L12 26H7Z"/><path d="M14 10H18V26H14Z"/><path d="M19 10H24L25 26H20Z"/></svg>"""
