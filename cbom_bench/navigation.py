"""Shared navigation for the multi-page results site."""

from html import escape

STYLE = """
.site-nav{position:relative;z-index:3;background:var(--bg);gap:12px 22px}
.site-nav a,.site-nav summary,.jump a,.page-end a,.suite-link{font-size:14px;font-weight:600;color:var(--text);text-decoration:none}
.site-nav .brand{font-size:16px;color:var(--ink)}
.routes,.page-end,.jump{display:flex;align-items:center;flex-wrap:wrap;gap:8px 18px}
.routes{margin-right:auto}
.routes>a,.routes summary{padding:7px 0}
.site-nav summary{cursor:pointer;list-style:none}
.site-nav summary::-webkit-details-marker{display:none}
.site-nav summary:after{content:"";display:inline-block;width:6px;height:6px;margin:0 2px 3px 8px;border:solid currentColor;border-width:0 1.5px 1.5px 0;transform:rotate(45deg)}
.site-nav details[open] summary:after{transform:rotate(225deg);margin-bottom:0}
.site-nav .active,.site-nav [aria-current=page],.jump a,.page-end a,.suite-link{color:var(--link)}
.site-nav .active,.routes>a[aria-current=page]{box-shadow:inset 0 -2px var(--ok)}
.site-nav a:hover,.site-nav summary:hover,.jump a:hover,.page-end a:hover,.suite-link:hover{text-decoration:underline;text-underline-offset:3px}
.site-nav details{position:relative}
.reports{position:absolute;top:calc(100% + 6px);left:0;background:var(--card);border:1px solid var(--line);border-radius:12px;padding:6px;width:380px;box-shadow:0 8px 24px #0002;max-height:65vh;overflow:auto}
.reports a{display:block;border-radius:7px;padding:10px 12px;overflow-wrap:anywhere}
.reports a:hover,.reports [aria-current=page]{background:var(--soft)}
.reports [aria-current=page]{box-shadow:inset 3px 0 var(--ok)}
body{--link:#175fac}
body[data-theme=dark]{--link:#83bcff}
.jump,.page-end{font-size:14px;color:var(--muted);margin-top:16px}
.page-end{padding-top:15px;border-top:1px solid var(--line)}
.page-end a:last-child{margin-left:auto}
.suite-link{display:inline-block;margin-top:8px}
:target{scroll-margin-top:14px}
@media screen and (min-height:560px){
 .site-nav{position:sticky;top:0}
 html{scroll-padding-top:70px}
}
@media screen and (min-height:560px) and (max-width:899px){
 html{scroll-padding-top:100px}
}
@media(max-width:899px){
 .site-nav{gap:6px 12px;padding:10px 0 6px}
 .routes{order:1;flex-basis:100%;gap:14px}
 .site-nav details{position:static}
 .reports{top:100%;width:100%}
 .site-nav>.source{margin-left:auto}
}
@media(max-width:520px){
 .site-nav>.source{display:none}
 .routes{justify-content:space-between;gap:6px}
 .site-nav .routes a,.site-nav summary{font-size:13px}
 .jump{gap:8px 14px}
}
/* Larger type than a standalone report, on every page of the site. */
main,nav{width:min(1200px,calc(100% - 32px))}
body{font-size:15px}
h2{font-size:18px}
h3{font-size:15px}
h3 small,small{font-size:13px}
.meta,footer{font-size:13px}
.quiet,.card>.quiet,.read,.numbers,.name,.value{font-size:14px}
.numbers th,.mini span{font-size:13.5px}
.grid{font-size:13px}
.grid thead th{font-size:12px}
.sizes thead th,.depth thead th,.depth td small{font-size:12.5px}
.sizes thead th.left,.depth thead th.left{font-size:14px}
.mini small{font-size:12px}
.partial{font-size:14px;color:var(--muted);margin:18px 0 8px}
/* Dark figures on light cells and light figures on dark ones, at 4.5:1 or better. */
.grid:not(.depth) td[style]{color:var(--ink)!important}
body[data-theme=dark] .grid:not(.depth) td[style]{--ok:#2368b5;--bad:#b5323a}
.reveal,.reveal+.quiet{display:none}
@media screen and (max-width:1240px){
 .grid:not(.sizes):not(.depth){font-size:12px;border-spacing:1px}
 .grid:not(.sizes):not(.depth) tbody th{min-width:118px;max-width:140px;font-size:13px;padding-right:6px}
 .grid:not(.sizes):not(.depth) thead th{font-size:11.5px;padding-inline:0}
 .grid:not(.sizes):not(.depth) td.bar{min-width:96px;padding-right:4px}
 .grid:not(.sizes):not(.depth) .mini{gap:4px}
 .grid:not(.sizes):not(.depth) .track{min-width:28px}
}
@media screen and (max-width:1040px){
 /* One block per scanner, so no column hides beyond the edge. */
 .scroll{overflow:visible}
 .grid,.numbers{min-width:0}
 .grid,.grid thead,.grid tbody,.grid tr,.grid th,.numbers,.numbers tbody,.numbers td{display:block}
 .grid:not(.sizes):not(.depth) thead,.grid thead th:not(.left),.numbers tr:first-child,.numbers .none{display:none}
 .grid tbody th{position:static;max-width:none;padding:0 0 4px}
 .sizes th:first-child,.depth th:first-child{width:auto}
 .sizes thead th.left,.depth thead th.left{font-size:16px;padding-left:0}
 .grid tbody tr,.numbers tr{padding:12px 0;border-bottom:1px solid var(--line)}
 .grid tbody tr:last-child,.numbers tr:last-child{border-bottom:0}
 .grid td.bar,.sizes td{display:grid;grid-template-columns:84px minmax(0,1fr);align-items:center;gap:8px;text-align:left;padding:2px 0;height:auto;min-height:28px}
 .grid td:before,.numbers td:not(:first-child):before{content:attr(data-label);color:var(--muted);font-size:13px;font-weight:400}
 .grid .mini span,.sizes .mini span{min-width:104px}
 .grid .mini .track{min-width:32px}
 .grid:not(.sizes):not(.depth) tbody th{max-width:none;font-size:14px}
 .depth tbody tr,.grid:not(.sizes) tbody tr,.numbers tr{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:4px}
 .grid tbody th,.grid td.bar,.numbers td:first-child{grid-column:1/-1}
 .grid:not(.sizes) td:not(.bar){height:auto;min-width:0;padding:7px 4px;font-size:14px}
 .grid:not(.sizes) td:not(.bar):before{display:block;color:inherit;font-size:12px;line-height:1.25;margin-bottom:3px}
 .grid td:empty,.folded td.trait,.depth.folded{display:none!important}
 .numbers tr{grid-template-columns:repeat(2,minmax(0,1fr));gap:6px 12px}
 .numbers td,.numbers td:nth-child(2){padding:0;border:0;text-align:left;white-space:normal}
 .numbers td:not(:first-child):before{display:block}
 .reveal{display:block;margin:10px 0 4px;padding:9px 12px;font:600 14px var(--sans);color:var(--link);background:var(--card);border:1px solid var(--axis);border-radius:8px;cursor:pointer}
 .reveal[aria-expanded=true]+.quiet{display:block}
}
@media print{.site-nav .routes,.site-nav>.source,.jump,.page-end,.suite-link{display:none}}
"""

SCRIPT = """
const reports=document.querySelector('.site-nav details');
if(reports){
  document.addEventListener('click',e=>{if(!reports.contains(e.target)||e.target.closest('a'))reports.open=false});
  reports.addEventListener('focusout',e=>{if(e.relatedTarget&&!reports.contains(e.relatedTarget))reports.open=false});
  document.addEventListener('keydown',e=>{
    if(e.key==='Escape'&&reports.open){reports.open=false;reports.querySelector('summary').focus()}
  });
}
// On a phone the longest tables open on request. A wider screen shows them in full.
document.querySelectorAll('.grid:not(.sizes)').forEach(table=>{
  const depth=table.matches('.depth');
  if(!depth&&!table.querySelector('.trait'))return;
  const button=document.createElement('button'),key=document.createElement('p');
  button.type='button';button.className='reveal';key.className='quiet';
  const what=depth?'recall by depth, '+table.querySelector('thead .left').textContent:'results by situation';
  key.textContent=depth?'The share of executed calls found at each depth.':'Blue is the share found of what is really there. Red is the share wrongly claimed of what is not.';
  function fold(closed){
    table.classList.toggle('folded',closed);
    button.setAttribute('aria-expanded',String(!closed));
    button.textContent=(closed?'Show ':'Hide ')+what;
  }
  button.onclick=()=>fold(!table.classList.contains('folded'));
  fold(true);
  table.parentElement.before(button,key);
});
// Keep a manual choice while moving between site pages in the same tab.
const themeKey='cbom-bench-theme';
function restoreTheme(){
  try{
    const saved=sessionStorage.getItem(themeKey);
    if(saved==='light'||saved==='dark')theme(saved);
  }catch{}
}
restoreTheme();
window.addEventListener('pageshow',restoreTheme);
document.getElementById('theme').addEventListener('click',e=>{
  if(e.target.matches('button'))try{sessionStorage.setItem(themeKey,e.target.value)}catch{}
});
"""


def header(plan, current):
    """Only link to pages the plan builds. All paths work from a local folder."""
    def link(name, title):
        active = ' aria-current="page"' if name == current else ""
        return f'<a href="{name}.html"{active}>{escape(title)}</a>'

    routes = link("index", "Results")
    if plan["pages"]:
        active = ' class="active"' if any(p["name"] == current for p in plan["pages"]) else ""
        reports = "".join(link(p["name"], p["title"]) for p in plan["pages"])
        routes += f'<details><summary{active}>Comparisons</summary><div class="reports">{reports}</div></details>'
    if plan.get("casebook"):
        routes += link("cases", "Case explorer")
    source = f'<a class="source" href="{escape(plan["repository"])}">Source and method</a>' if plan.get("repository") else ""
    return ('<nav class="site-nav" aria-label="Main"><a class="brand" href="index.html">CBOM Bench</a>'
            f'<div class="routes">{routes}</div>{source}'
            '<div id="theme" role="group" aria-label="Color theme">'
            '<button value="light">Light</button><button value="dark">Dark</button></div></nav>')


def end(plan, current):
    links = '<a href="index.html">All results</a>' if current != "index" else ""
    if plan.get("casebook") and current != "cases":
        links += '<a href="cases.html">Case explorer</a>'
    if plan.get("repository"):
        links += f'<a href="{escape(plan["repository"])}">Source and method</a>'
    return f'<div class="page-end">{links}<a href="#top">Back to top ↑</a></div>'
