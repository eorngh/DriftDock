"""Inline vector artwork and print-friendly report styles."""

LOGO = """<svg width="31" height="31" viewBox="0 0 32 32" fill="none" aria-hidden="true">
<path fill="#75edca" d="M3 2h12a14 14 0 1 1 0 28H3l6-6h6a8 8 0 1 0 0-16H3z"/>
<path fill="#fff" d="M3 12h12a4 4 0 0 1 0 8H3l4-4z"/></svg>"""

LIGHTHOUSE = """<svg class="coast" viewBox="0 0 400 162" fill="none" aria-hidden="true">
<defs>
<linearGradient id="light"><stop stop-color="#6af3ce" stop-opacity="0"/>
<stop offset="1" stop-color="#6af3ce" stop-opacity=".55"/></linearGradient>
<pattern id="stars" width="18" height="18" patternUnits="userSpaceOnUse">
<circle cx="1" cy="1" r="1" fill="#5e8296" opacity=".44"/></pattern>
</defs>
<rect x="70" y="2" width="324" height="154" fill="url(#stars)"/>
<g stroke="#355666" stroke-width="1">
<circle cx="274" cy="49" r="31"/><circle cx="274" cy="49" r="57"/>
<circle cx="274" cy="49" r="87" stroke-dasharray="4 6"/>
<path d="M18 120h379M56 130h291m12 0h20M98 140h192m15 0h60M190 150h52"/>
</g>
<path d="M274 49 68 9v79z" fill="url(#light)"/>
<path d="m274 49 105 25V24z" fill="url(#light)" opacity=".25"/>
<path d="M159 120c45 0 31-19 68-15 21 2 14-13 39-13 23 0 50 12 63 20l29 8Z"
 fill="#102836" stroke="#74b8b9" stroke-width="1.5"/>
<g stroke="#aef4e1" stroke-width="2" stroke-linejoin="round">
<path d="m266 61-6 45h28l-6-45z" fill="#204355"/>
<path d="m264 73 19-7 1 9-21 8zm-2 19 23-9 1 9-25 9z" fill="#75edca" stroke="none"/>
<path d="M260 58h28v4h-28zm6-16h16v16h-16zm8-14v7m-12 7 12-8 12 8z" fill="#102836"/>
</g>
<rect x="269" y="45" width="10" height="10" rx="2" fill="#86ffda"/>
<path d="M49 120h71m16 10h44m35 10h52m-4 10h30m11-20h19m48-10h18"
 stroke="#84dbcc" stroke-width="2"/>
<path d="m145 83 17 8 19-8m-19 9v22m0-20-19 15h17m5 0h10l-10-11"
 stroke="#86bcbf" fill="#213f54" stroke-width="1.6"/>
<path d="M136 113h45l-8 7h-30z" fill="#8fdfcf"/>
</svg>"""

CSS = """
*{box-sizing:border-box}
:root{--ink:#132836;--muted:#516778;--line:#dce4ea;--sea:#08735f;--mono:Consolas,monospace}
body{margin:0;background:#f3f6f8;color:var(--ink);font:15px/1.5 "Segoe UI",system-ui,sans-serif}
.wrap{width:min(1100px,92%);margin:auto}
header{color:#f8ffff;background:#102735;padding-bottom:58px}
.brand{height:77px;border-bottom:1px solid #34505e;display:flex;align-items:center;gap:11px;
 font-size:23px;font-weight:700;letter-spacing:-.7px}
.brand span,footer{font:12px var(--mono);letter-spacing:.25px}
.brand span{margin-left:auto;color:#bbd4dd}
.hero{position:relative;padding:39px 0 41px}
.coast{width:37%;position:absolute;right:0;top:50%;transform:translateY(-48%)}
.intro{position:relative;max-width:61%;overflow-wrap:anywhere}
.eyebrow{color:#82e4cc;font:600 12px var(--mono);text-transform:uppercase;letter-spacing:1.8px}
h1,h2,h3,p{margin:0}
h1{font-size:clamp(30px,4.3vw,51px);line-height:1.14;letter-spacing:-.045em;
 margin:10px 0 15px;font-weight:650}
.counts{color:#c9dce4;font-size:15px;font-variant-numeric:tabular-nums}
main.wrap{position:relative;margin-top:-58px}
nav,section,article,aside{border-radius:14px;background:#fff;border:1px solid var(--line)}
nav{display:grid;grid-auto-flow:column;grid-auto-columns:1fr;padding:18px 0;
 box-shadow:0 6px 16px #1027350a}
a{color:inherit;text-decoration:none}
a:focus-visible{outline:3px solid var(--sea);outline-offset:-3px}
nav a{padding:1px 22px;border-right:1px solid var(--line)}
nav a:last-child{border:none}
nav a>span:first-child,section h3 span{display:block;font:600 12px var(--mono);color:var(--muted)}
em{float:right;font:17px/1 system-ui;color:var(--muted)}
nav b{display:block;font-size:17px;letter-spacing:-.4px;margin:6px 0 10px}
nav a:hover b,nav a:hover em,section a:hover{color:var(--sea);text-decoration:underline}
.pass{--fg:#006654;--bg:#dbf7ee;--edge:#179979}
.block,.invalid{--fg:#a32f24;--bg:#ffebe7;--edge:#d1493b}
.unknown{--fg:#80500b;--bg:#fff1cf;--edge:#c88417}
.info{--fg:#355876;--bg:#eaf1f8;--edge:#5b7892}
.badge{display:inline-flex;align-items:center;gap:6px;font-size:12px;line-height:23px;
 font-weight:650;border-radius:20px;padding:0 10px;background:var(--bg);color:var(--fg);
 white-space:nowrap;width:fit-content;vertical-align:middle}
i{height:7px;width:7px;background:var(--edge);border-radius:100%}
h2{font-size:23px;letter-spacing:-.6px;line-height:1.2;margin:34px 0 14px}
h3{font-size:18px;letter-spacing:-.3px}
.issues{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(400px,100%),1fr));gap:14px}
.issue,.empty{border-left:4px solid var(--edge,#c88417);padding:19px 23px;overflow-wrap:anywhere}
.issue h3{margin:11px 0 3px}
.invalid,.empty{margin-bottom:18px}
.invalid h2,.empty h2{font-size:20px;margin:0 0 10px}
.invalid h2{color:var(--fg)}
.invalid dl{display:grid;grid-template-columns:auto minmax(0,1fr);gap:5px 14px;
 margin:14px 0;padding:12px;background:#f3f6f8;border-radius:8px}
.invalid dt{font-size:13px;font-weight:600}
.invalid dd{margin:0}
.invalid dd code{font-size:13px;color:var(--ink)}
.coverage{padding:0 16px 14px;color:var(--muted);font-size:14px}
code{display:block;overflow-wrap:anywhere;font:12px/1.5 var(--mono);color:var(--muted);margin-top:4px}
.issue div{display:flex;align-items:center;gap:15px;flex-wrap:wrap}
.issue code{margin:0}
.action{color:var(--muted);margin-top:3px}
.action:before{content:"→ ";color:var(--fg);font-weight:bold}
.note{color:var(--muted);margin:-6px 0 18px;font-size:14px}
.scope{margin:14px 0 0;color:var(--muted);font-size:13px}
section{margin:0 0 18px;scroll-margin-top:12px}
section:target{outline:2px solid var(--sea)}
section h3{display:flex;gap:12px;align-items:center;padding:15px 21px}
section h3 a{display:grid;place-items:center;min-width:44px;min-height:44px;
 margin:-8px -10px -8px auto;font-weight:400;color:var(--muted)}
.row{display:grid;grid-template-columns:95px 1.15fr 1.8fr .85fr;align-items:start;gap:16px;
 padding:16px 21px;border-top:1px solid #e6ebef;font-size:14px;overflow-wrap:anywhere}
.row b{font-weight:600}
small{font-size:13px;color:var(--muted)}
aside{background:#e9f0f4;color:#3d5666;padding:17px 21px;font-size:14px}
aside b{margin-right:10px}
footer.wrap{display:flex;justify-content:space-between;padding:26px 0 38px;color:var(--muted)}
@media(max-width:1000px){
 nav{grid-auto-flow:row;grid-template-columns:repeat(3,1fr);gap:13px 0}
 nav a{padding:2px 12px}nav b{font-size:15px}
}
@media(min-width:741px) and (max-width:1000px){
 nav a:nth-child(3n){border:0}
}
@media(max-width:920px){
 .coast{width:30%}.intro{max-width:68%}
 .row{grid-template-columns:93px 1fr 1.4fr}.row small{grid-column:2/-1;margin-top:-9px}
}
@media(max-width:740px){
 .coast{display:none}.brand{height:63px;font-size:20px}.brand span{font-size:10px}
 .hero{padding:29px 0}.counts{font-size:13px}.eyebrow{font-size:10px}.intro{max-width:100%}
 nav{grid-template-columns:1fr 1fr;padding:13px 0}
 nav a:nth-child(even){border:0}nav b{margin:3px 0 6px}nav a>span:first-child{font-size:10px}
 .row{grid-template-columns:90px 1fr;gap:8px;padding:16px}.row small,.row div+div{grid-column:1/-1;margin:0}
 .issue,.empty{padding:16px}.issue div{gap:7px}section h3{padding:14px 16px}
 .invalid dl{grid-template-columns:minmax(0,1fr);gap:2px}
 .invalid dd+dt{margin-top:7px}
 footer.wrap{font-size:10px}.note{font-size:13px}
}
@media print{
 body,header,main.wrap{background:white;color:black;margin:0;padding:0;width:100%}
 .wrap{width:100%}.intro{max-width:100%}.brand{height:48px}.hero{padding:15px 0}h1{font-size:26px}
 .brand span,.eyebrow,.counts,.badge{color:black}
 nav,.coast,section h3 a,.brand svg{display:none}.row,article{break-inside:avoid}
 section h3,h2{break-after:avoid}section{border:none}.row{padding:9px 0}
}
"""
