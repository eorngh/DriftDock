"""Static HTML. No URLs, identifiers or labels are interpolated from the manifest."""

from html import escape

from .theme import CSS, LIGHTHOUSE, LOGO

SECTIONS = {
    "play": "Play upload", "device": "Installed app", "web": "Web files",
    "server": "Operations", "handoff": "Handoff", "files": "Local bytes",
}
NAMES = {"pass": "Passed", "unknown": "Unknown", "block": "Blocked", "info": "Info", "invalid": "Invalid"}
TITLES = {
    "pass": "Configured checks passed", "unknown": "Evidence incomplete",
    "block": "Continuity blocked", "invalid": "Invalid input",
}
GUIDANCE = {
    "invalid_path": "Use clean relative paths and regular files without links.",
    "input_limit": "Check the byte, nesting and collection limits in the input guide.",
    "invalid_json": "Use one UTF-8 JSON object with unique keys and valid values.",
    "manifest_unreadable": "Check that the manifest is a readable file below the working directory.",
    "artifact_unreadable": "Check the artifact below the manifest directory and retry.",
    "no_artifacts": "List local artifacts before requesting inspection.",
    "unsupported_schema": "Use integer 1 for the manifest schema.",
}


def badge(state):
    return f'<span class="badge {state}"><i></i>{NAMES[state]}</span>'


def issue(row):
    ref = escape(row.get("ref", row["id"]))
    return f"""<article class="issue {row['status']}">
    <div>{badge(row['status'])}<code>{ref}</code></div>
    <h3>{escape(row["title"])}</h3><p>{escape(row["reason"])}</p>
    <p class="action">{escape(row["action"])}</p></article>"""


def finding(row):
    ref = f'<code>{escape(row["ref"])}</code>' if "ref" in row else ""
    return f"""<div class="row">{badge(row['status'])}
      <div><b>{escape(row["title"])}</b><code>{escape(row["id"])}</code></div>
      <div>{escape(row["reason"])}{ref}</div><small>{escape(row["evidence"])}</small>
    </div>"""


def content(data):
    if "error" in data:
        error = data["error"]
        code = error["code"]
        hint = GUIDANCE.get(code, "Check this field against the v1 input contract.")
        return f"""<article class="issue invalid"><code>{escape(error.get("field", "$"))}</code>
            <h3>{escape(code.replace("_", " ").capitalize())}</h3><p>{hint}</p></article>"""

    checks = data["checks"]
    links, sections = [], []
    for group, label in SECTIONS.items():
        rows = [r for r in checks if r["id"].startswith(group + ".")]
        if not rows:
            continue
        state = next(s for s in ("block", "unknown", "pass", "info")
                     if any(r["status"] == s for r in rows))
        number = f"{len(links) + 1:02}"
        links.append(f"""<a href="#{group}"><span>{number} <em>↘</em></span>
            <b>{label}</b>{badge(state)}</a>""")
        sections.append(f"""<section id="{group}"><h3><span>{number}</span> {label}
            <a href="#top" aria-label="Back to top">↑</a></h3>
            {''.join(finding(r) for r in rows)}</section>""")

    review = [issue(r) for s in ("block", "unknown") for r in checks if r["status"] == s]
    if review:
        focus = '<h2>Review first</h2><div class="issues">' + "".join(review) + "</div>"
    else:
        focus = ""
    return (f'<nav aria-label="Audit sections">{"".join(links)}</nav>'
            '<p class="scope">Based on supplied evidence. No signature or store approval checks.</p>' + focus +
            '<h2>Evidence by surface</h2><p class="note">References use zero-based input indexes. '
            'Manual and external results are supplied by the operator.</p>' + "".join(sections))


def render(data):
    state = data["status"]
    counts = data["counts"]
    summary = " &nbsp; / &nbsp; ".join(f"{counts[k]} {NAMES[k].lower()}" for k in
                                       ("block", "unknown", "pass", "info"))
    if state == "invalid":
        summary = "Correct the input before interpreting any release checks."
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>DriftDock · {TITLES[state]}</title><style>{CSS}</style></head>
<body id="top"><header><div class="wrap">
<div class="brand">{LOGO}DriftDock <span>Offline audit &nbsp; / &nbsp; v{escape(data["version"])}</span></div>
<div class="hero">{LIGHTHOUSE}<div class="intro">
<div class="eyebrow">Release continuity &nbsp; / &nbsp; Exit {data['exit_code']}</div>
<h1>{TITLES[state]}</h1><div class="counts">{summary}</div></div></div>
</div></header><main class="wrap">{content(data)}
<aside><b>Scope</b> {escape(data["scope"])}</aside></main>
<footer class="wrap">DriftDock &nbsp; / &nbsp; Report v1 <span>Offline · No telemetry</span></footer>
</body></html>"""
