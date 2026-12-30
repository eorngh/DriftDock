"""Static HTML. No URLs, identifiers or labels are interpolated from the manifest."""

from html import escape

from .reader import MAX_ARTIFACT
from .result import RECHECK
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
    "evidence_unstable": RECHECK,
    "invalid_path": ("Use a relative path to a regular file. Each parent must be a directory. "
                     "Check for hard links, symbolic links and Windows junctions. "
                     "If needed, extract a trusted copy into a new folder."),
    "input_limit": "Check the byte, nesting and collection limits in the input guide.",
    "invalid_json": ("Check that the file is not empty. Save one UTF-8 JSON object without a BOM. "
                     "Use unique keys and valid values."),
    "manifest_unreadable": "Check that the manifest is a readable file below the working directory.",
    "artifact_unreadable": "Check the artifact below the manifest directory and retry.",
    "no_artifacts": ("List at least one reviewed file in candidate.artifacts before using --inspect. "
                     "Omit --inspect only if you do not intend to check local bytes."),
    "missing_field": "Add the required field at the location shown and check its type in the v1 input guide.",
    "unexpected_field": "Remove unsupported fields from the indicated object. Their names are withheld.",
    "duplicate_identity": "Check the indicated list for repeated entries or conflicting observations.",
    "unsupported_schema": "Use integer 1 for the manifest schema.",
}
SIGNER_FIELDS = {"current.device.signer", "candidate.device.signer", "candidate.upload.signer"}
FINGERPRINT_FIELDS = SIGNER_FIELDS | {
    "policy.upload_cert", "policy.app_cert", "candidate.lineage.from", "candidate.lineage.to",
}


def error_hint(code, field):
    if code == "invalid_schema" and field == "label":
        return ("Omit this optional label or use up to 120 printable characters. "
                "Use plain ASCII for portability across Python versions.")
    if code == "missing_field" and field in SIGNER_FIELDS:
        return ("Include the signer field. Use null if the observed fingerprint is unknown. "
                "A missing observation cannot confirm the signer.")
    if code == "duplicate_identity" and field == "candidate.lineage.to":
        return ("A rotation requires different fingerprints for from and to. "
                "Check the installed and candidate records. Omit lineage for an unchanged signer.")
    if code == "invalid_schema" and field == "candidate.lineage":
        return ("Supply a rotation object with from, to and verified. "
                "Omit the optional field when no rotation record is available.")
    if field == "candidate.lineage.verified" and code in ("missing_field", "invalid_schema"):
        return ("Supply a JSON boolean without quotes. Use true only after external verification "
                "of this exact installed-to-candidate transition. Otherwise use false.")
    if code == "invalid_schema" and field in FINGERPRINT_FIELDS:
        return ("Use the certificate SHA-256 fingerprint as exactly 64 hexadecimal characters. "
                "Remove display separators and spaces.")
    if field.startswith("candidate.artifacts["):
        if code in ("missing_field", "invalid_schema") and field.endswith(".sha256"):
            return "Supply the SHA-256 of the exact file bytes as 64 hexadecimal characters."
        if code == "duplicate_identity" and field.endswith(".path"):
            return "Use separate paths for the two files. Paths must be unique even when ignoring case."
        if code == "input_limit" and field.endswith(".path"):
            return (f"The file exceeds the {MAX_ARTIFACT // (1024 * 1024)} MiB inspection limit. "
                    "Check the file selection relative to the manifest directory.")
    return GUIDANCE.get(code, "Check this field against the v1 input contract.")


def badge(state):
    return f'<span class="badge {state}"><i></i>{NAMES[state]}</span>'


def issue(row):
    ref = f'<code>{escape(row["ref"])}</code>' if row.get("ref") else ""
    return f"""<article class="issue {row['status']}">
    <div>{badge(row['status'])}<code>{escape(row["id"])}</code></div>
    <h3>{escape(row["title"])}</h3>{ref}<p>{escape(row["reason"])}</p>
    <p class="action">{escape(row["action"])}</p></article>"""


def finding(row):
    ref = f'<code>{escape(row["ref"])}</code>' if "ref" in row else ""
    return f"""<div class="row">{badge(row['status'])}
      <div><b>{escape(row["title"])}</b><code>{escape(row["id"])}</code></div>
      <div>{escape(row["reason"])}{ref}</div><small>{escape(row["evidence"])}</small>
    </div>"""


def invalid_card(error):
    code = error["code"]
    field = error.get("field", "$")
    title = "Invalid JSON" if code == "invalid_json" else code.replace("_", " ").capitalize()
    location = "Manifest root" if field == "$" else "Input field"
    hint = error_hint(code, field)
    return f"""<article class="issue invalid">
    <h2>{escape(title)}</h2>
    <dl><dt>{location}</dt><dd><code>{escape(field)}</code></dd>
    <dt>Error code</dt><dd><code>{escape(code)}</code></dd></dl>
    <p>{escape(hint)}</p></article>"""


def coverage_note(group, rows, delta):
    if group == "web" and delta and not (delta["same"] or delta["changed"]):
        return ('<p class="coverage">No shared file hashes were compared. '
                'Check path coverage and hash evidence before drawing conclusions about file contents.</p>')
    if group == "server" and all(row["id"] == "server.optional" for row in rows):
        return ('<p class="coverage">No required operations were declared for either client. '
                'Confirm the dependency lists cover both client versions.</p>')
    return ""


def content(data):
    if "error" in data:
        return invalid_card(data["error"])

    checks = data["checks"]
    if not checks:
        return ('<article class="empty"><h2>No checks were run.</h2>'
                '<p>Check the input and run the audit again. '
                'An empty result cannot establish continuity.</p></article>')
    links, sections = [], []
    for group, label in SECTIONS.items():
        rows = [r for r in checks if r["id"].startswith(group + ".")]
        if not rows:
            continue
        state = next(s for s in ("block", "unknown", "pass", "info")
                     if any(r["status"] == s for r in rows))
        number = f"{len(links) + 1:02}"
        links.append(f"""<a href="#{group}"><span>{number} <em aria-hidden="true">↘</em></span>
            <b>{label}</b>{badge(state)}</a>""")
        sections.append(f"""<section id="{group}"><h3><span>{number}</span> {label}
            <a href="#top" aria-label="Back to top">↑</a></h3>
            {coverage_note(group, rows, data.get("web_delta"))}
            {''.join(finding(r) for r in rows)}</section>""")

    review = [issue(r) for s in ("block", "unknown") for r in checks if r["status"] == s]
    if review:
        note = ""
        if data["counts"]["block"] and data["counts"]["unknown"]:
            note = ('<p class="note">Blocking checks take priority. Resolve the conflicts and '
                    'collect the missing evidence before rechecking. One field can affect several checks.</p>')
        focus = '<h2>Review first</h2>' + note + '<div class="issues">' + "".join(review) + "</div>"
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
        summary = "No check results were issued. Correct the input and run the audit again."
    elif not data["checks"]:
        summary = "No check results were returned."
    elif counts["info"] == len(data["checks"]):
        summary = "Only informational observations were returned. No check established continuity."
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
