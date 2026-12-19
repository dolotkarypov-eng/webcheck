"""Console, JSON and HTML output. All values from the target are HTML-escaped."""
import datetime
import html
import json


def to_console(url, res):
    lines = [f"Target: {url}", f"Score : {res['score']}/100  Grade: {res['grade']}", ""]
    if res.get("cap_note"):
        lines.insert(2, f"Note  : {res['cap_note']}")
    for f in res["findings"]:
        lines.append(f"[{f['status'].upper():7}] {f['name']:26} {f['score']:>5}/{f['max']:<3} {f['detail']}")
        if f["fix"]:
            lines.append(f"          fix: {f['fix']}")
    return "\n".join(lines)


def to_json(url, res, path):
    data = {"target": url, "time": datetime.datetime.now(datetime.timezone.utc).isoformat(), **res}
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)


def to_html(url, res, tls, path):
    colors = {"pass": "#1a7f37", "partial": "#9a6700", "fail": "#cf222e"}
    rows = "".join(
        f"<tr><td>{html.escape(f['name'])}</td>"
        f"<td style='color:{colors[f['status']]}'>{f['status']}</td>"
        f"<td>{f['score']}/{f['max']}</td><td>{html.escape(f['detail'])}</td>"
        f"<td>{html.escape(f['fix'] or '')}</td></tr>" for f in res["findings"])
    vers = ", ".join(f"{k}: {'yes' if v else 'no'}" for k, v in tls["accepted_versions"].items())
    doc = f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>WebCheck report</title>
<style>body{{font-family:sans-serif;margin:2rem;max-width:1000px}}
table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #ccc;padding:6px;text-align:left}}
.g{{font-size:3rem;font-weight:bold}}</style></head><body>
<h1>WebCheck report</h1><p>Target: <b>{html.escape(url)}</b></p>
<p class="g">{res['grade']} <small>({res['score']}/100)</small></p>
<p>{html.escape(res.get('cap_note') or '')}</p>
<p>TLS negotiated: {html.escape(tls['version'])} / {html.escape(tls['cipher'])}<br>
Accepted versions: {html.escape(vers)}<br>
Certificate: issuer {html.escape(tls['issuer'])}, expires {html.escape(tls['expires'])}</p>
<table><tr><th>Check</th><th>Status</th><th>Points</th><th>Detail</th><th>Fix</th></tr>{rows}</table>
</body></html>"""
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(doc)
