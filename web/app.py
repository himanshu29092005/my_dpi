import os
import re
import time
import uuid
import ipaddress
import subprocess
import tempfile
from flask import Flask, request, render_template_string, send_file, abort

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024  # 10 MB limit

BASE = os.path.dirname(os.path.abspath(__file__))
BIN = os.environ.get("DPI_BIN", os.path.join(BASE, "dpi_mt"))
OUT_DIR = os.path.join(tempfile.gettempdir(), "dpi_out")
os.makedirs(OUT_DIR, exist_ok=True)

APPS = ["YouTube", "Facebook", "Instagram", "TikTok", "Twitter", "Netflix",
        "Spotify", "Discord", "GitHub", "Zoom", "Telegram", "Google"]
DOMAIN_RE = re.compile(r"^[a-zA-Z0-9.-]{1,64}$")

PAGE = """
<!doctype html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>DPI Engine</title>
<style>
body { font-family: system-ui, sans-serif; max-width: 720px; margin: 2rem auto; padding: 0 1rem; }
pre { background: #111; color: #eee; padding: 1rem; overflow-x: auto; border-radius: 8px; }
label { display: inline-block; margin: .2rem .8rem .2rem 0; }
.err { color: #c00; }
</style>
</head>
<body>
<h1>DPI Engine</h1>
<p>Upload a .pcap file (classic pcap, not pcapng; max 10 MB), choose what to block, and get a traffic report.</p>
<form method="post" enctype="multipart/form-data">
  <p><input type="file" name="pcap" required></p>
  <p>Block apps:<br>
  {% for a in apps %}<label><input type="checkbox" name="app" value="{{ a }}"> {{ a }}</label>{% endfor %}</p>
  <p>Block domain containing: <input name="domain" placeholder="tiktok"></p>
  <p>Block source IP: <input name="ip" placeholder="192.168.1.50"></p>
  <button type="submit">Analyze</button>
</form>
{% if error %}<p class="err">{{ error }}</p>{% endif %}
{% if report %}
  <h2>Report</h2>
  <pre>{{ report }}</pre>
  {% if dl %}<p><a href="/download/{{ dl }}">Download filtered pcap</a></p>{% endif %}
{% endif %}
</body>
</html>
"""


def cleanup():
    now = time.time()
    for name in os.listdir(OUT_DIR):
        path = os.path.join(OUT_DIR, name)
        try:
            if now - os.path.getmtime(path) > 600:
                os.remove(path)
        except OSError:
            pass


def fail(msg):
    return render_template_string(PAGE, apps=APPS, error=msg)


@app.route("/", methods=["GET", "POST"])
def index():
    if request.method == "GET":
        return render_template_string(PAGE, apps=APPS)

    cleanup()
    f = request.files.get("pcap")
    if not f or not f.filename:
        return fail("Please choose a .pcap file.")

    args = []
    for a in request.form.getlist("app"):
        if a in APPS:
            args += ["--block-app", a]

    domain = request.form.get("domain", "").strip()
    if domain:
        if not DOMAIN_RE.match(domain):
            return fail("Invalid domain text.")
        args += ["--block-domain", domain]

    ip = request.form.get("ip", "").strip()
    if ip:
        try:
            ipaddress.IPv4Address(ip)
        except ValueError:
            return fail("Invalid IPv4 address.")
        args += ["--block-ip", ip]

    job = uuid.uuid4().hex
    in_path = os.path.join(OUT_DIR, job + "_in.pcap")
    out_path = os.path.join(OUT_DIR, job + ".pcap")
    f.save(in_path)

    try:
        r = subprocess.run(
            [BIN, in_path, out_path, "--threads", "2"] + args,
            capture_output=True, text=True, timeout=20,
        )
    except subprocess.TimeoutExpired:
        return fail("Processing took too long.")
    finally:
        try:
            os.remove(in_path)
        except OSError:
            pass

    if r.returncode != 0:
        return fail((r.stderr or "Processing failed.").strip())

    return render_template_string(PAGE, apps=APPS, report=r.stdout, dl=job)


@app.route("/download/<job>")
def download(job):
    if not re.fullmatch(r"[0-9a-f]{32}", job):
        abort(404)
    path = os.path.join(OUT_DIR, job + ".pcap")
    if not os.path.exists(path):
        abort(404)
    return send_file(path, as_attachment=True, download_name="filtered.pcap")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 8000)))
