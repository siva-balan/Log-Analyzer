from flask import Flask, request, render_template_string
import io

app = Flask(__name__)

# --- HTML TEMPLATE (simple UI) ---

HTML_TEMPLATE = """
<!doctype html>
<html>
<head>
    <title>FIX 4.4 Log Analyzer</title>
    <meta charset="utf-8">
    <style>
        body { font-family: Arial, sans-serif; margin: 20px; }
        h1 { font-size: 24px; }
        .container { max-width: 1000px; margin: auto; }
        textarea { width: 100%; height: 150px; }
        input[type=file] { margin-bottom: 10px; }
        .section { margin-top: 30px; }
        table { border-collapse: collapse; width: 100%; margin-top: 10px; }
        th, td { border: 1px solid #ccc; padding: 6px 8px; font-size: 14px; }
        th { background-color: #f0f0f0; }
        .summary-box { background: #f9f9f9; padding: 10px 15px; border-radius: 5px; border: 1px solid #ddd; }
        .badge { display: inline-block; padding: 2px 6px; border-radius: 4px; font-size: 11px; }
        .badge-logon { background: #e0f7e9; color: #0b7a2a; }
        .badge-logout { background: #fde7e7; color: #a31818; }
        .badge-sub { background: #e6f0ff; color: #1f3a93; }
        .small { font-size: 12px; color: #666; }
        button { padding: 8px 16px; cursor: pointer; }
    </style>
</head>
<body>
<div class="container">
    <h1>FIX 4.4 Log Analyzer</h1>
    <p class="small">
        Upload a FIX 4.4 log file or paste raw log messages below.
        Supports both <code>SOH</code> and <code>|</code> as delimiters.
    </p>
    <form method="post" enctype="multipart/form-data">
        <div>
            <label><strong>Upload log file:</strong></label><br>
            <input type="file" name="logfile" accept=".log,.txt">
        </div>
        <div style="margin: 10px 0; text-align:center;">— OR —</div>
        <div>
            <label><strong>Paste logs:</strong></label><br>
            <textarea name="logtext" placeholder="Paste FIX logs here...">{{ logtext if logtext }}</textarea>
        </div>
        <div style="margin-top: 10px;">
            <button type="submit">Analyze</button>
        </div>
    </form>

    {% if summary %}
    <div class="section">
        <h2>Summary</h2>
        <div class="summary-box">
            <div>Total messages parsed: <strong>{{ summary.total }}</strong></div>
            <div>Logon messages (35=A): <strong>{{ summary.logon }}</strong></div>
            <div>Logout messages (35=5): <strong>{{ summary.logout }}</strong></div>
            <div>Market Data Requests (35=V): <strong>{{ summary.mdreq }}</strong></div>
            <div>Subscription Requests (35=V &amp; 263≠0): <strong>{{ summary.subscriptions }}</strong></div>
        </div>
    </div>

    {% if logons %}
    <div class="section">
        <h2>Logon Messages <span class="badge badge-logon">35=A</span></h2>
        <table>
            <tr>
                <th>No</th>
                <th>SendingTime (52)</th>
                <th>SenderCompID (49)</th>
                <th>TargetCompID (56)</th>
                <th>Username (553)</th>
                <th>SeqNum (34)</th>
            </tr>
            {% for m in logons %}
            <tr>
                <td>{{ loop.index }}</td>
                <td>{{ m.get('52','') }}</td>
                <td>{{ m.get('49','') }}</td>
                <td>{{ m.get('56','') }}</td>
                <td>{{ m.get('553','') }}</td>
                <td>{{ m.get('34','') }}</td>
            </tr>
            {% endfor %}
        </table>
    </div>
    {% endif %}

    {% if logouts %}
    <div class="section">
        <h2>Logout Messages <span class="badge badge-logout">35=5</span></h2>
        <table>
            <tr>
                <th>#</th>
                <th>SendingTime (52)</th>
                <th>SenderCompID (49)</th>
                <th>TargetCompID (56)</th>
                <th>Text (58)</th>
            </tr>
            {% for m in logouts %}
            <tr>
                <td>{{ loop.index }}</td>
                <td>{{ m.get('52','') }}</td>
                <td>{{ m.get('49','') }}</td>
                <td>{{ m.get('56','') }}</td>
                <td>{{ m.get('58','') }}</td>
            </tr>
            {% endfor %}
        </table>
    </div>
    {% endif %}

    {% if subs %}
    <div class="section">
        <h2>Market Data Requests / Subscriptions <span class="badge badge-sub">35=V</span></h2>
        <table>
            <tr>
                <th>#</th>
                <th>SendingTime (52)</th>
                <th>MDReqID (262)</th>
                <th>SubscriptionRequestType (263)</th>
                <th>Symbol(s) (55)</th>
                <th>SenderCompID (49)</th>
                <th>TargetCompID (56)</th>
            </tr>
            {% for m in subs %}
            <tr>
                <td>{{ loop.index }}</td>
                <td>{{ m.get('52','') }}</td>
                <td>{{ m.get('262','') }}</td>
                <td>{{ m.get('263','') }}</td>
                <td>{{ m._symbols }}</td>
                <td>{{ m.get('49','') }}</td>
                <td>{{ m.get('56','') }}</td>
            </tr>
            {% endfor %}
        </table>
        <p class="small">
            SubscriptionRequestType (263): 0 = Snapshot, 1 = Snapshot + Updates (Subscribe), 2 = Disable previous subscription (Unsubscribe).
        </p>
    </div>
    {% endif %}
    {% endif %}
</div>
</body>
</html>
"""

# --- FIX PARSING HELPERS ---


def detect_delimiter(line: str) -> str:
    """
    Detect delimiter used in FIX message.
    Supported: SOH (\x01), |,  | , ^A
    """
    if '\x01' in line:
        return '\x01'
    if '^A' in line:
        return '^A'
    if ' | ' in line:
        return ' | '
    if '|' in line:
        return '|'
    return '\x01'  # fallback



def parse_fix_message(line: str) -> dict:
    line = line.strip()
    if not line:
        return {}

    # remove log prefixes
    idx = line.find("8=FIX")
    if idx != -1:
        line = line[idx:]

    delim = detect_delimiter(line)
    parts = line.split(delim)

    msg = {}
    for part in parts:
        part = part.strip()         # <-- remove leading/trailing spaces
        if '=' not in part:
            continue
        tag, value = part.split('=', 1)
        tag = tag.strip()            # <-- clean tag
        value = value.strip()        # <-- clean value
        msg[tag] = value

    return msg



def extract_messages(raw_text: str):
    """
    Split the raw input into candidate messages and parse each.
    For simplicity we split by newline; each line may contain one message.
    """
    messages = []
    for line in raw_text.splitlines():
        msg = parse_fix_message(line)
        if msg.get("8", "").startswith("FIX"):
            messages.append(msg)
    return messages
    


def classify_messages(messages):
    """
    From the full list of messages, extract:
    - logons (35=A)
    - logouts (35=5)
    - market data requests (35=V)
    """
    logons = []
    logouts = []
    mdreqs = []

    for m in messages:
        msg_type = m.get("35")
        if msg_type == "A":
            logons.append(m)
        elif msg_type == "5":
            logouts.append(m)
        elif msg_type == "V":
            # collect symbols (may be multiple 55 tags)
            symbols = []
            for tag, val in m.items():
                if tag == "55":
                    symbols.append(val)
            m._symbols = ", ".join(symbols) if symbols else ""
            mdreqs.append(m)

    # Subscription: 263 != "0"
    subs = [m for m in mdreqs if m.get("263") and m.get("263") != "0"]

    summary = {
        "total": len(messages),
        "logon": len(logons),
        "logout": len(logouts),
        "mdreq": len(mdreqs),
        "subscriptions": len(subs),
    }
    print(logons)
    return summary, logons, logouts, mdreqs, subs


# --- WEB ROUTES ---


@app.route("/", methods=["GET", "POST"])
def index():
    logtext = ""
    summary = None
    logons = []
    logouts = []
    mdreqs = []
    subs = []

    if request.method == "POST":
        # Priority: file > text area
        uploaded_file = request.files.get("logfile")
        text_area = request.form.get("logtext", "")

        raw_text = ""
        if uploaded_file and uploaded_file.filename:
            # Read file as text (assume utf-8; adjust if needed)
            content = uploaded_file.read()
            try:
                raw_text = content.decode("utf-8", errors="ignore")
            except AttributeError:
                # Already str
                raw_text = content
            logtext = ""  # don't re-fill textarea for large files
        elif text_area.strip():
            raw_text = text_area
            logtext = text_area

        if raw_text.strip():
            messages = extract_messages(raw_text)
            summary, logons, logouts, mdreqs, subs = classify_messages(messages)

    return render_template_string(
        HTML_TEMPLATE,
        logtext=logtext,
        summary=summary,
        logons=logons,
        logouts=logouts,
        mdreqs=mdreqs,
        subs=subs,
    )


if __name__ == "__main__":
    # Run locally (development)
    app.run(host="0.0.0.0", port=5000, debug=True)
