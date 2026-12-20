import os
import time
import threading
import subprocess
from datetime import datetime
from flask import Flask, jsonify, request, render_template_string

# --- Safe imports for your project modules ---
try:
    from ids.monitor import get_active_connections
except ImportError:
    get_active_connections = None

try:
    from ids.detector import AnomalyDetector
    detector = AnomalyDetector()
except ImportError:
    detector = None

try:
    from predict import predict_activity
except ImportError:
    predict_activity = None

app = Flask(__name__)

# In-memory state for dashboard
state = {
    "monitoring": False,
    "connections": [],
    "alerts": [],
    "stats": {
        "total_scanned": 0,
        "normal_count": 0,
        "anomaly_count": 0,
        "last_updated": "Never",
    },
}

monitor_thread = None
stop_event = threading.Event()


def monitor_loop():
    """Background loop that fetches connections and runs anomaly detection."""
    while not stop_event.is_set():
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        raw_connections = []

        if get_active_connections:
            try:
                raw_connections = get_active_connections()
            except Exception as e:
                state["alerts"].insert(0, {
                    "time": timestamp,
                    "severity": "ERROR",
                    "message": f"Monitor error: {e}",
                })
        else:
            # Fallback demo data if ids/monitor.py isn't wired yet
            raw_connections = [
                {"src_ip": "192.168.1.10", "dst_ip": "142.250.190.78", "port": 443, "protocol": "TCP", "bytes": 1240},
                {"src_ip": "192.168.1.15", "dst_ip": "10.0.0.5", "port": 22, "protocol": "TCP", "bytes": 98000},
            ]

        processed = []
        for conn in raw_connections:
            status = "Normal"
            score = 0.0

            if detector and hasattr(detector, "detect"):
                try:
                    result = detector.detect(conn)
                    is_anomaly = result.get("anomaly", False) if isinstance(result, dict) else bool(result)
                    score = result.get("score", 0.0) if isinstance(result, dict) else 0.0
                    status = "Anomaly" if is_anomaly else "Normal"
                except Exception:
                    status = "Unknown"
            elif conn.get("bytes", 0) > 50000:
                status = "Anomaly"
                score = 0.92

            entry = {**conn, "status": status, "score": round(float(score), 2), "time": timestamp}
            processed.append(entry)

            state["stats"]["total_scanned"] += 1
            if status == "Anomaly":
                state["stats"]["anomaly_count"] += 1
                state["alerts"].insert(0, {
                    "time": timestamp,
                    "severity": "HIGH",
                    "message": f"Anomaly detected: {conn.get('src_ip')} -> {conn.get('dst_ip')}:{conn.get('port')} (score: {entry['score']})",
                })
            else:
                state["stats"]["normal_count"] += 1

        state["connections"] = processed[:50]
        state["alerts"] = state["alerts"][:30]
        state["stats"]["last_updated"] = timestamp
        time.sleep(3)


# --- Routes ---

@app.route("/")
def index():
    return render_template_string(DASHBOARD_HTML)


@app.route("/api/status", methods=["GET"])
def get_status():
    return jsonify(state)


@app.route("/api/monitor/start", methods=["POST"])
def start_monitoring():
    global monitor_thread
    if not state["monitoring"]:
        stop_event.clear()
        state["monitoring"] = True
        monitor_thread = threading.Thread(target=monitor_loop, daemon=True)
        monitor_thread.start()
    return jsonify({"monitoring": True, "message": "Monitoring started"})


@app.route("/api/monitor/stop", methods=["POST"])
def stop_monitoring():
    state["monitoring"] = False
    stop_event.set()
    return jsonify({"monitoring": False, "message": "Monitoring stopped"})


@app.route("/api/train", methods=["POST"])
def train_model():
    if not os.path.exists("train.py"):
        return jsonify({"success": False, "output": "train.py not found"}), 404
    try:
        result = subprocess.run(
            ["python", "train.py"],
            capture_output=True,
            text=True,
            timeout=120,
        )
        return jsonify({
            "success": result.returncode == 0,
            "output": result.stdout or result.stderr or "Training completed.",
        })
    except Exception as e:
        return jsonify({"success": False, "output": str(e)}), 500


@app.route("/api/predict", methods=["POST"])
def predict():
    data = request.get_json(force=True) or {}
    if predict_activity:
        try:
            prediction = predict_activity(data)
            return jsonify({"success": True, "prediction": prediction})
        except Exception as e:
            return jsonify({"success": False, "error": str(e)}), 500
    return jsonify({
        "success": True,
        "prediction": "Normal" if float(data.get("bytes", 0)) < 50000 else "Anomaly",
        "note": "Using fallback rule (connect predict.predict_activity)",
    })


# --- Embedded Dashboard UI ---

DASHBOARD_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>AI IDS Dashboard</title>
  <style>
    * { box-sizing: border-box; font-family: 'Segoe UI', system-ui, sans-serif; }
    body { margin: 0; background: #0f172a; color: #e2e8f0; padding: 24px; }
    header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 24px; flex-wrap: wrap; gap: 12px; }
    h1 { margin: 0; font-size: 1.5rem; color: #38bdf8; }
    .controls button { padding: 10px 16px; border: none; border-radius: 6px; font-weight: 600; cursor: pointer; margin-left: 8px; }
    .btn-start { background: #22c55e; color: #052e16; }
    .btn-stop { background: #ef4444; color: #fff; }
    .btn-train { background: #3b82f6; color: #fff; }
    .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 16px; margin-bottom: 24px; }
    .card { background: #1e293b; padding: 16px; border-radius: 10px; border: 1px solid #334155; }
    .card h3 { margin: 0 0 8px; font-size: 0.85rem; color: #94a3b8; text-transform: uppercase; }
    .card .value { font-size: 1.8rem; font-weight: 700; }
    .danger { color: #f87171; }
    .ok { color: #4ade80; }
    table { width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 0.9rem; }
    th, td { padding: 10px; text-align: left; border-bottom: 1px solid #334155; }
    th { color: #94a3b8; font-weight: 600; }
    .badge { padding: 3px 8px; border-radius: 12px; font-size: 0.75rem; font-weight: 700; }
    .badge-normal { background: #14532d; color: #4ade80; }
    .badge-anomaly { background: #7f1d1d; color: #fca5a5; }
    .grid-2 { display: grid; grid-template-columns: 1.6fr 1fr; gap: 16px; }
    @media (max-width: 900px) { .grid-2 { grid-template-columns: 1fr; } }
    input { background: #0f172a; border: 1px solid #334155; color: #e2e8f0; padding: 8px; border-radius: 6px; margin-right: 6px; width: 120px; }
    .log { max-height: 260px; overflow-y: auto; font-size: 0.85rem; }
    .alert-item { padding: 8px; border-left: 3px solid #ef4444; background: #0f172a; margin-bottom: 8px; border-radius: 4px; }
  </style>
</head>
<body>
  <header>
    <h1>AI Intrusion Detection Dashboard</h1>
    <div class="controls">
      <button class="btn-start" onclick="controlMonitor('start')">Start Monitor</button>
      <button class="btn-stop" onclick="controlMonitor('stop')">Stop Monitor</button>
      <button class="btn-train" onclick="trainModel()">Train Model</button>
    </div>
  </header>

  <div class="stats">
    <div class="card"><h3>Status</h3><div class="value" id="status">Stopped</div></div>
    <div class="card"><h3>Total Scanned</h3><div class="value" id="total">0</div></div>
    <div class="card"><h3>Normal</h3><div class="value ok" id="normal">0</div></div>
    <div class="card"><h3>Anomalies</h3><div class="value danger" id="anomaly">0</div></div>
  </div>

  <div class="card" style="margin-bottom: 16px;">
    <h3>Manual Activity Prediction</h3>
    <div style="display:flex; flex-wrap:wrap; gap:8px; align-items:center;">
      <input id="p-src" placeholder="Src IP" value="192.168.1.10" />
      <input id="p-dst" placeholder="Dst IP" value="10.0.0.8" />
      <input id="p-port" type="number" placeholder="Port" value="443" />
      <input id="p-bytes" type="number" placeholder="Bytes" value="1500" />
      <button class="btn-train" onclick="runPredict()">Predict</button>
      <span id="predict-result" style="margin-left:10px; font-weight:600;"></span>
    </div>
  </div>

  <div class="grid-2">
    <div class="card">
      <h3>Live Network Connections</h3>
      <table>
        <thead><tr><th>Time</th><th>Source</th><th>Destination</th><th>Port</th><th>Bytes</th><th>Status</th></tr></thead>
        <tbody id="conn-body"><tr><td colspan="6" style="color:#64748b;">Click "Start Monitor" to begin...</td></tr></tbody>
      </table>
    </div>
    <div class="card">
      <h3>Recent Alerts</h3>
      <div class="log" id="alerts-box"><div style="color:#64748b;">No alerts yet.</div></div>
    </div>
  </div>

  <script>
    async function fetchStatus() {
      const res = await fetch('/api/status');
      const data = await res.json();
      document.getElementById('status').textContent = data.monitoring ? 'Running' : 'Stopped';
      document.getElementById('status').className = 'value ' + (data.monitoring ? 'ok' : '');
      document.getElementById('total').textContent = data.stats.total_scanned;
      document.getElementById('normal').textContent = data.stats.normal_count;
      document.getElementById('anomaly').textContent = data.stats.anomaly_count;

      const tbody = document.getElementById('conn-body');
      if (data.connections.length) {
        tbody.innerHTML = data.connections.map(c => `
          <tr>
            <td>${c.time.split(' ')[1]}</td>
            <td>${c.src_ip}</td>
            <td>${c.dst_ip}</td>
            <td>${c.port}</td>
            <td>${c.bytes}</td>
            <td><span class="badge ${c.status === 'Anomaly' ? 'badge-anomaly' : 'badge-normal'}">${c.status}</span></td>
          </tr>`).join('');
      }

      const alertsBox = document.getElementById('alerts-box');
      if (data.alerts.length) {
        alertsBox.innerHTML = data.alerts.map(a => `
          <div class="alert-item"><strong>[${a.time}]</strong> ${a.message}</div>`).join('');
      }
    }

    async function controlMonitor(action) {
      await fetch(`/api/monitor/${action}`, { method: 'POST' });
      fetchStatus();
    }

    async function trainModel() {
      const res = await fetch('/api/train', { method: 'POST' });
      const data = await res.json();
      alert((data.success ? 'Success: ' : 'Error: ') + data.output);
    }

    async function runPredict() {
      const payload = {
        src_ip: document.getElementById('p-src').value,
        dst_ip: document.getElementById('p-dst').value,
        port: Number(document.getElementById('p-port').value),
        bytes: Number(document.getElementById('p-bytes').value),
      };
      const res = await fetch('/api/predict', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      document.getElementById('predict-result').textContent = 'Result: ' + (data.prediction || data.error);
    }

    setInterval(fetchStatus, 2500);
    fetchStatus();
  </script>
</body>
</html>
"""

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
