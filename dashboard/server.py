# dashboard/server.py — Flask + SocketIO Real-Time Dashboard

import time
import threading
from flask import Flask, render_template, jsonify
from flask_socketio import SocketIO
import config

app = Flask(__name__)
app.config["SECRET_KEY"] = "netguard-ids-secret"
socketio = SocketIO(app, cors_allowed_origins="*", async_mode="threading")

# These are injected by main.py after setup
_engine = None
_alert_mgr = None


def inject(engine, alert_mgr):
    global _engine, _alert_mgr
    _engine = engine
    _alert_mgr = alert_mgr


# ── SocketIO alert push (registered as callback) ────

def push_alert(alert: dict):
    """Push alert to all connected dashboard clients."""
    socketio.emit("new_alert", alert)


# ── Background stats broadcaster ────────────────────

def _stats_broadcaster():
    while True:
        if _engine and _alert_mgr:
            socketio.emit("stats_update", {
                "packets": _engine.packets_processed(),
                "total_alerts": _alert_mgr.total(),
                "counters": _alert_mgr.counters(),
                "active_ips": _engine.active_ips(),   # now list[dict]
                "uptime": int(time.time()),
            })
        time.sleep(2)


threading.Thread(target=_stats_broadcaster, daemon=True).start()


# ── HTTP Routes ──────────────────────────────────────

@app.route("/")
def index():
    return render_template("dashboard.html")


@app.route("/api/alerts")
def api_alerts():
    if not _alert_mgr:
        return jsonify([])
    return jsonify(_alert_mgr.recent(100))


@app.route("/api/stats")
def api_stats():
    if not _engine:
        return jsonify({})
    return jsonify({
        "packets": _engine.packets_processed(),
        "total_alerts": _alert_mgr.total(),
        "counters": _alert_mgr.counters(),
        "active_ips": _engine.active_ips(),
    })


# ── SocketIO events ──────────────────────────────────

@socketio.on("connect")
def on_connect():
    if _alert_mgr:
        # Send last 50 alerts on connect
        for alert in reversed(_alert_mgr.recent(50)):
            socketio.emit("new_alert", alert)


def run(host=None, port=None):
    socketio.run(
        app,
        host=host or config.DASHBOARD_HOST,
        port=port or config.DASHBOARD_PORT,
        use_reloader=False,
        log_output=False,
    )
