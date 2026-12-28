"""QuantumShield AI: Flask backend + static frontend.  Run:  python app.py"""
import os

from flask import Flask, jsonify, request, send_from_directory

import core
import pqc

app = Flask(__name__, static_folder="static", static_url_path="")
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024


def body():
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


def text_field(name, limit):
    v = body().get(name)
    return v.strip()[:limit] if isinstance(v, str) and v.strip() else None


@app.get("/")
def index():
    return send_from_directory(app.static_folder, "index.html")


@app.get("/api/health")
def health():
    return jsonify(status="ok", kem=pqc.KEM.name, kem_real=pqc.KEM.real, llm=bool(os.environ.get("ANTHROPIC_API_KEY")))


@app.post("/api/scan")
def scan():
    return jsonify(core.scan(body().get("algorithms")))


@app.post("/api/report")
def report():
    return jsonify(report=core.report_text(body().get("algorithms")))


@app.post("/api/chat")
def chat():
    msg = text_field("message", 1000)
    if not msg:
        return jsonify(error="message is required"), 400
    return jsonify(core.chat(msg, body().get("history")))


@app.post("/api/secure-message")
def secure_message():
    msg = text_field("message", 1000)
    if not msg:
        return jsonify(error="message is required"), 400
    return jsonify(pqc.hybrid_demo(msg))


if __name__ == "__main__":
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", 5000)))
