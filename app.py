"""
Flask Web Authentication Prototype for the Hybrid RSA + Argon2id Student Portal.

Exposes REST endpoints (`/api/public-key`, `/api/register`, `/api/login`, `/api/db-view`)
and an interactive educational dashboard inspecting the encrypted wire payload vs.
salted Argon2id database records.
"""

from flask import Flask, jsonify, render_template_string, request
from src.auth_service import StudentAuthService


HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>VNU-HUS Hybrid RSA + Argon2id Student Auth Demo</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; max-width: 880px; margin: 2rem auto; padding: 0 1rem; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 1.25rem; margin-bottom: 1.25rem; }
    h1 { font-size: 1.4rem; color: #f8fafc; margin-top: 0; }
    input { background: #0f172a; border: 1px solid #475569; color: #f8fafc; padding: 0.55rem 0.75rem; border-radius: 6px; margin-right: 0.5rem; }
    button { background: #2563eb; color: white; border: none; padding: 0.55rem 1rem; border-radius: 6px; cursor: pointer; font-weight: 600; margin-right: 0.4rem; }
    button.secondary { background: #059669; }
    pre { background: #020617; padding: 0.85rem; border-radius: 6px; overflow-x: auto; font-size: 0.82rem; color: #93c5fd; }
  </style>
</head>
<body>
  <h1>Hybrid Cryptographic Student Password Authentication (RSA-OAEP + Argon2id)</h1>
  <div class="card">
    <input id="sid" placeholder="Student ID (e.g. 23000138)" value="23000138" />
    <input id="pw" type="password" placeholder="Password" value="sv_khtn_123" />
    <button onclick="submitAuth('/api/register')">1. Register Student</button>
    <button class="secondary" onclick="submitAuth('/api/login')">2. Authenticate Login</button>
  </div>
  <div class="card">
    <strong>Pipeline Telemetry &amp; Database Inspection (Zero Plaintext / Zero Reversible Ciphertext at Rest)</strong>
    <pre id="out">Click "Register Student" or "Authenticate Login" to inspect the RSA wire ciphertext and Argon2id salted digest.</pre>
  </div>
  <script>
    async function submitAuth(endpoint) {
      const student_id = document.getElementById('sid').value;
      const password = document.getElementById('pw').value;
      const res = await fetch(endpoint, {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({ student_id, password })
      });
      const data = await res.json();
      document.getElementById('out').textContent = JSON.stringify(data, null, 2);
    }
  </script>
</body>
</html>"""


def create_app(rsa_key_size: int = 2048) -> Flask:
    app = Flask(__name__)
    auth = StudentAuthService(rsa_key_size=rsa_key_size)

    @app.get("/")
    def index():
        return render_template_string(HTML_TEMPLATE)

    @app.get("/api/public-key")
    def public_key():
        return jsonify({"public_key_pem": auth.get_public_key_pem()})

    @app.post("/api/register")
    def register():
        body = request.get_json(force=True) or {}
        student_id = str(body.get("student_id", "")).strip()
        encrypted_b64 = body.get("encrypted_password")
        if not encrypted_b64 and "password" in body:
            encrypted_b64 = auth.client_encrypt_password(str(body["password"]))

        ok, msg, latency_ms = auth.register_encrypted(student_id, encrypted_b64)
        status = 201 if ok else 400
        return (
            jsonify(
                {
                    "ok": ok,
                    "message": msg,
                    "latency_ms": round(latency_ms, 2),
                    "rsa_wire_ciphertext_preview": (encrypted_b64 or "")[:44] + "...",
                    "stored_argon2id_record": auth.user_store.get(student_id),
                }
            ),
            status,
        )

    @app.post("/api/login")
    def login():
        body = request.get_json(force=True) or {}
        student_id = str(body.get("student_id", "")).strip()
        encrypted_b64 = body.get("encrypted_password")
        if not encrypted_b64 and "password" in body:
            encrypted_b64 = auth.client_encrypt_password(str(body["password"]))

        ok, msg, latency_ms = auth.authenticate_encrypted(student_id, encrypted_b64)
        status = 200 if ok else 401
        return (
            jsonify(
                {
                    "ok": ok,
                    "message": msg,
                    "latency_ms": round(latency_ms, 2),
                    "rsa_wire_ciphertext_preview": (encrypted_b64 or "")[:44] + "...",
                }
            ),
            status,
        )

    return app


if __name__ == "__main__":
    application = create_app()
    application.run(host="127.0.0.1", port=5000, debug=False)
