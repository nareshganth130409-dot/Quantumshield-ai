# QuantumShield AI

A post-quantum security assistant. It checks which cryptography in a system breaks against quantum computers, explains the risk in plain language, and demonstrates a hybrid post-quantum encrypted message (X25519 + ML-KEM-768 + AES-256-GCM).

Built from three workshops:

| Workshop | Where it shows up |
|---|---|
| Quantum Cyber Security (VIT, 16 Oct 2026) | `pqc.py` (hybrid ML-KEM key exchange), `core.py` risk scanner and `knowledge.json` |
| Build Your Own AI Assistant (SRiSHTi 2K26) | `core.py` assistant: Claude API with a security system prompt, offline knowledge-base fallback |
| UI/UX Design with Figma and AI (SRiSHTi 2K26) | `static/index.html` interface, designed from the Figma guide below |

## Features
1. **Risk checker:** rates 13 algorithms as Safe, Weak or Vulnerable, gives a 0 to 100 readiness score and a migration checklist.
2. **AI assistant:** answers PQC questions and detects algorithms in free text ("my site uses RSA and AES-128").
3. **Secure chat demo:** real hybrid key exchange on the server, with a tamper test that shows AES-GCM rejecting a modified message.
4. **Report:** copyable security report with findings and checklist.
5. **Learn and quiz:** short explainers and a five-question quiz.

## Run it

Requires Python 3.10 or newer.

```bash
python -m venv venv
venv\Scripts\activate            # Windows      (macOS/Linux: source venv/bin/activate)
pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5000.

**Enable the Claude assistant (optional).** Get an API key from the Anthropic Console, then set it before starting:

```bash
set ANTHROPIC_API_KEY=your-key      # Windows CMD   (macOS/Linux: export ANTHROPIC_API_KEY=your-key)
python app.py
```

The note under "Ask the assistant" shows whether an answer came from Claude or the knowledge base. If the key is missing or the API call fails, the assistant falls back to the knowledge base automatically.

**Run the tests:** `python -m unittest discover -s tests -v`

## Project structure

```
app.py             Flask routes and static file serving
pqc.py             Hybrid key exchange: ML-KEM-768 + X25519 -> HKDF -> AES-256-GCM
core.py            Risk scoring, report generator, assistant (LLM + knowledge base)
knowledge.json     Algorithm ratings and Q&A knowledge base
static/index.html  Frontend (works standalone too, using browser-side fallbacks)
tests/test_app.py  10 automated tests
```

## API

| Endpoint | Body | Returns |
|---|---|---|
| `GET /api/health` | none | active KEM, whether it is real, whether the LLM is enabled |
| `POST /api/scan` | `{"algorithms": ["rsa", "aes128"]}` | score, grade, findings, checklist |
| `POST /api/report` | `{"algorithms": [...]}` | report text |
| `POST /api/chat` | `{"message": "...", "history": [...]}` | reply, detected algorithm ids, source |
| `POST /api/secure-message` | `{"message": "..."}` | encryption steps, decrypt result, tamper result |

Algorithm ids: `rsa ecc dh aes128 aes256 3des sha1 md5 sha256 sha3 kyber dili sph`.

## How the hybrid encryption works
1. Bob has an X25519 key pair and an ML-KEM-768 key pair and publishes both public keys.
2. Alice runs X25519 with Bob's classical key, and ML-KEM encapsulation with his post-quantum key.
3. Both secrets go into HKDF-SHA-256, producing one AES-256-GCM key. The key stays safe if either algorithm holds.
4. Alice encrypts the message. Bob derives the same key and decrypts. Any change to the ciphertext fails authentication.

The ML-KEM library is picked automatically: `cryptography` (built in), then `kyber-py`, then `liboqs`. If none is available the app uses a simulation and says so on screen and in `/api/health`.

## Put it online (free hosting on Render)
1. Create a GitHub repository and upload everything in this folder. Do not upload your `.env` file or API key (`.gitignore` already excludes them).
2. On render.com, choose New, then Web Service, and connect the repository.
3. Settings: Runtime `Python 3`, Build command `pip install -r requirements.txt`, Start command `gunicorn app:app --bind 0.0.0.0:$PORT`.
4. Under Environment, add `PYTHON_VERSION` = `3.12.3`. To enable the Claude assistant, also add `ANTHROPIC_API_KEY` with your key.
5. Deploy. Render gives you a public `https://your-app.onrender.com` link. The free plan sleeps after inactivity, so the first load can take about a minute.

Other hosts work the same way: this folder includes a `Procfile` for Railway and similar services.

## Figma guide (UI/UX workshop)
Recreate the app in Figma, then link frames into a clickable prototype.
- **Frames (1440 and 390 wide):** Risk checker, Assistant, Secure chat demo, Report, Learn and quiz.
- **Colors:** background `#EEF3F7`, ink `#12243A`, accent `#3B4CCA`, vulnerable `#C42B1C`, weak `#B26A00`, safe `#16793F`. Make a dark variant with the Figma variables feature.
- **Type:** Bricolage Grotesque (400, 600, 800).
- **Components:** algorithm tile (default, selected), status badge (3 variants), chat bubble (2 variants), score gauge, tab bar.
- **Prototype flow:** tap tiles to select, then the score gauge updates. Tab bar links all five frames. Use Figma AI to generate first-draft layouts and refine them by hand.

## Demo script (5 minutes)
1. Load the sample setup in the Risk checker: score drops to Critical.
2. Ask the assistant "My site uses RSA, ECC and AES-128" and "What is harvest now, decrypt later?".
3. Secure chat: encrypt a message, show both secrets, then press "Tamper" to show rejection.
4. Open Report and copy it.

## Limitations
- This is an educational prototype. Do not use the demo as a production messaging system: it has no authentication, user accounts or key storage.
- The risk ratings are a simplified model for teaching.
- Add rate limiting and HTTPS (for example behind a reverse proxy) before deploying publicly.

## Future work
Signature demo with ML-DSA, scanning a real domain's TLS certificate, exporting the report as PDF, and user accounts.
