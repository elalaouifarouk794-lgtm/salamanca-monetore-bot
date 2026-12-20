# SALAMANCA CITA MONITOR AI

Editorial luxury web dashboard (Hermès-inspired warm paper, ink typography, and signature orange accents) for **assisted monitoring** of the official Spanish immigration fingerprint appointment portal (**POLICIA – TOMA DE HUELLAS**, Province: **Salamanca**).

Official portal: `https://sede.administracionespublicas.gob.es/icpplus/index.html`

## Safety & Compliance
- No CAPTCHA, queue, or rate-limit bypasses.
- No automated booking submission; manual review and explicit approval required.
- Raw NIE is never persisted; only a masked value is stored.
- Demo checks are explicitly labeled `[DEMO]` and excluded from real availability alerts.

## Quick Start
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
gunicorn app:app --bind 127.0.0.1:10000 --workers 1 --threads 4
```
