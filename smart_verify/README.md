# Smart Verify

A polished Flask + PostgreSQL starter application for a professional NIN verification workflow.

## Important

The included `/api/verify` endpoint is **demo-only**. It does not connect to NIMC or any identity provider and must not be treated as a real NIN verification result.

Before live deployment, connect the backend to an officially authorized identity-verification provider and implement the security, privacy, consent, audit, retention and compliance controls required for your use case.

## Stack

- Frontend: HTML+ CSS + embedded JavaScript
- Backend: Python / Flask
- Database: PostgreSQL
- ORM: Flask-SQLAlchemy

## Project structure

```text
smart_verify/
├── app.py
├── requirements.txt
├── .env
├── schema.sql
├── README.md
└── templates/
    └── index.html
```

## Setup

### 1. Create and activate a virtual environment

Windows:

```bash
python -m venv venv
venv\Scripts\activate
```

macOS/Linux:

```bash
python3 -m venv venv
source venv/bin/activate
```

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

### 3. Create PostgreSQL database

Using psql:

```sql
CREATE DATABASE smart_verify;
```

### 4. Configure environment

Copy `.env` and update credentials:

```env
DATABASE_URL=postgresql+psycopg://postgres:YOUR_PASSWORD@localhost:5432/smart_verify
SECRET_KEY=replace-with-a-long-random-secret
FLASK_DEBUG=1
```

### 5. Run the app

```bash
python app.py
```

Open:

```text
http://127.0.0.1:5000
```

## Where to connect the real verification API

Open `app.py` and find:

```python
@app.post("/api/verify")
def verify_nin():
```

Replace the demo-result section with your authorized provider's server-to-server API call.

Do **not** put provider secret keys in the HTML or JavaScript. Keep all credentials in server-side environment variables.

## Recommended production improvements

- CSRF protection
- Rate limiting
- Authentication and role-based access
- Provider request signing / API key management
- Secure audit logs
- HTTPS only
- Encryption at rest where applicable
- Strong retention/deletion policy
- No storage of full NIN unless truly required and legally authorized
- Database migrations with Alembic/Flask-Migrate
- Redis-backed rate limiting/caching if needed
- Background job queue only for workflows that genuinely require it
- Centralized structured logging and monitoring
