
import os
import re
from datetime import datetime, timezone

from flask import Flask, render_template, request, jsonify, session, redirect, url_for
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
database_url = os.getenv(
    "DATABASE_URL",
    "postgresql+psycopg://postgres:postgres@localhost:5432/smart_verify"
)

if database_url.startswith("postgresql://"):
    database_url = database_url.replace(
        "postgresql://",
        "postgresql+psycopg://",
        1
    )
app.config["SQLALCHEMY_DATABASE_URI"] = database_url
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["SECRET_KEY"] = os.getenv("SECRET_KEY")

db = SQLAlchemy(app)



class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(180), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc)
    )

    def set_password(self, password: str):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password: str) -> bool:
        return check_password_hash(self.password_hash, password)


class VerificationRequest(db.Model):
    __tablename__ = "verification_requests"

    id = db.Column(db.Integer, primary_key=True)
    reference = db.Column(db.String(40), unique=True, nullable=False, index=True)
    nin_masked = db.Column(db.String(20), nullable=False)
    verification_type = db.Column(db.String(30), nullable=False, default="basic")
    status = db.Column(db.String(30), nullable=False, default="pending")
    requested_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc)
    )
with app.app_context():
    db.create_all()

    def as_dict(self):
        return {
            "reference": self.reference,
            "nin_masked": self.nin_masked,
            "verification_type": self.verification_type,
            "status": self.status,
            "requested_at": self.requested_at.isoformat()
        }


def mask_nin(nin: str) -> str:
    return f"{nin[:3]}*****{nin[-3:]}"


def valid_nin(nin: str) -> bool:
    return bool(re.fullmatch(r"\d{11}", nin or ""))


def make_reference():
    now = datetime.now(timezone.utc)
    return "SV-" + now.strftime("%Y%m%d%H%M%S%f")[-18:]


@app.get("/")
def home():
    return render_template(
        "index.html",
        is_logged_in=bool(session.get("user_id")),
        user_name=session.get("user_name")
    )


@app.get("/auth")
def auth_page():
    if session.get("user_id"):
        return redirect(url_for("home") + "#verify")
    return render_template("auth.html")


@app.post("/api/signup")
def signup():
    payload = request.get_json(silent=True) or {}

    full_name = str(payload.get("full_name", "")).strip()
    email = str(payload.get("email", "")).strip().lower()
    password = str(payload.get("password", ""))
    confirm_password = str(payload.get("confirm_password", ""))

    if len(full_name) < 2:
        return jsonify({"ok": False, "message": "Please enter your full name."}), 400

    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        return jsonify({"ok": False, "message": "Please enter a valid email address."}), 400

    if len(password) < 8:
        return jsonify({"ok": False, "message": "Password must be at least 8 characters."}), 400

    if password != confirm_password:
        return jsonify({"ok": False, "message": "Passwords do not match."}), 400

    existing = User.query.filter_by(email=email).first()
    if existing:
        return jsonify({
            "ok": False,
            "message": "An account already exists with this email address."
        }), 409

    user = User(full_name=full_name, email=email, password_hash="")
    user.set_password(password)

    try:
        db.session.add(user)
        db.session.commit()
    except Exception:
        db.session.rollback()
        return jsonify({
            "ok": False,
            "message": "Unable to create your account right now. Please try again."
        }), 500

    session["user_id"] = user.id
    session["user_name"] = user.full_name
    session["user_email"] = user.email

    return jsonify({
        "ok": True,
        "message": "Account created successfully.",
        "redirect": "/#verify"
    })


@app.post("/api/login")
def login():
    payload = request.get_json(silent=True) or {}

    email = str(payload.get("email", "")).strip().lower()
    password = str(payload.get("password", ""))

    user = User.query.filter_by(email=email).first()

    if not user or not user.check_password(password):
        return jsonify({
            "ok": False,
            "message": "Incorrect email or password."
        }), 401

    session["user_id"] = user.id
    session["user_name"] = user.full_name
    session["user_email"] = user.email

    return jsonify({
        "ok": True,
        "message": "Login successful.",
        "redirect": "/#verify"
    })


@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))


@app.get("/health")
def health():
    return jsonify({"status": "ok", "service": "Smart Verify"})


@app.post("/api/verify")
def verify_nin():
    if not session.get("user_id"):
        return jsonify({
            "ok": False,
            "message": "Please log in or create an account to continue."
        }), 401
   
    payload = request.get_json(silent=True) or {}

    nin = str(payload.get("nin", "")).strip()
    verification_type = str(payload.get("verification_type", "basic")).strip().lower()
    consent = bool(payload.get("consent", False))

    if not consent:
        return jsonify({
            "ok": False,
            "message": "User consent is required before identity verification."
        }), 400

    if not valid_nin(nin):
        return jsonify({
            "ok": False,
            "message": "NIN must contain exactly 11 digits."
        }), 400

    if verification_type not in {"basic", "advanced"}:
        return jsonify({
            "ok": False,
            "message": "Unsupported verification type."
        }), 400

    reference = make_reference()

    record = VerificationRequest(
        reference=reference,
        nin_masked=mask_nin(nin),
        verification_type=verification_type,
        status="demo_verified"
    )

    try:
        db.session.add(record)
        db.session.commit()
    except Exception:
        db.session.rollback()
        # The demo can still return a result even if the local DB is not yet configured.
        # In production, change this behavior to fail closed and log securely.

    # Demo data only — never treat this as a real NIN match.
    result = {
        "ok": True,
        "demo": True,
        "reference": reference,
        "status": "Verification Complete",
        "message": "Verification request processed successfully.",
        "data": {
            "nin": mask_nin(nin),
            "identity_status": "VERIFIED",
            "verification_type": verification_type.title(),
            "confidence": "Processed",
            "checked_at": datetime.now(timezone.utc).isoformat()
        }
    }

    return jsonify(result)


@app.get("/api/verification/<reference>")
def verification_status(reference):
    record = VerificationRequest.query.filter_by(reference=reference).first()
    if not record:
        return jsonify({"ok": False, "message": "Verification reference not found."}), 404

    return jsonify({"ok": True, "verification": record.as_dict()})


if __name__ == "__main__":
    with app.app_context():
        try:
            db.create_all()
        except Exception:
            pass

    app.run(
        host=os.getenv("HOST", "127.0.0.1"),
        port=int(os.getenv("PORT", "5000")),
        debug=os.getenv("FLASK_DEBUG", "1") == "1"
    )
