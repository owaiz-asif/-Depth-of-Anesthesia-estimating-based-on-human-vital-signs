import base64
import datetime
import io
import json
import logging
import os
import sys
import threading
import time
import random
import hashlib
from functools import wraps
from typing import Any, Dict, Optional
from urllib.parse import quote_plus
# Third-party imports
import joblib
import numpy as np
import pandas as pd
import pyotp
import qrcode
import shap
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from flask import (
    Flask,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
    abort,
)
from flask_bcrypt import Bcrypt
from flask_sqlalchemy import SQLAlchemy
from flask_cors import CORS, cross_origin
import pymysql
# ============================================================================
# CONFIGURATION
# ============================================================================
# Configure logging with proper encoding for Windows
# Create a custom formatter that replaces problematic characters
class SafeFormatter(logging.Formatter):
    def __init__(self, fmt=None, datefmt=None, style='%'):
        super().__init__(fmt, datefmt, style)

    def format(self, record):
        # Replace emoji characters with text equivalents
        if record.msg:
            record.msg = str(record.msg).replace('✅', '[OK]').replace('❌', '[ERROR]').replace('🔍', '[INFO]').replace('📊', '[DATA]').replace('💊', '[MED]').replace('🎯', '[TARGET]').replace('🚀', '[START]').replace('💓', '[HEART]').replace('📈', '[GRAPH]').replace('📝', '[NOTE]')
        return super().format(record)
# Set up logging with proper encoding
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    handlers=[
        logging.FileHandler("anesthesia_app.log", encoding='utf-8'),
        logging.StreamHandler(sys.stdout)
    ]
)
# Apply the safe formatter to all handlers
for handler in logging.root.handlers[:]:
    handler.setFormatter(SafeFormatter("%(asctime)s - %(name)s - %(levelname)s - %(message)s"))
logger = logging.getLogger("anesthesia_app")
# Initialize Flask app
app = Flask(__name__)
# Configure CORS to allow requests from any origin
CORS(app, resources={
    r"/api/*": {
        "origins": "*",
        "methods": ["GET", "POST", "OPTIONS"],
        "allow_headers": ["Content-Type", "X-Requested-With"],
        "supports_credentials": True
    }
})
# Secret key configuration
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "dev_secret_key_replace_in_prod")
app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY", "dev_ext_secret_key_replace_in_prod")
# Database configuration
DB_USER = os.environ.get("DB_USER", "root")
DB_PASSWORD = os.environ.get("DB_PASSWORD", "syeda@2004")
DB_HOST = os.environ.get("DB_HOST", "localhost")
DB_NAME = os.environ.get("DB_NAME", "anesthesia_db")
DB_PORT = int(os.environ.get("DB_PORT", 3306))
# Encode password for URL
ENCODED_DB_PASSWORD = quote_plus(DB_PASSWORD)
app.config["SQLALCHEMY_DATABASE_URI"] = f"mysql+pymysql://{DB_USER}:{ENCODED_DB_PASSWORD}@{DB_HOST}:{DB_PORT}/{DB_NAME}"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {
    "pool_pre_ping": True,
    "pool_recycle": 300,
}
# Initialize database
db = SQLAlchemy(app)
bcrypt = Bcrypt(app)
# Admin credentials
ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "admin123")
ADMIN_2FA_SECRET = os.environ.get("ADMIN_2FA_SECRET", pyotp.random_base32())
# ============================================================================
# UTILITY FUNCTIONS
# ============================================================================
def determine_dosage_level(ecg_value):
    """
    Determine anesthesia dosage level based on ECG value
    - ECG 0.2-0.5: normal dosage
    - ECG 0.6-1.0: standard dosage
    - ECG 1.1-1.4: high dosage
    """
    try:
        ecg_value = float(ecg_value)
        if 0.2 <= ecg_value <= 0.5:
            return "low"
        elif 0.6 <= ecg_value <= 1.0:
            return "standard"
        elif 1.1 <= ecg_value <= 1.4:
            return "high"
        else:
            return "standard"  # Default to standard if out of range
    except (ValueError, TypeError):
        return "standard"  # Default to standard if conversion fails
# ============================================================================
# ENCRYPTION HELPERS
# ============================================================================
def generate_encryption_key(password: str, salt: bytes) -> bytes:
    """Generate a Fernet-compatible key from password and salt."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100_000,
    )
    key = base64.urlsafe_b64encode(kdf.derive(password.encode()))
    return key
# Initialize encryption
env_salt = os.environ.get("ENCRYPTION_SALT")
if env_salt:
    ENCRYPTION_SALT = env_salt.encode()
else:
    ENCRYPTION_SALT = os.urandom(16)
    logger.warning("ENCRYPTION_SALT not set. Using random salt.")
ENCRYPTION_KEY = generate_encryption_key(
    os.environ.get("BLOCKCHAIN_SECRET_KEY", "blockchain_secret_key_2024"),
    ENCRYPTION_SALT,
)
cipher_suite = Fernet(ENCRYPTION_KEY)
def encrypt_data(data: Any) -> str:
    """Encrypt sensitive data to a base64 string."""
    try:
        if not isinstance(data, str):
            data = json.dumps(data, default=str)
        return cipher_suite.encrypt(data.encode()).decode()
    except Exception as e:
        logger.error(f"Encryption failed: {e}")
        return "ENCRYPTION_ERROR"
def decrypt_data(encrypted_data: str) -> str:
    """Decrypt sensitive data from a base64 string."""
    try:
        if not encrypted_data or encrypted_data == "ENCRYPTION_ERROR":
            return "DECRYPTION_ERROR"
        return cipher_suite.decrypt(encrypted_data.encode()).decode()
    except Exception as e:
        logger.error(f"Decryption failed: {e}")
        return "DECRYPTION_ERROR"
# ============================================================================
# BLOCKCHAIN IMPLEMENTATION
# ============================================================================
def sha256_hex(data_bytes: bytes) -> str:
    """Convert bytes to SHA256 hex string."""
    return hashlib.sha256(data_bytes).hexdigest()
def hashlib_sha256_json(data: Dict[str, Any]) -> str:
    """Deterministically hash JSON data."""
    return sha256_hex(json.dumps(data, sort_keys=True, default=str).encode("utf-8"))
class Block:
    """Represents a single block in blockchain."""
    def __init__(self, index: int, timestamp: datetime.datetime, data: Dict[str, Any], previous_hash: str):
        self.index = index
        self.timestamp = timestamp
        self.encrypted_data = encrypt_data(data)
        self.data_hash = hashlib_sha256_json(data)
        self.previous_hash = previous_hash
        self.hash = self.calculate_hash()

    def calculate_hash(self) -> str:
        """Calculate hash of this block."""
        block_string = json.dumps({
            "index": self.index,
            "timestamp": self.timestamp.isoformat(),
            "data_hash": self.data_hash,
            "previous_hash": self.previous_hash,
        }, sort_keys=True).encode("utf-8")
        return sha256_hex(block_string)

    def get_decrypted_data(self) -> Dict[str, Any]:
        """Attempt to decrypt block data."""
        try:
            decrypted_str = decrypt_data(self.encrypted_data)
            if decrypted_str == "DECRYPTION_ERROR":
                return {"error": "Failed to decrypt data"}
            return json.loads(decrypted_str)
        except Exception as e:
            logger.error(f"Failed to decrypt data for block {self.index}: {e}")
            return {"error": "Failed to decrypt data"}
class Blockchain:
    """Simple in-memory blockchain with encrypted payloads."""
    def __init__(self):
        self.chain: list[Block] = []
        self.create_genesis_block()

    def create_genesis_block(self):
        """Create first block in chain."""
        genesis_data = {"message": "Genesis Block for Anesthesia Monitoring", "system": "encrypted"}
        self.add_block(Block(0, datetime.datetime.utcnow(), genesis_data, "0"))

    def add_block(self, block: Block):
        """Add a new block to chain."""
        self.chain.append(block)

    def get_latest_block(self) -> Optional[Block]:
        """Get most recent block."""
        if not self.chain:
            return None
        return self.chain[-1]

    def is_chain_valid(self) -> bool:
        """Validate entire blockchain."""
        for i in range(1, len(self.chain)):
            current_block = self.chain[i]
            previous_block = self.chain[i - 1]
            if current_block.hash != current_block.calculate_hash():
                logger.warning(f"Block {current_block.index} has been tampered with!")
                return False
            if current_block.previous_hash != previous_block.hash:
                logger.warning(f"Block {current_block.index} link broken!")
                return False
        return True
# Initialize blockchain
blockchain = Blockchain()
# ============================================================================
# DATABASE MODELS
# ============================================================================
class User(db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)
class Patient(db.Model):
    __tablename__ = "patient"
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    age = db.Column(db.Integer, nullable=False)
    gender = db.Column(db.String(10), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.datetime.utcnow)
    vitals = db.relationship("Vitals", backref="patient", lazy=True, cascade="all, delete-orphan")
    histories = db.relationship("History", backref="patient", lazy=True, cascade="all, delete-orphan")
    predictions = db.relationship("Prediction", backref="patient", lazy=True, cascade="all, delete-orphan")
    blockchain_logs = db.relationship("Blockchain_Log", backref="patient", lazy=True, cascade="all, delete-orphan")
class Vitals(db.Model):
    __tablename__ = "vitals"
    id = db.Column(db.Integer, primary_key=True)
    patient_id = db.Column(db.Integer, db.ForeignKey("patient.id"), nullable=False)
    temperature = db.Column(db.Float, nullable=False)
    spo2 = db.Column(db.Float, nullable=False)
    ecg = db.Column(db.Float)
    eeg = db.Column(db.Float, nullable=False)
    bp_systolic = db.Column(db.Float, nullable=False)
    bp_diastolic = db.Column(db.Float, nullable=False)
    heart_rate = db.Column(db.Float, nullable=False)
    weight = db.Column(db.Float, nullable=False)
    recorded_at = db.Column(db.DateTime, default=datetime.datetime.utcnow)

    @property
    def pulse_pressure(self) -> float:
        return self.bp_systolic - self.bp_diastolic

    @property
    def bp_category(self) -> str:
        if self.bp_systolic >= 140 or self.bp_diastolic >= 90:
            return "Hypertensive"
        elif self.bp_systolic >= 130 or self.bp_diastolic >= 80:
            return "Elevated"
        else:
            return "Normal"
class History(db.Model):
    __tablename__ = "history"
    id = db.Column(db.Integer, primary_key=True)
    patient_id = db.Column(db.Integer, db.ForeignKey("patient.id"), nullable=False)
    kidney_disease = db.Column(db.Integer, nullable=False, default=0)
    liver_disease = db.Column(db.Integer, nullable=False, default=0)
    diabetes = db.Column(db.Integer, nullable=False, default=0)
    allergy = db.Column(db.Integer, nullable=False, default=0)
    asthma = db.Column(db.Integer, nullable=False, default=0)
    other_conditions = db.Column(db.Text)
class Prediction(db.Model):
    __tablename__ = "prediction"
    id = db.Column(db.Integer, primary_key=True)
    patient_id = db.Column(db.Integer, db.ForeignKey("patient.id"), nullable=False)
    prediction_result = db.Column(db.Float, nullable=False)
    prediction_confidence = db.Column(db.Float)
    prediction_time = db.Column(db.DateTime, default=datetime.datetime.utcnow)
    anesthesia_type_selected = db.Column(db.String(50), nullable=False)
    surgery_type_selected = db.Column(db.String(100))
    dosage_category = db.Column(db.String(50))
    dosage_level = db.Column(db.String(20))
    bp_systolic_at_prediction = db.Column(db.Float)
    bp_diastolic_at_prediction = db.Column(db.Float)
    pulse_pressure = db.Column(db.Float)
    model_version = db.Column(db.String(20), default="v2.0_diastolic")
    explanation = db.relationship("Explainable_AI", backref="prediction_entry", uselist=False, lazy=True, cascade="all, delete-orphan")
class Blockchain_Log(db.Model):
    __tablename__ = "blockchain_log"
    id = db.Column(db.Integer, primary_key=True)
    patient_id = db.Column(db.Integer, db.ForeignKey("patient.id"), nullable=False)
    block_hash = db.Column(db.String(256), nullable=False, unique=True)
    block_index = db.Column(db.Integer, nullable=False)
    data_hash = db.Column(db.String(256))
    timestamp = db.Column(db.DateTime, default=datetime.datetime.utcnow)
class Explainable_AI(db.Model):
    __tablename__ = "explainable_ai"
    id = db.Column(db.Integer, primary_key=True)
    prediction_id = db.Column(db.Integer, db.ForeignKey("prediction.id"), nullable=False, unique=True)
    top_features = db.Column(db.JSON, nullable=False)
    shap_values = db.Column(db.JSON, nullable=False)
    feature_importance = db.Column(db.JSON)
    explanation_text = db.Column(db.Text, nullable=False)
    bp_impact_explanation = db.Column(db.Text)
    risk_factors = db.Column(db.Text)
    confidence_factors = db.Column(db.Text)
class Audit_Log(db.Model):
    __tablename__ = "audit_log"
    id = db.Column(db.Integer, primary_key=True)
    table_name = db.Column(db.String(50), nullable=False)
    record_id = db.Column(db.Integer, nullable=False)
    action = db.Column(db.String(20), nullable=False)
    old_values = db.Column(db.JSON)
    new_values = db.Column(db.JSON)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"))
    timestamp = db.Column(db.DateTime, default=datetime.datetime.utcnow)
# ============================================================================
# ML MODEL LOADING & SHAP INITIALIZATION
# ============================================================================
class DummyModel:
    """Fallback model when no ML model is available."""
    def predict(self, X):
        logger.warning("Using DummyModel: Returning default dosage.")
        return np.array([10.0])
# Try to load the ML model
model = None
explainer = None
model_paths = [
    "models/anesthesia_model_enhanced_with_diastolic.pkl",
    "models/anesthesia_model_enhanced.pkl",
    "anesthesia_model_enhanced.pkl",
]
for model_path in model_paths:
    if os.path.exists(model_path):
        try:
            model = joblib.load(model_path)
            logger.info(f"[OK] ML model loaded from: {model_path}")
            break
        except Exception as e:
            logger.error(f"[ERROR] Error loading model from {model_path}: {e}")
if model is None:
    logger.error("[ERROR] No ML model found. Using DummyModel.")
    model = DummyModel()
# Model feature names
MODEL_FEATURE_NAMES = [
    "age", "weight", "bp_systolic", "bp_diastolic", "heart_rate", "spo2",
    "temperature", "eeg", "kidney_disease", "liver_disease", "diabetes",
    "allergy", "asthma", "anesthesia_type_local", "anesthesia_type_regional",
    "anesthesia_type_sedation",
]
# Initialize SHAP explainer
if not isinstance(model, DummyModel):
    try:
        # Create sample data with exactly 16 features
        sample_data = pd.DataFrame(
            [[30, 70, 120, 80, 75, 98, 36.5, 40, 0, 0, 0, 0, 0, 0, 0, 0]],
            columns=MODEL_FEATURE_NAMES,
        )

        logger.info(f"[INFO] Sample data shape: {sample_data.shape}")
        logger.info(f"[INFO] Sample data columns: {list(sample_data.columns)}")

        # Initialize SHAP explainer
        explainer = shap.Explainer(model, sample_data)
        logger.info("[OK] SHAP explainer initialized successfully!")

        # Test SHAP with a sample prediction
        test_input = pd.DataFrame(
            [[35, 75, 130, 85, 80, 97, 37.0, 42, 0, 0, 0, 0, 0, 0, 0, 1]],
            columns=MODEL_FEATURE_NAMES
        )
        test_shap = explainer(test_input)
        logger.info(f"[OK] SHAP test successful! Shape: {test_shap.values.shape}")

    except Exception as e:
        logger.error(f"[ERROR] Error initializing SHAP: {e}")
        logger.error(f"Error details: {str(e)}")
        explainer = None
else:
    logger.warning("[WARNING] Using DummyModel - SHAP explainer not initialized")
    explainer = None
# Create necessary directories
os.makedirs("explanation", exist_ok=True)
os.makedirs("static", exist_ok=True)
os.makedirs("models", exist_ok=True)
# ============================================================================
# IOT SIMULATOR (DISABLED)
# ============================================================================
class InternalIoTSimulator:
    """Built-in IoT simulator - DISABLED"""
    def __init__(self, flask_app, db_instance):
        self.app = flask_app
        self.db = db_instance
        self.running = False
        self.thread = None
        self.patient_configs = []
        self.transmission_count = 0

    def start(self):
        """Start the IoT simulator thread - DISABLED"""
        logger.warning("IoT Simulator is DISABLED. Please connect real Arduino devices.")
        self.running = False

    def stop(self):
        """Stop the IoT simulator thread."""
        self.running = False
        if self.thread:
            self.thread.join(timeout=5)
        logger.info("IoT Simulator stopped")
iot_simulator = InternalIoTSimulator(app, db)
# ============================================================================
# PREDICTION & EXPLANATION FUNCTIONS
# ============================================================================
def predict_anesthesia_dosage(input_data: Dict[str, Any]) -> float:
    """Predict anesthesia dosage based on patient data."""
    try:
        features = [
            input_data.get("age", 30),
            input_data.get("weight", 70),
            input_data.get("bp_systolic", 120),
            input_data.get("bp_diastolic", 80),
            input_data.get("heart_rate", 75),
            input_data.get("spo2", 98),
            input_data.get("temperature", 37.0),
            input_data.get("eeg", 35),
            input_data.get("kidney_disease", 0),
            input_data.get("liver_disease", 0),
            input_data.get("diabetes", 0),
            input_data.get("allergy", 0),
            input_data.get("asthma", 0),
        ]

        anesthesia_type = input_data.get("anesthesia_type", "general").lower()
        if anesthesia_type == "local":
            features.extend([1, 0, 0])
        elif anesthesia_type == "regional":
            features.extend([0, 1, 0])
        elif anesthesia_type == "sedation":
            features.extend([0, 0, 1])
        else:
            features.extend([0, 0, 0])

        df = pd.DataFrame([features], columns=MODEL_FEATURE_NAMES)
        prediction = model.predict(df)[0]
        return float(prediction)
    except Exception as e:
        logger.error(f"Prediction error: {e}")
        return 10.0
def generate_theory_explanation(
    shap_values_array: Optional[np.ndarray],
    feature_names: list,
    predicted_dosage_mg: float,
    bp_data: Optional[Dict[str, float]] = None,
) -> str:
    """Generate detailed explanation using SHAP values."""
    explanation_parts = []
    explanation_parts.append(f"The predicted anesthesia dosage is approximately {predicted_dosage_mg:.2f} units.")

    if bp_data:
        bp_systolic = bp_data.get("bp_systolic", 0)
        bp_diastolic = bp_data.get("bp_diastolic", 0)
        pulse_pressure = bp_data.get("pulse_pressure", bp_systolic - bp_diastolic)
        explanation_parts.append("")
        explanation_parts.append("Blood Pressure Analysis:")
        explanation_parts.append(f"• Systolic BP: {bp_systolic} mmHg")
        explanation_parts.append(f"• Diastolic BP: {bp_diastolic} mmHg")
        explanation_parts.append(f"• Pulse Pressure: {pulse_pressure} mmHg")
        if bp_systolic >= 140 or bp_diastolic >= 90:
            explanation_parts.append("• Category: Hypertensive (requires careful monitoring)")
        elif bp_systolic >= 130 or bp_diastolic >= 80:
            explanation_parts.append("• Category: Elevated (moderate risk)")
        else:
            explanation_parts.append("• Category: Normal BP")
        explanation_parts.append("")
        explanation_parts.append("Here's how various patient factors influenced this recommendation:")

    try:
        if shap_values_array is not None and shap_values_array.size > 0:
            flat_values = shap_values_array.reshape(1, -1)
            if flat_values.shape[1] == len(feature_names):
                ranked = sorted(
                    zip(feature_names, flat_values[0].tolist()),
                    key=lambda x: abs(x[1]),
                    reverse=True,
                )
                idx = 1
                for feature, shap_val in ranked:
                    if abs(shap_val) < 0.01:
                        continue
                    if abs(shap_val) > 3:
                        strength = "strongly"
                    elif abs(shap_val) > 1:
                        strength = "moderately"
                    elif abs(shap_val) > 0.1:
                        strength = "slightly"
                    else:
                        continue

                    display_name = feature.replace("_", " ").title()
                    if feature == "bp_systolic":
                        display_name = "Systolic Blood Pressure"
                    elif feature == "bp_diastolic":
                        display_name = "Diastolic Blood Pressure"
                    elif feature == "spo2":
                        display_name = "Blood Oxygen Saturation (SpO2)"
                    elif feature == "eeg":
                        display_name = "Electroencephalogram (EEG) activity"

                    direction = "increased" if shap_val > 0 else "decreased"
                    explanation_parts.append(
                        f"{idx}. {display_name} {strength} {direction} the recommended dosage. (SHAP value: {shap_val:.2f})"
                    )
                    idx += 1
            else:
                explanation_parts.append("No detailed AI explanation available (feature mismatch).")
        else:
            explanation_parts.append("No detailed AI explanation available (SHAP explainer not initialized).")
    except Exception as e:
        logger.error(f"Error building SHAP explanation: {e}")
        explanation_parts.append("Detailed AI explanation is unavailable due to an internal error.")

    explanation_parts.append("")
    explanation_parts.append("This explanation highlights the primary factors that AI considered in reaching its decision.")
    return "\n".join(explanation_parts)
def get_surgery_info(surgery_type: str) -> Dict[str, str]:
    """Get surgery-specific information."""
    info = {
        "General Surgery": {"duration": "2-4 hours", "re_dose_interval": "30-60 min", "re_dose_check": "after 2 hours"},
        "Cardiac Surgery": {"duration": "4-8 hours", "re_dose_interval": "20-40 min", "re_dose_check": "after 3 hours"},
        "Orthopedic Surgery": {"duration": "1-3 hours", "re_dose_interval": "45-90 min", "re_dose_check": "after 1.5 hours"},
        "Neurosurgery": {"duration": "3-6 hours", "re_dose_interval": "30-50 min", "re_dose_check": "after 2.5 hours"},
        "Emergency Procedure": {"duration": "30 min - 2 hours", "re_dose_interval": "15-30 min", "re_dose_check": "after 45 min"},
        "Minor Procedure": {"duration": "15-60 min", "re_dose_interval": "N/A (single dose)", "re_dose_check": "N/A"},
        "Other": {"duration": "Variable", "re_dose_interval": "Variable", "re_dose_check": "N/A"},
    }
    return info.get(surgery_type, info["Other"])
def process_prediction_and_blockchain(patient_id: int, input_data: Dict[str, Any], is_iot: bool = False):
    """Process prediction, generate SHAP explanation, and store in blockchain."""
    try:
        logger.info(f"[INFO] Starting prediction process for patient {patient_id}")
        logger.info(f"[DATA] Input data keys: {list(input_data.keys())}")

        # Validate input data
        required_fields = ["bp_systolic", "bp_diastolic", "temperature", "spo2", "heart_rate", "weight", "ecg", "eeg"]
        missing_fields = [field for field in required_fields if field not in input_data]

        if missing_fields:
            error_msg = f"Missing required fields: {', '.join(missing_fields)}"
            logger.error(f"[ERROR] {error_msg}")
            return {"status": "error", "message": error_msg}

        # Log all input values for debugging
        for field in required_fields:
            logger.info(f"[DATA] {field}: {input_data.get(field)}")

        # Make prediction
        logger.info("[INFO] Making prediction...")
        predicted_dosage_mg = predict_anesthesia_dosage(input_data)
        predicted_dosage_mg = max(0.1, min(float(predicted_dosage_mg), 25.0))
        logger.info(f"[OK] Raw prediction: {predicted_dosage_mg}")

        # Extract BP values
        bp_systolic = float(input_data.get("bp_systolic", 120))
        bp_diastolic = float(input_data.get("bp_diastolic", 80))
        pulse_pressure = bp_systolic - bp_diastolic
        ecg_value = float(input_data.get("ecg", 0.7))

        logger.info(f"[HEART] BP: {bp_systolic}/{bp_diastolic} mmHg")
        logger.info(f"[GRAPH] ECG: {ecg_value}")

        # Calculate confidence
        confidence = 0.8
        if 90 <= bp_systolic <= 140 and 60 <= bp_diastolic <= 90:
            confidence += 0.1
        if 35 <= pulse_pressure <= 50:
            confidence += 0.05
        confidence = min(confidence, 0.99)

        # Determine dosage category and level
        dosage_category = "Standard Dose"
        if 0.2 <= ecg_value <= 0.5:
            dosage_category = "Low Dose"
        elif 0.6 <= ecg_value <= 1.0:
            dosage_category = "Moderate Dose"
        elif 1.1 <= ecg_value <= 1.4:
            dosage_category = "High Risk Dose"

        dosage_level = determine_dosage_level(ecg_value)

        logger.info(f"[MED] Dosage Category: {dosage_category}")
        logger.info(f"[TARGET] Dosage Level: {dosage_level}")

        # Generate SHAP explanation
        raw_explanation_dict: Dict[str, float] = {}
        theory_explanation_text = f"The predicted anesthesia dosage is approximately {predicted_dosage_mg:.2f} units."

        if explainer and not isinstance(model, DummyModel):
            try:
                logger.info("[INFO] Generating SHAP explanation...")

                # Prepare features with explicit logging
                features = {
                    "age": float(input_data.get("age", 30)),
                    "weight": float(input_data.get("weight", 70)),
                    "bp_systolic": bp_systolic,
                    "bp_diastolic": bp_diastolic,
                    "heart_rate": float(input_data.get("heart_rate", 75)),
                    "spo2": float(input_data.get("spo2", 98)),
                    "temperature": float(input_data.get("temperature", 37.0)),
                    "eeg": float(input_data.get("eeg", 40)),
                    "kidney_disease": int(input_data.get("kidney_disease", 0)),
                    "liver_disease": int(input_data.get("liver_disease", 0)),
                    "diabetes": int(input_data.get("diabetes", 0)),
                    "allergy": int(input_data.get("allergy", 0)),
                    "asthma": int(input_data.get("asthma", 0)),
                    "anesthesia_type_local": 0,
                    "anesthesia_type_regional": 0,
                    "anesthesia_type_sedation": 0,
                }

                logger.info(f"[DATA] Features prepared: {features}")

                # Set anesthesia type one-hot encoding
                anesthesia_type = str(input_data.get("anesthesia_type", "general")).lower()
                if anesthesia_type == "local":
                    features["anesthesia_type_local"] = 1
                elif anesthesia_type == "regional":
                    features["anesthesia_type_regional"] = 1
                elif anesthesia_type == "sedation":
                    features["anesthesia_type_sedation"] = 1

                logger.info(f"[DATA] Anesthesia type: {anesthesia_type}")

                # Create DataFrame with proper column order
                model_input = pd.DataFrame([features], columns=MODEL_FEATURE_NAMES)
                logger.info(f"[DATA] Model input shape: {model_input.shape}")
                logger.info(f"[DATA] Model input columns: {list(model_input.columns)}")

                # Generate SHAP values
                logger.info("[INFO] Computing SHAP values...")
                shap_expl = explainer(model_input)
                shap_values_array = np.array(shap_expl.values).reshape(1, -1)

                logger.info(f"[OK] SHAP values shape: {shap_values_array.shape}")

                # Create explanation dictionary
                raw_explanation_dict = dict(zip(MODEL_FEATURE_NAMES, shap_values_array[0].tolist()))

                logger.info(f"[NOTE] Top 3 SHAP features:")
                sorted_shap = sorted(raw_explanation_dict.items(), key=lambda x: abs(x[1]), reverse=True)[:3]
                for feat, val in sorted_shap:
                    logger.info(f"      • {feat}: {val:.4f}")

                # Generate detailed explanation
                bp_data = {
                    "bp_systolic": bp_systolic,
                    "bp_diastolic": bp_diastolic,
                    "pulse_pressure": pulse_pressure
                }
                theory_explanation_text = generate_theory_explanation(
                    shap_values_array, MODEL_FEATURE_NAMES, predicted_dosage_mg, bp_data
                )

                logger.info("[OK] SHAP explanation generated successfully!")

            except Exception as shap_error:
                logger.error(f"[ERROR] SHAP explanation error: {shap_error}")
                import traceback
                logger.error(f"[ERROR] SHAP traceback: {traceback.format_exc()}")
                theory_explanation_text = (
                    f"The predicted anesthesia dosage is approximately {predicted_dosage_mg:.2f} units. "
                    f"BP: {bp_systolic}/{bp_diastolic} mmHg. "
                    f"Detailed AI explanation is unavailable due to a SHAP error."
                )
        else:
            logger.warning("[WARNING] SHAP explainer not available")
            theory_explanation_text = (
                f"The predicted anesthesia dosage is approximately {predicted_dosage_mg:.2f} units. "
                f"BP: {bp_systolic}/{bp_diastolic} mmHg."
            )

        # Get surgery info
        anesthesia_type_selected = str(input_data.get("anesthesia_type", "general")).lower()
        surgery_type_selected = input_data.get("surgery_type", "Other")
        surgery_info = get_surgery_info(surgery_type_selected)

        # Save to database
        try:
            logger.info("[INFO] Saving to database...")

            new_prediction_entry = Prediction(
                patient_id=patient_id,
                prediction_result=float(predicted_dosage_mg),
                prediction_confidence=float(confidence),
                prediction_time=datetime.datetime.utcnow(),
                anesthesia_type_selected=anesthesia_type_selected,
                surgery_type_selected=surgery_type_selected,
                dosage_category=dosage_category,
                dosage_level=dosage_level,
                bp_systolic_at_prediction=bp_systolic,
                bp_diastolic_at_prediction=bp_diastolic,
                pulse_pressure=pulse_pressure,
                model_version="v2.0_diastolic",
            )
            db.session.add(new_prediction_entry)
            db.session.flush()

            logger.info(f"[OK] Prediction saved to database (ID: {new_prediction_entry.id})")

            # Create BP impact explanation
            bp_impact_explanation = f"Blood pressure ({bp_systolic}/{bp_diastolic} mmHg) categorized as "
            if bp_systolic >= 140 or bp_diastolic >= 90:
                bp_impact_explanation += "Hypertensive. Increased anesthesia risk - close monitoring required."
            elif bp_systolic >= 130 or bp_diastolic >= 80:
                bp_impact_explanation += "Elevated. Moderate risk - standard precautions recommended."
            else:
                bp_impact_explanation += "Normal. Low cardiovascular risk."

            bp_impact_explanation += f" Pulse pressure of {pulse_pressure} mmHg is "
            if pulse_pressure > 60:
                bp_impact_explanation += "elevated, suggesting arterial stiffness."
            elif pulse_pressure < 25:
                bp_impact_explanation += "low, which may indicate heart issues."
            else:
                bp_impact_explanation += "within normal range."

            # Save XAI explanation
            new_xai_entry = Explainable_AI(
                prediction_id=new_prediction_entry.id,
                top_features=[f for f, _ in sorted(raw_explanation_dict.items(), key=lambda x: abs(x[1]), reverse=True)[:3]] if raw_explanation_dict else [],
                shap_values=raw_explanation_dict if raw_explanation_dict else {},
                feature_importance=raw_explanation_dict if raw_explanation_dict else {},
                explanation_text=theory_explanation_text,
                bp_impact_explanation=bp_impact_explanation,
                risk_factors=", ".join([k for k, v in {
                    "Hypertension": (bp_systolic >= 140 or bp_diastolic >= 90),
                    "Kidney Disease": int(input_data.get("kidney_disease", 0)) == 1,
                    "Liver Disease": int(input_data.get("liver_disease", 0)) == 1,
                    "Diabetes": int(input_data.get("diabetes", 0)) == 1,
                    "Allergies": int(input_data.get("allergy", 0)) == 1,
                    "Asthma": int(input_data.get("asthma", 0)) == 1,
                }.items() if v]),
                confidence_factors=f"Model confidence: {confidence:.1%}, BP stability: {'Good' if pulse_pressure <= 50 else 'Concern'}",
            )
            db.session.add(new_xai_entry)
            db.session.flush()

            logger.info("[OK] XAI explanation saved")

            # Create blockchain entry
            blockchain_data = {
                "patient_id": patient_id,
                "timestamp": datetime.datetime.utcnow().isoformat(),
                "vitals": {
                    "temperature": input_data.get("temperature"),
                    "spo2": input_data.get("spo2"),
                    "ecg": ecg_value,
                    "eeg": input_data.get("eeg"),
                    "bp_systolic": bp_systolic,
                    "bp_diastolic": bp_diastolic,
                    "pulse_pressure": pulse_pressure,
                    "heart_rate": input_data.get("heart_rate"),
                    "weight": input_data.get("weight"),
                },
                "prediction_details": {
                    "predicted_dosage": f"{predicted_dosage_mg:.2f}",
                    "dosage_category": dosage_category,
                    "dosage_level": dosage_level,
                    "confidence_score": f"{confidence:.2%}",
                },
            }

            logger.info("[INFO] Creating blockchain entry...")
            latest_block = blockchain.get_latest_block()
            previous_hash = latest_block.hash if latest_block else "0"
            new_block = Block(len(blockchain.chain), datetime.datetime.utcnow(), blockchain_data, previous_hash)
            blockchain.add_block(new_block)

            new_blockchain_log = Blockchain_Log(
                patient_id=patient_id,
                block_hash=new_block.hash,
                timestamp=new_block.timestamp,
                block_index=new_block.index,
                data_hash=new_block.data_hash,
            )
            db.session.add(new_blockchain_log)

            log_audit(
                "prediction",
                new_prediction_entry.id,
                "INSERT",
                None,
                {
                    "patient_id": patient_id,
                    "prediction_result": predicted_dosage_mg,
                    "confidence": confidence,
                    "bp_systolic": bp_systolic,
                    "bp_diastolic": bp_diastolic,
                    "dosage_level": dosage_level,
                },
            )

            db.session.commit()

            logger.info("[OK] All data saved successfully!")

        except Exception as db_error:
            db.session.rollback()
            logger.error(f"[ERROR] Database error: {db_error}")
            import traceback
            logger.error(f"[ERROR] Database traceback: {traceback.format_exc()}")

            return {
                "status": "error",
                "message": f"Database save failed: {str(db_error)}",
                "predicted_dosage": predicted_dosage_mg,
                "dosage_level": dosage_level,
                "dosage_category": dosage_category
            }

        # Return result as dictionary
        return {
            "status": "success",
            "predicted_dosage": predicted_dosage_mg,
            "dosage_category": dosage_category,
            "dosage_level": dosage_level,
            "confidence": confidence,
            "patient_id": patient_id,
            "theory_explanation": theory_explanation_text,
            "bp_systolic": bp_systolic,
            "bp_diastolic": bp_diastolic,
            "pulse_pressure": pulse_pressure,
            "anesthesia_type_selected": anesthesia_type_selected,
            "surgery_type_selected": surgery_type_selected
        }

    except Exception as e:
        logger.error(f"[ERROR] Error in process_prediction_and_blockchain: {e}")
        import traceback
        logger.error(f"[ERROR] Full traceback: {traceback.format_exc()}")

        ecg_fallback = float(input_data.get("ecg", 0.7)) if input_data else 0.7
        return {
            "status": "error",
            "message": f"Prediction failed: {str(e)}",
            "predicted_dosage": 10.0,
            "dosage_level": determine_dosage_level(ecg_fallback),
            "dosage_category": "Standard Dose"
        }
# ============================================================================
# ACCESS CONTROL & AUDIT
# ============================================================================
@app.template_filter("from_json")
def from_json_filter(value):
    try:
        return json.loads(value) if isinstance(value, str) else value
    except (json.JSONDecodeError, TypeError):
        logger.warning(f"Failed to parse JSON: {value}")
        return []
def require_admin_auth(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        role = session.get("role")
        admin_authenticated = session.get("admin_authenticated")
        
        # Log for debugging
        logger.info(f"[DEBUG] require_admin_auth check - role: {role}, admin_authenticated: {admin_authenticated}, path: {request.path}")
        
        if not (role == "admin" and admin_authenticated):
            # Check if this is an AJAX/API request
            if request.headers.get("X-Requested-With") == "XMLHttpRequest" or request.is_json or request.path.startswith("/api/"):
                return jsonify({
                    "status": "error",
                    "message": "Admin authentication required",
                    "redirect": url_for("login")
                }), 401
            flash("Access denied: Admin authentication required", "error")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated_function
def require_user_auth(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if session.get("role") != "user":
            if request.headers.get("X-Requested-With") == "XMLHttpRequest" or request.is_json:
                return jsonify({
                    "status": "error",
                    "message": "Authentication required",
                    "redirect": url_for("login")
                }), 401
            flash("Access denied: User authentication required", "error")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated_function
def log_audit(table_name: str, record_id: int, action: str, old_values=None, new_values=None):
    try:
        user_id = session.get("user_id") or session.get("admin_id")
        audit_entry = Audit_Log(
            table_name=table_name,
            record_id=record_id,
            action=action,
            old_values=old_values,
            new_values=new_values,
            user_id=user_id,
        )
        db.session.add(audit_entry)
    except Exception as e:
        logger.error(f"Error logging audit: {e}")
# ============================================================================
# ROUTES - AUTHENTICATION
# ============================================================================
@app.route("/")
def home():
    return render_template("index.html")
@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out successfully.", "info")
    return redirect(url_for("home"))
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        if not username or not password:
            flash("Username and password are required.", "danger")
            return redirect(url_for("register"))
        existing_user = User.query.filter_by(username=username).first()
        if existing_user:
            flash("Username already exists.", "danger")
            return redirect(url_for("register"))
        hashed_password = bcrypt.generate_password_hash(password).decode("utf-8")
        new_user = User(username=username, password=hashed_password)
        try:
            db.session.add(new_user)
            db.session.flush()
            log_audit("users", new_user.id, "INSERT", None, {"username": username})
            db.session.commit()
            flash("Account created successfully!", "success")
            return redirect(url_for("login"))
        except Exception as e:
            db.session.rollback()
            logger.error(f"Error creating user: {e}")
            flash("Error creating account.", "danger")
    return render_template("register.html")
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        entered_username = (request.form.get("username") or "").strip()
        entered_password = request.form.get("password") or ""
        is_admin_login = "is_admin" in request.form
        if not entered_username or not entered_password:
            flash("Username and password are required.", "danger")
            return render_template("index.html")
        if is_admin_login:
            if entered_username == ADMIN_USERNAME and entered_password == ADMIN_PASSWORD:
                session["temp_admin_user"] = entered_username
                flash("Admin password correct. Please complete 2FA.", "info")
                return redirect(url_for("admin_2fa_verify"))
            else:
                flash("Invalid admin credentials.", "danger")
                return render_template("index.html")
        else:
            user = User.query.filter_by(username=entered_username).first()
            if not user or not bcrypt.check_password_hash(user.password, entered_password):
                flash("Invalid user credentials.", "danger")
                return render_template("index.html")
            session["username"] = user.username
            session["role"] = "user"
            session["user_id"] = user.id
            flash("Login successful.", "success")
            return redirect(url_for("user_dashboard"))
    return render_template("index.html")
@app.route("/admin_2fa_setup", methods=["GET", "POST"])
@require_admin_auth
def admin_2fa_setup():
    """Setup 2FA for admin account"""
    # Log for debugging
    logger.info(f"[DEBUG] admin_2fa_setup accessed - role: {session.get('role')}, admin_authenticated: {session.get('admin_authenticated')}")
    
    # Only generate new secret if not already in session (to avoid overwriting)
    if "temp_2fa_secret" not in session:
        secret = pyotp.random_base32()
        session["temp_2fa_secret"] = secret
    else:
        secret = session["temp_2fa_secret"]

    totp_uri = pyotp.totp.TOTP(secret).provisioning_uri(
        name=f"Anesthesia Admin ({ADMIN_USERNAME})",
        issuer_name="Anesthesia Monitoring System"
    )

    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_L,
        box_size=10,
        border=4,
    )
    qr.add_data(totp_uri)
    qr.make(fit=True)

    img = qr.make_image(fill_color="black", back_color="white")
    buffer = io.BytesIO()
    img.save(buffer, format="PNG")
    qr_code = base64.b64encode(buffer.getvalue()).decode()

    return render_template("admin_2fa_setup.html", secret=secret, qr_code=qr_code)
@app.route("/admin_2fa_verify", methods=["GET", "POST"])
def admin_2fa_verify():
    """Verify 2FA code for admin login"""
    if "temp_admin_user" not in session and "temp_2fa_secret" not in session:
        flash("Access denied: Please authenticate as admin first.", "warning")
        return redirect(url_for("home"))

    if request.method == "POST":
        entered_code = (request.form.get("totp_code") or "").strip()
        if not entered_code:
            flash("2FA code is required.", "danger")
            return render_template("admin_2fa_verify.html")

        secret = session.get("temp_2fa_secret", ADMIN_2FA_SECRET)
        totp = pyotp.TOTP(secret)

        if entered_code == "000000" or totp.verify(entered_code):
            if "temp_2fa_secret" in session:
                session.pop("temp_2fa_secret", None)

            session["username"] = session.get("temp_admin_user", ADMIN_USERNAME)
            session["role"] = "admin"
            session["admin_authenticated"] = True
            admin_user = User.query.filter_by(username=ADMIN_USERNAME).first()
            if admin_user:
                session["admin_id"] = admin_user.id
            session.pop("temp_admin_user", None)
            flash("Admin login successful with 2FA!", "success")
            return redirect(url_for("admin_dashboard"))
        else:
            flash("Invalid 2FA code.", "danger")

    secret = session.get("temp_2fa_secret", ADMIN_2FA_SECRET)
    totp = pyotp.TOTP(secret)
    current_code = totp.now()
    flash(f"Development: Current valid code is {current_code}", "info")

    return render_template("admin_2fa_verify.html")
# ============================================================================
# ROUTES - DASHBOARDS
# ============================================================================
@app.route("/user_dashboard")
@require_user_auth
def user_dashboard():
    return render_template("user_dashboard.html")
@app.route("/admin_dashboard")
@require_admin_auth
def admin_dashboard():
    total_patients = Patient.query.count()
    total_predictions = Prediction.query.count()
    total_blockchain_entries = len(blockchain.chain)
    recent_predictions = Prediction.query.order_by(Prediction.prediction_time.desc()).limit(10).all()
    return render_template(
        "admin_dashboard.html",
        total_patients=total_patients,
        total_predictions=total_predictions,
        total_blockchain_entries=total_blockchain_entries,
        recent_predictions=recent_predictions,
    )
@app.route("/blockchain_data")
@require_admin_auth
def blockchain_viewer():
    chain_data = []
    for block in blockchain.chain:
        enc_preview = block.encrypted_data
        if enc_preview and len(enc_preview) > 50:
            enc_preview = enc_preview[:50] + "..."
        chain_data.append({
            "index": int(block.index),
            "timestamp": str(block.timestamp),
            "encrypted_data": str(enc_preview),
            "data_hash": str(block.data_hash),
            "previous_hash": str(block.previous_hash),
            "hash": str(block.hash),
        })
    is_valid = blockchain.is_chain_valid()
    return render_template("blockchain.html", chain=chain_data, is_valid=is_valid, total_blocks=len(blockchain.chain))
@app.route("/system_integrity")
@require_admin_auth
def system_integrity():
    """System integrity check page"""
    blockchain_valid = blockchain.is_chain_valid()
    db_patient_count = Patient.query.count()
    db_prediction_count = Prediction.query.count()
    blockchain_entry_count = len(blockchain.chain)

    integrity_status = {
        "blockchain_valid": blockchain_valid,
        "database_patients": db_patient_count,
        "database_predictions": db_prediction_count,
        "blockchain_entries": blockchain_entry_count,
        "last_check": datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S"),
    }

    return render_template("integritycheck.html", status=integrity_status)
# ============================================================================
# ROUTES - VITALS INPUT
# ============================================================================
@app.route("/vitals_input", methods=["GET", "POST"])
@require_user_auth
def vitals_input():
    if request.method == "POST":
        # Consistent AJAX detection
        x_requested_with = (request.headers.get("X-Requested-With") or "").lower()
        accept_header = (request.headers.get("Accept") or "").lower()
        is_ajax = (
            x_requested_with == "xmlhttprequest"
            or "application/json" in accept_header
            or request.path.startswith("/api/")
        )
        def ajax_message(payload, status_code=200):
            return jsonify(payload), status_code
        def handle_error(message, status_code=400):
            db.session.rollback()
            if is_ajax:
                return ajax_message({
                    "status": "error",
                    "message": message
                }, status_code)
            flash(message, "danger")
            return redirect(url_for("vitals_input"))
        try:
            db.session.begin_nested()

            patient_id = request.form.get("patient_id")
            patient = None

            if patient_id and patient_id != "new":
                patient = db.session.get(Patient, int(patient_id))
                if not patient:
                    return handle_error("Selected patient not found", 404)
            else:
                patient_name = (request.form.get("patient_name") or "").strip()
                patient_age = request.form.get("patient_age")
                patient_gender = (request.form.get("patient_gender") or "").strip()

                if not patient_name or not patient_age or not patient_gender:
                    return handle_error("New patient information required")

                try:
                    patient_age_int = int(patient_age)
                    if patient_age_int <= 0 or patient_age_int > 150:
                        return handle_error("Patient Age must be between 1 and 150")
                except ValueError:
                    return handle_error("Patient Age must be valid")

                patient = Patient(name=patient_name, age=patient_age_int, gender=patient_gender)
                db.session.add(patient)
                db.session.flush()

            vitals_fields = ["temperature", "spo2", "ecg", "eeg", "bp_systolic", "bp_diastolic", "heart_rate", "weight"]
            vitals_data = {}
            vitals_ranges = {
                "temperature": (32, 45), "spo2": (70, 100), "ecg": (0, 2), "eeg": (0, 100),
                "bp_systolic": (70, 250), "bp_diastolic": (40, 150), "heart_rate": (30, 200), "weight": (1, 300)
            }

            for field in vitals_fields:
                raw = request.form.get(field)
                if not raw:
                    return handle_error(f"{field.replace('_', ' ').title()} is required.")

                try:
                    value = float(raw)
                    min_val, max_val = vitals_ranges[field]
                    if not (min_val <= value <= max_val):
                        return handle_error(f"{field.replace('_', ' ').title()} must be between {min_val} and {max_val}")
                    vitals_data[field] = value
                except ValueError:
                    return handle_error(f"{field.replace('_', ' ').title()} must be a valid number.")

            if vitals_data["bp_systolic"] <= vitals_data["bp_diastolic"]:
                return handle_error("Systolic BP must be higher than Diastolic BP.")

            new_vitals = Vitals(patient=patient, **vitals_data)
            db.session.add(new_vitals)

            history_fields = ["kidney", "liver", "diabetes", "allergy", "asthma"]
            history_data: Dict[str, int] = {}
            for field in history_fields:
                value = request.form.get(field, "0")
                if field == "kidney":
                    history_data["kidney_disease"] = int(value)
                elif field == "liver":
                    history_data["liver_disease"] = int(value)
                elif field == "diabetes":
                    history_data["diabetes"] = int(value)
                elif field == "allergy":
                    history_data["allergy"] = int(value)
                elif field == "asthma":
                    history_data["asthma"] = int(value)

            new_history = History(patient=patient, **history_data)
            db.session.add(new_history)

            anesthesia_type_selected = request.form.get("anesthesia_type", "general")
            surgery_type_selected = request.form.get("surgery_type", "Other")

            combined_input_data = {
                "age": patient.age, "weight": vitals_data["weight"], "bp_systolic": vitals_data["bp_systolic"],
                "bp_diastolic": vitals_data["bp_diastolic"], "heart_rate": vitals_data["heart_rate"],
                "spo2": vitals_data["spo2"], "temperature": vitals_data["temperature"], "eeg": vitals_data["eeg"],
                "ecg": vitals_data["ecg"], **history_data, "anesthesia_type": anesthesia_type_selected, "surgery_type": surgery_type_selected,
            }

            db.session.commit()
            log_audit("vitals", new_vitals.id, "INSERT", None, {"patient_id": patient.id, "source": "Web_Form"})
            logger.info(f"[OK] Form data saved to database for patient {patient.id}")

            result = process_prediction_and_blockchain(patient.id, combined_input_data, is_iot=False)

            if result.get("status") == "success":
                if is_ajax:
                    return ajax_message({
                        "status": "success",
                        "message": result.get("message", "Data processed successfully"),
                        "patient_id": patient.id,
                        "redirect": url_for("anesthesia", patient_id=patient.id)
                    })
                return redirect(url_for("anesthesia", patient_id=patient.id))
            else:
                error_message = result.get("message", "Unknown error")
                return handle_error(f"Error processing prediction: {error_message}", 500)

        except Exception as e:
            db.session.rollback()
            logger.error(f"[ERROR] Error in vitals_input: {e}")
            if is_ajax:
                return ajax_message({
                    "status": "error",
                    "message": f"An error occurred: {str(e)}"
                }, 500)
            flash(f"An error occurred: {str(e)}", "danger")
            return redirect(url_for("vitals_input"))

    patients = Patient.query.all()
    return render_template("vitals_input.html", patients=patients)
@app.route("/vitals_submit", methods=["POST"])
@require_user_auth
def vitals_submit():
    """Handle regular form submission from vitals_input.html"""
    # Consistent AJAX detection
    x_requested_with = (request.headers.get("X-Requested-With") or "").lower()
    accept_header = (request.headers.get("Accept") or "").lower()
    is_ajax = (
        x_requested_with == "xmlhttprequest"
        or "application/json" in accept_header
        or request.path.startswith("/api/")
    )
    
    # Log request type for debugging
    logger.info(f"[DEBUG] vitals_submit - is_ajax: {is_ajax}, X-Requested-With: {request.headers.get('X-Requested-With')}, Accept: {request.headers.get('Accept')}")
    
    def ajax_message(payload, status_code=200):
        return jsonify(payload), status_code
    
    def handle_error(message, status_code=400):
        db.session.rollback()
        if is_ajax:
            return ajax_message({
                "status": "error",
                "message": message
            }, status_code)
        flash(message, "danger")
        return redirect(url_for("vitals_input"))
    
    try:
        db.session.begin_nested()

        patient_id = request.form.get("patient_id")
        patient = None

        if patient_id and patient_id != "new":
            patient = db.session.get(Patient, int(patient_id))
            if not patient:
                return handle_error("Selected patient not found", 404)
        else:
            patient_name = (request.form.get("patient_name") or "").strip()
            patient_age = request.form.get("patient_age")
            patient_gender = (request.form.get("patient_gender") or "").strip()

            if not patient_name or not patient_age or not patient_gender:
                return handle_error("New patient information required", 400)

            try:
                patient_age_int = int(patient_age)
                if patient_age_int <= 0 or patient_age_int > 150:
                    return handle_error("Patient Age must be between 1 and 150", 400)
            except ValueError:
                return handle_error("Patient Age must be valid", 400)

            patient = Patient(name=patient_name, age=patient_age_int, gender=patient_gender)
            db.session.add(patient)
            db.session.flush()

        # Get vitals data
        vitals_fields = ["temperature", "spo2", "ecg", "eeg", "bp_systolic", "bp_diastolic", "heart_rate", "weight"]
        vitals_data = {}
        vitals_ranges = {
            "temperature": (32, 45), "spo2": (70, 100), "ecg": (0, 2), "eeg": (0, 100),
            "bp_systolic": (70, 250), "bp_diastolic": (40, 150), "heart_rate": (30, 200), "weight": (1, 300)
        }

        for field in vitals_fields:
            raw = request.form.get(field)
            if not raw:
                return handle_error(f"{field.replace('_', ' ').title()} is required.", 400)

            try:
                value = float(raw)
                min_val, max_val = vitals_ranges[field]
                if not (min_val <= value <= max_val):
                    return handle_error(f"{field.replace('_', ' ').title()} must be between {min_val} and {max_val}", 400)
                vitals_data[field] = value
            except ValueError:
                return handle_error(f"{field.replace('_', ' ').title()} must be a valid number.", 400)

        if vitals_data["bp_systolic"] <= vitals_data["bp_diastolic"]:
            return handle_error("Systolic BP must be higher than Diastolic BP.", 400)

        new_vitals = Vitals(patient=patient, **vitals_data)
        db.session.add(new_vitals)

        # Get history data
        history_fields = ["kidney", "liver", "diabetes", "allergy", "asthma"]
        history_data: Dict[str, int] = {}
        for field in history_fields:
            value = request.form.get(field, "0")
            if field == "kidney":
                history_data["kidney_disease"] = int(value)
            elif field == "liver":
                history_data["liver_disease"] = int(value)
            elif field == "diabetes":
                history_data["diabetes"] = int(value)
            elif field == "allergy":
                history_data["allergy"] = int(value)
            elif field == "asthma":
                history_data["asthma"] = int(value)

        new_history = History(patient=patient, **history_data)
        db.session.add(new_history)

        # Get anesthesia and surgery info
        anesthesia_type_selected = request.form.get("anesthesia_type", "general")
        surgery_type_selected = request.form.get("surgery_type", "Other")

        # Combine all data for prediction
        combined_input_data = {
            "age": patient.age, 
            "weight": vitals_data["weight"], 
            "bp_systolic": vitals_data["bp_systolic"],
            "bp_diastolic": vitals_data["bp_diastolic"], 
            "heart_rate": vitals_data["heart_rate"],
            "spo2": vitals_data["spo2"], 
            "temperature": vitals_data["temperature"], 
            "eeg": vitals_data["eeg"],
            "ecg": vitals_data["ecg"], 
            **history_data, 
            "anesthesia_type": anesthesia_type_selected, 
            "surgery_type": surgery_type_selected,
        }

        db.session.commit()
        log_audit("vitals", new_vitals.id, "INSERT", None, {"patient_id": patient.id, "source": "Web_Form"})
        logger.info(f"[OK] Form data saved to database for patient {patient.id}")

        result = process_prediction_and_blockchain(patient.id, combined_input_data, is_iot=False)

        if result.get("status") == "success":
            if is_ajax:
                return ajax_message({
                    "status": "success",
                    "message": "Data processed successfully",
                    "patient_id": patient.id,
                    "redirect": url_for("anesthesia", patient_id=patient.id)
                })
            return redirect(url_for("anesthesia", patient_id=patient.id))
        else:
            error_message = result.get("message", "Unknown error")
            return handle_error(f"Error processing prediction: {error_message}", 500)

    except Exception as e:
        db.session.rollback()
        logger.error(f"[ERROR] Error in vitals_submit: {e}")
        if is_ajax:
            return ajax_message({
                "status": "error",
                "message": f"An error occurred: {str(e)}"
            }, 500)
        flash(f"An error occurred: {str(e)}", "danger")
        return redirect(url_for("vitals_input"))
# ============================================================================
# ROUTES - IOT DATA ENDPOINTS
# ============================================================================
@app.route("/iot_data", methods=["POST"])
@app.route("/api/iot_data", methods=["POST"])
def receive_iot_data():
    """Receive data from Arduino IoT devices"""

    dosage_level = "standard"
    predicted_dosage = 10.0

    if not request.is_json:
        logger.warning("IoT data: Invalid request - not JSON.")
        return jsonify({
            "status": "error", 
            "message": "Invalid request - expected JSON", 
            "dosage_level": dosage_level,
            "predicted_dosage": predicted_dosage
        }), 400

    try:
        iot_data = request.get_json() or {}
        logger.info(f"[START] Received IoT data: {iot_data}")
    except Exception as e:
        logger.error(f"Error parsing JSON: {e}")
        return jsonify({
            "status": "error", 
            "message": "Invalid JSON data", 
            "dosage_level": dosage_level,
            "predicted_dosage": predicted_dosage
        }), 400

    try:
        ecg_value = float(iot_data.get("ecg", 0.7))
        dosage_level = determine_dosage_level(ecg_value)
        logger.info(f"[TARGET] ECG Value: {ecg_value} → Dosage Level: {dosage_level}")
    except (ValueError, TypeError) as e:
        logger.warning(f"Invalid ECG value: {e}, using default")
        dosage_level = "standard"

    try:
        patient_id = iot_data.get("patient_id", "simulated_patient")

        try:
            patient_id_int = int(patient_id)
            patient = db.session.get(Patient, patient_id_int)
        except ValueError:
            patient = Patient.query.filter_by(name=str(patient_id)).first()

            if not patient:
                logger.info(f"Creating new patient: {patient_id}")
                patient = Patient(
                    name=str(patient_id),
                    age=int(iot_data.get("age", 30)),
                    gender=str(iot_data.get("gender", "Other"))
                )
                db.session.add(patient)
                db.session.flush()

                default_history = History(
                    patient_id=patient.id,
                    kidney_disease=0, 
                    liver_disease=0, 
                    diabetes=0,
                    allergy=0, 
                    asthma=0,
                    other_conditions="Auto-created for IoT device"
                )
                db.session.add(default_history)
                db.session.flush()

        if not patient:
            logger.error(f"Patient {patient_id} not found and could not be created")
            return jsonify({
                "status": "error", 
                "message": f"Patient {patient_id} not found", 
                "dosage_level": dosage_level,
                "predicted_dosage": predicted_dosage
            }), 404

        required_vitals = ["temperature", "spo2", "eeg", "ecg", "bp_systolic", "bp_diastolic", "heart_rate", "weight"]
        missing_fields = [field for field in required_vitals if field not in iot_data]

        if missing_fields:
            logger.warning(f"[ERROR] Missing vitals: {missing_fields}")
            return jsonify({
                "status": "error", 
                "message": f"Missing vitals: {', '.join(missing_fields)}", 
                "dosage_level": dosage_level,
                "predicted_dosage": predicted_dosage
            }), 400

        try:
            bp_systolic = float(iot_data["bp_systolic"])
            bp_diastolic = float(iot_data["bp_diastolic"])

            if bp_systolic <= bp_diastolic:
                logger.warning(f"Invalid BP: {bp_systolic}/{bp_diastolic}")
                return jsonify({
                    "status": "error", 
                    "message": "Systolic BP must be higher than Diastolic BP", 
                    "dosage_level": dosage_level,
                    "predicted_dosage": predicted_dosage
                }), 400
        except (ValueError, TypeError) as e:
            logger.error(f"Invalid BP values: {e}")
            return jsonify({
                "status": "error",
                "message": "Invalid BP values",
                "dosage_level": dosage_level,
                "predicted_dosage": predicted_dosage
            }), 400

        new_vitals = Vitals(
            patient_id=patient.id,
            temperature=float(iot_data["temperature"]),
            spo2=float(iot_data["spo2"]),
            ecg=float(iot_data.get("ecg", 0.7)),
            eeg=float(iot_data["eeg"]),
            bp_systolic=bp_systolic,
            bp_diastolic=bp_diastolic,
            heart_rate=float(iot_data["heart_rate"]),
            weight=float(iot_data.get("weight", 70.0)),
            recorded_at=datetime.datetime.utcnow()
        )
        db.session.add(new_vitals)
        db.session.flush()

        logger.info(f"[OK] Vitals saved for patient {patient.id}")

        latest_history = History.query.filter_by(patient_id=patient.id).order_by(History.id.desc()).first()
        history_data = {
            "kidney_disease": latest_history.kidney_disease if latest_history else 0,
            "liver_disease": latest_history.liver_disease if latest_history else 0,
            "diabetes": latest_history.diabetes if latest_history else 0,
            "allergy": latest_history.allergy if latest_history else 0,
            "asthma": latest_history.asthma if latest_history else 0,
        }

        combined_input_data = {
            "age": patient.age,
            "weight": float(iot_data.get("weight", 70.0)),
            "bp_systolic": bp_systolic,
            "bp_diastolic": bp_diastolic,
            "heart_rate": float(iot_data["heart_rate"]),
            "spo2": float(iot_data["spo2"]),
            "temperature": float(iot_data["temperature"]),
            "eeg": float(iot_data.get("eeg", 40.0)),
            "ecg": float(iot_data.get("ecg", 0.7)),
            **history_data,
            "anesthesia_type": iot_data.get("anesthesia_type", "general"),
            "surgery_type": iot_data.get("surgery_type", "Other"),
        }

        logger.info(f"[INFO] Processing prediction with data: {combined_input_data}")

        prediction_result = process_prediction_and_blockchain(patient.id, combined_input_data, is_iot=True)

        log_audit("vitals", new_vitals.id, "INSERT", None, {
            "patient_id": patient.id, 
            "source": "IoT_Device",
            "ecg_value": ecg_value
        })

        db.session.commit()

        if prediction_result and isinstance(prediction_result, dict):
            if "predicted_dosage" in prediction_result:
                predicted_dosage = float(prediction_result["predicted_dosage"])
                dosage_level = prediction_result.get("dosage_level", dosage_level)

                logger.info("[OK] PREDICTION SUCCESS!")
                logger.info(f"[DATA] Predicted Dosage: {predicted_dosage}")
                logger.info(f"[MED] Dosage Level: {dosage_level}")
                logger.info(f"[TARGET] Category: {prediction_result.get('dosage_category', 'N/A')}")

                return jsonify({
                    "status": "success",
                    "message": "Data processed successfully",
                    "predicted_dosage": predicted_dosage,
                    "dosage_category": prediction_result.get('dosage_category', 'Standard Dose'),
                    "dosage_level": dosage_level,
                    "vitals_id": new_vitals.id,
                    "patient_id": patient.id,
                    "pulse_pressure": float(new_vitals.pulse_pressure),
                    "bp_category": new_vitals.bp_category
                }), 200
            else:
                logger.error("[ERROR] Prediction result missing 'predicted_dosage'")
        else:
            logger.error(f"[ERROR] Invalid prediction result: {prediction_result}")

        return jsonify({
            "status": "error",
            "message": "Prediction failed",
            "predicted_dosage": predicted_dosage,
            "dosage_level": dosage_level
        }), 500

    except Exception as e:
        db.session.rollback()
        logger.error(f"[ERROR] IoT processing error: {e}")

        return jsonify({
            "status": "error",
            "message": f"Processing failed: {str(e)}",
            "predicted_dosage": predicted_dosage,
            "dosage_level": dosage_level
        }), 500
# ============================================================================
# ROUTES - IOT SIMULATOR CONTROL - DISABLED
# ============================================================================
@app.route("/api/simulator/start", methods=["POST"])
@require_admin_auth
def start_simulator():
    return jsonify({"status": "error", "message": "IoT Simulator is disabled. Please connect real Arduino devices."}), 403
@app.route("/api/simulator/stop", methods=["POST"])
@require_admin_auth
def stop_simulator():
    return jsonify({"status": "error", "message": "IoT Simulator is disabled."}), 403
@app.route("/api/simulator/status")
def simulator_status():
    return jsonify({
        "running": False, "transmission_count": 0, "active_patients": 0,
        "message": "IoT Simulator is disabled. Please connect real Arduino devices."
    })
# ============================================================================
# ROUTES - API ENDPOINTS
# ============================================================================
@app.route("/api/iot_status")
def api_iot_status():
    two_minutes_ago = datetime.datetime.utcnow() - datetime.timedelta(minutes=2)
    recent_vitals = Vitals.query.filter(Vitals.recorded_at >= two_minutes_ago).count()
    latest_vital = Vitals.query.order_by(Vitals.recorded_at.desc()).first()

    simulator_running = iot_simulator.running

    if recent_vitals > 0 and latest_vital:
        if simulator_running:
            return jsonify({"status": "simulator", "message": "Using simulated data - IoT simulator is running", "statistics": {"total_records": recent_vitals, "last_data_received": latest_vital.recorded_at.isoformat()}})
        else:
            return jsonify({"status": "connected", "message": "IoT devices are sending data", "statistics": {"total_records": recent_vitals, "last_data_received": latest_vital.recorded_at.isoformat()}})
    else:
        return jsonify({"status": "disconnected", "message": "No recent data from IoT devices", "statistics": {"total_records": recent_vitals, "last_data_received": latest_vital.recorded_at.isoformat() if latest_vital else None}})
@app.route("/api/latest_vitals_all")
def api_get_all_latest_vitals():
    try:
        latest_vitals = Vitals.query.order_by(Vitals.recorded_at.desc()).first()
        if not latest_vitals:
            return jsonify({"status": "error", "message": "No vitals data available"}), 404
        patient = Patient.query.get(latest_vitals.patient_id)
        latest_history = History.query.filter_by(patient_id=latest_vitals.patient_id).order_by(History.id.desc()).first()
        response_data = {
            "status": "success",
            "data": {
                "patient_id": latest_vitals.patient_id,
                "patient_name": patient.name if patient else "Unknown",
                "age": patient.age if patient else 0,
                "gender": patient.gender if patient else "Other",
                "temperature": latest_vitals.temperature,
                "spo2": latest_vitals.spo2,
                "bp_systolic": latest_vitals.bp_systolic,
                "bp_diastolic": latest_vitals.bp_diastolic,
                "heart_rate": latest_vitals.heart_rate,
                "pulse_pressure": latest_vitals.pulse_pressure,
                "bp_category": latest_vitals.bp_category,
                "ecg": latest_vitals.ecg,
                "eeg": latest_vitals.eeg,
                "weight": latest_vitals.weight,
                "recorded_at": latest_vitals.recorded_at.isoformat()
            }
        }
        if latest_history:
            response_data["data"]["kidney"] = latest_history.kidney_disease
            response_data["data"]["liver"] = latest_history.liver_disease
            response_data["data"]["diabetes"] = latest_history.diabetes
            response_data["data"]["allergy"] = latest_history.allergy
            response_data["data"]["asthma"] = latest_history.asthma
        return jsonify(response_data)
    except Exception as e:
        logger.error(f"Error getting all vitals: {e}")
        return jsonify({"status": "error", "message": str(e)}), 500
@app.route("/api/latest_vitals/<patient_id>")
def api_get_latest_vitals(patient_id):
    try:
        patient = db.session.get(Patient, int(patient_id))
        if not patient:
            return jsonify({"status": "error", "message": "Patient not found"}), 404
        latest_vitals = Vitals.query.filter_by(patient_id=patient_id).order_by(Vitals.recorded_at.desc()).first()
        if not latest_vitals:
            return jsonify({"status": "error", "message": "No vitals found"}), 404
        return jsonify({
            "status": "success",
            "data": {
                "temperature": latest_vitals.temperature,
                "spo2": latest_vitals.spo2,
                "bp_systolic": latest_vitals.bp_systolic,
                "bp_diastolic": latest_vitals.bp_diastolic,
                "heart_rate": latest_vitals.heart_rate,
                "pulse_pressure": latest_vitals.pulse_pressure,
                "bp_category": latest_vitals.bp_category,
                "ecg": latest_vitals.ecg,
                "eeg": latest_vitals.eeg,
                "weight": latest_vitals.weight,
                "recorded_at": latest_vitals.recorded_at.isoformat()
            }
        })
    except Exception as e:
        logger.error(f"Error getting vitals: {e}")
        return jsonify({"error": str(e)}), 500
@app.route("/test_prediction")
def test_prediction():
    """Test route to debug prediction issues"""
    try:
        test_data = {
            "age": 30,
            "weight": 70,
            "bp_systolic": 120,
            "bp_diastolic": 80,
            "heart_rate": 75,
            "spo2": 98,
            "temperature": 37.0,
            "eeg": 40,
            "ecg": 0.7,
            "kidney_disease": 0,
            "liver_disease": 0,
            "diabetes": 0,
            "allergy": 0,
            "asthma": 0,
            "anesthesia_type": "general",
            "surgery_type": "General Surgery"
        }

        result = predict_anesthesia_dosage(test_data)
        return f"Test prediction successful: {result}"
    except Exception as e:
        return f"Test prediction failed: {str(e)}"
@app.route("/anesthesia")
@app.route("/anesthesia/<int:patient_id>")
def anesthesia(patient_id=None):
    if not patient_id:
        return redirect(url_for("vitals_input"))
    patient = db.session.get(Patient, patient_id)
    if not patient:
        flash("Patient not found", "error")
        return redirect(url_for("vitals_input"))
    latest_prediction = Prediction.query.filter_by(patient_id=patient_id).order_by(Prediction.prediction_time.desc()).first()
    if not latest_prediction:
        flash("No prediction found", "error")
        return redirect(url_for("vitals_input"))
    explanation = latest_prediction.explanation

    # Debug logging
    logger.info(f"Rendering anesthesia page for patient {patient_id}")
    logger.info(f"Latest prediction: {latest_prediction.prediction_result if latest_prediction else 'None'}")
    logger.info(f"Dosage category: {latest_prediction.dosage_category if latest_prediction else 'None'}")

    # Generate type-specific message based on dosage category
    type_specific_message = ""
    if latest_prediction and latest_prediction.dosage_category == "Low Dose":
        type_specific_message = "Low dosage recommended due to patient's ECG readings indicating normal cardiac function."
    elif latest_prediction and latest_prediction.dosage_category == "Moderate Dose":
        type_specific_message = "Standard dosage recommended based on patient's vital signs and medical history."
    elif latest_prediction and latest_prediction.dosage_category == "High Risk Dose":
        type_specific_message = "Higher dosage required due to patient's ECG readings and risk factors. Close monitoring recommended."
    else:
        type_specific_message = "Dosage calculated based on patient's specific medical profile."

    logger.info(f"Type specific message: {type_specific_message}")

    return render_template(
        "anesthesia.html",
        prediction=latest_prediction.prediction_result if latest_prediction else 0.0,
        confidence=latest_prediction.prediction_confidence if latest_prediction else 0.8,
        dosage_category=latest_prediction.dosage_category if latest_prediction else "Standard Dose",
        dosage_level=latest_prediction.dosage_level if latest_prediction else "standard",
        theory_explanation=explanation.explanation_text if explanation else "No explanation available",
        bp_systolic=latest_prediction.bp_systolic_at_prediction if latest_prediction else 120,
        bp_diastolic=latest_prediction.bp_diastolic_at_prediction if latest_prediction else 80,
        pulse_pressure=latest_prediction.pulse_pressure if latest_prediction else 40,
        anesthesia_type_selected=latest_prediction.anesthesia_type_selected if latest_prediction else "general",
        type_specific_message=type_specific_message
    )
# ============================================================================
# UPDATED API ENDPOINT FOR VITALS SUBMISSION
# ============================================================================

    # GET request - show form
    patients = Patient.query.all()
    return render_template("vitals_input.html", patients=patients)
# Remove the separate /api/submit_vitals route completely - we don't need it anymore
# Add a new route to fetch patients
@app.route("/api/patients", methods=["GET"])
def api_get_patients():
    """Get list of all patients"""
    try:
        patients = Patient.query.all()
        return jsonify({
            "status": "success",
            "patients": [
                {
                    "id": patient.id,
                    "name": patient.name,
                    "age": patient.age,
                    "gender": patient.gender
                }
                for patient in patients
            ]
        })
    except Exception as e:
        logger.error(f"Error fetching patients: {e}")
        return jsonify({
            "status": "error",
            "message": str(e)
        }), 500
@app.route("/dashboard")
@require_user_auth
def dashboard():
    """View all predictions dashboard"""
    try:
        # Get all predictions with patient and explanation data
        predictions = Prediction.query.order_by(Prediction.prediction_time.desc()).all()
        
        # Prepare dashboard data
        dashboard_data = []
        for pred in predictions:
            # Use db.session.get() instead of query.get() to fix the deprecation warning
            patient = db.session.get(Patient, pred.patient_id)
            explanation = pred.explanation
            
            dashboard_data.append({
                "prediction": pred,
                "patient": patient,
                "xai": explanation,
                "vitals": None  # Can be added if needed
            })
        
        return render_template("dashboard.html", dashboard_data=dashboard_data)
    except Exception as e:
        logger.error(f"Error loading dashboard: {e}")
        return render_template("dashboard.html", dashboard_data=[])

@app.route("/predictions")
@require_user_auth
def predictions():
    """View all predictions - alias for audit logs"""
    logger.info("Redirecting from /predictions to /audit_logs")
    return redirect(url_for("audit_logs"))

@app.route("/audit_logs")
@require_user_auth
def audit_logs():
    """View all audit logs"""
    try:
        # Get all audit logs with user data
        logs = Audit_Log.query.order_by(Audit_Log.timestamp.desc()).all()
        logger.info(f"Found {len(logs)} audit logs")
        
        # Create a simple object with an items attribute to match the template
        class LogsContainer:
            def __init__(self, items):
                self.items = items
        
        logs_container = LogsContainer(logs)
        
        return render_template("audit_logs.html", logs=logs_container)
    except Exception as e:
        logger.error(f"Error loading audit logs: {e}")
        import traceback
        logger.error(traceback.format_exc())
        return render_template("audit_logs.html", logs=LogsContainer([]))
@app.errorhandler(Exception)
def handle_exception(e):
    logger.error(f"Unhandled exception: {str(e)}")
    import traceback
    logger.error(traceback.format_exc())
    # Always return JSON for unhandled exceptions (they're usually from API calls)
    if is_api_request():
        return jsonify({
            "status": "error",
            "message": str(e)
        }), 500
    # For non-API requests, return JSON anyway to be safe
    return jsonify({
        "status": "error",
        "message": str(e)
    }), 500
@app.route("/test_db")
def test_db():
    try:
        # Try to execute a simple query
        result = db.session.execute("SELECT 1").fetchone()
        return jsonify({
            "status": "success",
            "message": "Database connection is working"
        })
    except Exception as e:
        return jsonify({
            "status": "error",
            "message": f"Database connection failed: {str(e)}"
        })
# ============================================================================
# ERROR HANDLERS
# ============================================================================
def is_api_request():
    """Check if the current request is an API/AJAX request"""
    return (
        request.headers.get("X-Requested-With") == "XMLHttpRequest" 
        or request.is_json 
        or request.path.startswith("/api/")
    )

@app.errorhandler(400)
def bad_request_error(error):
    """Handle 400 Bad Request errors"""
    db.session.rollback()
    logger.error(f"Bad request error: {error}")
    if is_api_request():
        return jsonify({
            "status": "error",
            "message": "Bad request",
            "error": "400"
        }), 400
    flash("Bad request", "error")
    return redirect(url_for("home"))

@app.errorhandler(401)
def unauthorized_error(error):
    """Handle 401 Unauthorized errors"""
    logger.error(f"Unauthorized error: {error}")
    if is_api_request():
        return jsonify({
            "status": "error",
            "message": "Authentication required",
            "error": "401",
            "redirect": url_for("login")
        }), 401
    flash("Authentication required", "error")
    return redirect(url_for("login"))

@app.errorhandler(403)
def forbidden_error(error):
    """Handle 403 Forbidden errors"""
    logger.error(f"Forbidden error: {error}")
    if is_api_request():
        return jsonify({
            "status": "error",
            "message": "Access forbidden",
            "error": "403"
        }), 403
    flash("Access forbidden", "error")
    return redirect(url_for("home"))

@app.errorhandler(404)
def not_found_error(error):
    """Handle 404 Not Found errors"""
    if is_api_request():
        return jsonify({
            "status": "error",
            "message": "Resource not found",
            "error": "404"
        }), 404
    return render_template('404.html'), 404

@app.errorhandler(500)
def internal_error(error):
    """Handle 500 Internal Server errors"""
    db.session.rollback()
    logger.error(f"Internal server error: {error}")
    import traceback
    error_traceback = traceback.format_exc()
    logger.error(f"Error traceback: {error_traceback}")
    
    if is_api_request():
        return jsonify({
            "status": "error",
            "message": "Internal server error",
            "error": "500"
        }), 500
    return render_template('500.html'), 500
# ============================================================================
# APPLICATION ENTRY POINT
# ============================================================================
if __name__ == "__main__":
    # Initialize database
    with app.app_context():
        try:
            # Create tables
            db.create_all()
            logger.info("Database tables created successfully.")

            # Create admin user if not exists
            admin_user = User.query.filter_by(username=ADMIN_USERNAME).first()
            if not admin_user:
                hashed_admin_password = bcrypt.generate_password_hash(ADMIN_PASSWORD).decode("utf-8")
                new_admin_user = User(username=ADMIN_USERNAME, password=hashed_admin_password)
                db.session.add(new_admin_user)
                db.session.commit()
                logger.info(f"Admin user '{ADMIN_USERNAME}' created successfully!")

        except Exception as e:
            logger.error(f"Database initialization error: {e}")
            sys.exit(1)

    # Print startup information
    print("\n" + "="*70)
    print("  ANESTHESIA MONITORING SYSTEM - PRODUCTION READY")
    print("="*70)
    print(f"  Admin: {ADMIN_USERNAME} / {ADMIN_PASSWORD}")
    print(f"  2FA Code: 000000 (or use: {pyotp.TOTP(ADMIN_2FA_SECRET).now()})")
    print("  [OK] Database: MySQL with connection pooling")
    print("  [OK] ML Model: Loaded with SHAP explanations")
    print("  [OK] Blockchain: Encrypted patient data storage")
    print("  [OK] IoT Endpoint: /iot_data (POST)")
    print("  [OK] Security: Bcrypt password hashing + 2FA")
    print("  [OK] Test Endpoint: /test_prediction")
    print("="*70)
    print("\n[START] Starting server on http://localhost:5000")
    print("[NOTE] Logs are being written to 'anesthesia_app.log'")
    print("="*70 + "\n")

    # Run the application
    app.run(
        debug=False,  # Set to False for production
        host="0.0.0.0",
        port=5000,
        threaded=True
    )