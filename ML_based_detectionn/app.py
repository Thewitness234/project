import os
import uuid
import joblib
import warnings
import pandas as pd
warnings.filterwarnings("ignore")

from flask import Flask, request, render_template, redirect, url_for
from feature_extraction import extract_features, get_suspicious_flags, compute_suspicious_score

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 50 * 1024 * 1024  # 50MB max upload

# Always load the model relative to this file's location
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
model = joblib.load(os.path.join(BASE_DIR, "malwareclassifier-V2.pkl"))

@app.route("/", methods=["GET"])
def index():
    return render_template("index.html", result=None)

@app.route("/analyze", methods=["POST"])
def analyze():
    file = request.files.get("file")
    if not file or file.filename == "":
        return redirect(url_for("index"))

    tmp_path = f"/tmp/{uuid.uuid4().hex}_{file.filename}"
    file.save(tmp_path)

    try:
        df = extract_features(tmp_path)

        # Model prediction + probability
        proba            = model.predict_proba(df)[0]   # [P(benign), P(malware)]
        malware_prob     = round(float(proba[1]) * 100, 1)
        prediction       = "Malware" if proba[1] >= 0.5 else "Benign"
        model_confidence = malware_prob if prediction == "Malware" else round(float(proba[0]) * 100, 1)

        # Feature analysis — always run regardless of prediction
        features_dict    = df.iloc[0].to_dict()
        suspicious_flags = get_suspicious_flags(features_dict)
        suspicious_score = compute_suspicious_score(features_dict)

        # Clean feature values for display
        clean_features = {}
        for k, v in features_dict.items():
            if isinstance(v, float):
                clean_features[k] = round(v, 4)
            else:
                clean_features[k] = v

        result = {
            "type":                 "file",
            "file_name":            file.filename,
            "prediction":           prediction,
            "malware_probability":  malware_prob,
            "model_confidence":     model_confidence,
            "suspicious_score":     suspicious_score,
            "suspicious_flags":     suspicious_flags,
            "features":             clean_features,
            "scan_id":              uuid.uuid4().hex[:12].upper(),
        }

    except Exception as e:
        result = {
            "type":    "error",
            "message": str(e),
        }

    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)

    return render_template("index.html", result=result)

if __name__ == "__main__":
    app.run(debug=True)
