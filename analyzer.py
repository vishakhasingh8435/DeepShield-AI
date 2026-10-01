from PIL import Image
from transformers import pipeline
import os
import hashlib


# ============================================================
# DEEPSHIELD AI - IMAGE ANALYZER
# ============================================================

MODEL_WEIGHTS = {
    "dima806/ai_vs_human_generated_image_detection": 1.0,
    "Organika/sdxl-detector": 1.0,
}

_classifiers = {}


# ============================================================
# LOAD MODEL
# ============================================================


def calculate_sha256(path, chunk_size=8192):
    """Calculate the SHA-256 fingerprint of an image file."""
    sha256 = hashlib.sha256()
    with open(path, "rb") as file:
        for chunk in iter(lambda: file.read(chunk_size), b""):
            sha256.update(chunk)
    return sha256.hexdigest()

def get_classifier(model_id):
    if model_id not in _classifiers:
        print(f"Loading model: {model_id}")

        _classifiers[model_id] = pipeline(
            "image-classification",
            model=model_id,
            device=-1
        )

    return _classifiers[model_id]


# ============================================================
# IDENTIFY LABEL
# ============================================================

def kind(label):
    """
    Convert model labels into:
    ai / real / unknown
    """

    s = str(label).lower().strip()
    s = s.replace("_", " ")
    s = s.replace("-", " ")

    # AI / fake / generated labels
    ai_words = [
        "ai generated",
        "ai-generated",
        "generated",
        "synthetic",
        "artificial",
        "fake",
        "deepfake",
        "sdxl",
        "fake image"
    ]

    # Human / real labels
    real_words = [
        "human",
        "real",
        "authentic",
        "natural",
        "real image"
    ]

    for word in ai_words:
        if word in s:
            return "ai"

    for word in real_words:
        if word in s:
            return "real"

    return "unknown"


# ============================================================
# RUN ONE MODEL
# ============================================================

def single_model_scores(model_id, path):

    classifier = get_classifier(model_id)

    predictions = classifier(path, top_k=10)

    ai_score = 0.0
    real_score = 0.0

    for prediction in predictions:

        label = prediction["label"]
        score = float(prediction["score"])

        category = kind(label)

        if category == "ai":
            ai_score += score

        elif category == "real":
            real_score += score

    total = ai_score + real_score

    if total > 0:
        ai_probability = ai_score / total
        real_probability = real_score / total
    else:
        ai_probability = None
        real_probability = None

    return (
        ai_probability,
        real_probability,
        predictions
    )


# ============================================================
# AI DETECTION
# ============================================================

def ai_analysis(path):

    per_model = []

    model_results = []

    for model_id in MODEL_WEIGHTS.keys():

        try:

            ai_p, real_p, predictions = single_model_scores(
                model_id,
                path
            )

            result = {
                "model": model_id,
                "ai_probability": (
                    round(ai_p * 100, 2)
                    if ai_p is not None else None
                ),
                "real_probability": (
                    round(real_p * 100, 2)
                    if real_p is not None else None
                ),
                "raw_predictions": [
                    {
                        "label": prediction["label"],
                        "score": round(
                            float(prediction["score"]) * 100,
                            2
                        )
                    }
                    for prediction in predictions
                ]
            }

            per_model.append(result)

            if ai_p is not None and real_p is not None:

                model_results.append({
                    "model": model_id,
                    "ai": ai_p,
                    "real": real_p
                })

        except Exception as e:

            per_model.append({
                "model": model_id,
                "error": str(e)
            })


    # ========================================================
    # NO MODEL RESULT
    # ========================================================

    if not model_results:

        return {
            "models_used": list(MODEL_WEIGHTS.keys()),
            "ai_probability": None,
            "real_probability": None,
            "verdict": "AI result unavailable",
            "confidence": 0,
            "per_model_results": per_model
        }


    # ========================================================
    # GET MODEL RESULTS
    # ========================================================

    ai_values = [
        result["ai"]
        for result in model_results
    ]

    real_values = [
        result["real"]
        for result in model_results
    ]


    # ========================================================
    # IMPORTANT:
    #
    # DO NOT SIMPLY AVERAGE THE TWO MODELS.
    #
    # If one model strongly says AI and another strongly says
    # human, averaging them can create a misleading 50% result.
    # ========================================================

    strongest_ai = max(ai_values)
    strongest_real = max(real_values)

    average_ai = sum(ai_values) / len(ai_values)
    average_real = sum(real_values) / len(real_values)


    # ========================================================
    # DECISION LOGIC
    # ========================================================

    # Case 1:
    # At least one detector strongly identifies AI
    if strongest_ai >= 0.80:

        ai_probability = strongest_ai
        real_probability = 1 - ai_probability

        verdict = "Likely AI-generated"
        confidence = ai_probability


    # Case 2:
    # Both detectors strongly identify human
    elif all(value >= 0.80 for value in real_values):

        real_probability = strongest_real
        ai_probability = 1 - real_probability

        verdict = "Likely human/real"
        confidence = real_probability


    # Case 3:
    # Strong disagreement
    elif strongest_ai >= 0.60 and strongest_real >= 0.60:

        ai_probability = average_ai
        real_probability = average_real

        verdict = "Uncertain — models disagree"
        confidence = max(
            ai_probability,
            real_probability
        )


    # Case 4:
    # Moderate AI indication
    elif average_ai >= 0.50:

        ai_probability = average_ai
        real_probability = average_real

        verdict = "Possibly AI-generated"
        confidence = max(
            ai_probability,
            real_probability
        )


    # Case 5:
    # Moderate human indication
    elif average_real >= 0.50:

        real_probability = average_real
        ai_probability = average_ai

        verdict = "Possibly human/real"
        confidence = max(
            ai_probability,
            real_probability
        )


    # Case 6:
    # Everything else
    else:

        ai_probability = average_ai
        real_probability = average_real

        verdict = "Uncertain — inspect further"
        confidence = max(
            ai_probability,
            real_probability
        )


    # ========================================================
    # RETURN RESULT
    # ========================================================

    return {
        "models_used": list(MODEL_WEIGHTS.keys()),

        "ai_probability": round(
            ai_probability * 100,
            2
        ),

        "real_probability": round(
            real_probability * 100,
            2
        ),

        "verdict": verdict,
        "security": {
            "hash_algorithm": "SHA-256",
            "sha256": sha256_hash,
            "integrity_status": "Baseline fingerprint recorded"
        },

        "confidence": round(
            confidence * 100,
            2
        ),

        "per_model_results": per_model
    }


# ============================================================
# METADATA
# ============================================================

def metadata(img):

    d = {
        str(k): str(v)
        for k, v in img.getexif().items()
    }

    return {
        "exif_found": bool(d),
        "creator": d.get("315", "Not available"),
        "software": d.get("305", "Not available"),
        "description": d.get("270", "Not available"),
        "camera_make": d.get("271", "Not available"),
        "camera_model": d.get("272", "Not available"),
        "field_count": len(d)
    }


# ============================================================
# FORENSICS
# ============================================================

def forensics(img, metadata_info):

    indicators = []
    score = 0

    if not metadata_info["exif_found"]:

        indicators.append({
            "severity": "info",
            "title": "No EXIF metadata",
            "detail": (
                "Common after exports, screenshots, "
                "privacy stripping or generation; "
                "not proof of AI."
            )
        })

        score += 8


    if img.format == "PNG":

        indicators.append({
            "severity": "info",
            "title": "PNG format",
            "detail": (
                "PNG is common for graphics and screenshots; "
                "format alone does not indicate AI."
            )
        })

        score += 3


    if img.width >= 2000 and img.height >= 2000:

        indicators.append({
            "severity": "info",
            "title": "High resolution",
            "detail": (
                "High resolution detected; resolution alone "
                "is not evidence of synthetic content."
            )
        })


    if metadata_info["software"] != "Not available":

        indicators.append({
            "severity": "medium",
            "title": "Software metadata found",
            "detail": metadata_info["software"]
        })

        score += 5


    return min(score, 30), indicators


# ============================================================
# COMPLETE IMAGE ANALYSIS
# ============================================================

def analyze_image(path):
    sha256_hash = calculate_sha256(path)

    img = Image.open(path)

    img.load()

    metadata_info = metadata(img)

    forensic_score, indicators = forensics(
        img,
        metadata_info
    )

    ai = ai_analysis(path)

    ai_probability = ai["ai_probability"]


    # ========================================================
    # OVERALL RISK
    # ========================================================

    if ai_probability is None:

        overall_score = forensic_score

        overall_label = "AI model result unavailable"


    elif ai_probability >= 70:

        overall_score = round(
            ai_probability * 0.85 +
            forensic_score * 0.15
        )

        overall_label = "High likelihood of AI-generated content"


    elif ai_probability >= 40:

        overall_score = round(
            ai_probability * 0.85 +
            forensic_score * 0.15
        )

        overall_label = "Moderate likelihood of AI-generated content"


    elif ai_probability <= 15:

        overall_score = round(
            ai_probability * 0.85 +
            forensic_score * 0.15
        )

        overall_label = "Low likelihood of AI-generated content"


    else:

        overall_score = round(
            ai_probability * 0.85 +
            forensic_score * 0.15
        )

        overall_label = "Uncertain — inspect further"


    # ========================================================
    # FINAL RESULT
    # ========================================================

    return {

        "verdict": overall_label,

        "risk_score": max(
            0,
            min(100, overall_score)
        ),

        "ai_detection": ai,

        "image": {
            "width": img.width,
            "height": img.height,
            "format": img.format or "Unknown",
            "mode": img.mode,
            "file_size_kb": round(
                os.path.getsize(path) / 1024,
                2
            )
        },

        "provenance": metadata_info,

        "forensics": {
            "supporting_score": forensic_score,
            "indicators": indicators
        },

        "disclaimer": (
            "AI-image detection is probabilistic. "
            "Newer generators, edits, compression and "
            "image transformations can cause false "
            "positives or false negatives."
        )
    }