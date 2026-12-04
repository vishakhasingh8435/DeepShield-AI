from flask import Flask, render_template, request, jsonify, send_file, send_from_directory
from werkzeug.utils import secure_filename
from analyzer import analyze_image
import os, uuid, json
from datetime import datetime, timezone

app = Flask(__name__)
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
REPORT_FOLDER = os.path.join(BASE_DIR, "reports")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(REPORT_FOLDER, exist_ok=True)

app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024
ALLOWED = {"png", "jpg", "jpeg", "webp"}


@app.errorhandler(413)
def file_too_large(_err):
    return jsonify(error="File exceeds the 16 MB maximum upload size."), 413

def allowed_file(name):
    return "." in name and name.rsplit(".", 1)[1].lower() in ALLOWED

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/uploads/<filename>")
def get_upload(filename):
    return send_from_directory(UPLOAD_FOLDER, secure_filename(filename))

@app.route("/analyze", methods=["POST"])
def analyze():
    if "image" not in request.files:
        return jsonify(error="No image was uploaded."), 400
    file = request.files["image"]
    if not file.filename:
        return jsonify(error="Please choose an image."), 400
    if not allowed_file(file.filename):
        return jsonify(error="Allowed formats: PNG, JPG, JPEG, WEBP."), 400

    ext = file.filename.rsplit(".", 1)[1].lower()
    safe_name = secure_filename(file.filename) or f"evidence.{ext}"
    unique_name = f"{uuid.uuid4().hex}.{ext}"
    path = os.path.join(UPLOAD_FOLDER, unique_name)
    file.save(path)

    try:
        result = analyze_image(path)
        case_id = f"DS-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:8].upper()}"
        timestamp_iso = datetime.now(timezone.utc).isoformat()
        
        result["filename"] = safe_name
        result["case_id"] = case_id
        result["analyzed_at"] = timestamp_iso
        result["image_url"] = f"/uploads/{unique_name}"
        
        # Update chain of custody in digital evidence
        if "digital_evidence" in result and "chain_of_custody" in result["digital_evidence"]:
            result["digital_evidence"]["chain_of_custody"]["case_id"] = case_id
            result["digital_evidence"]["chain_of_custody"]["acquisition_timestamp"] = timestamp_iso
            result["digital_evidence"]["chain_of_custody"]["original_filename"] = safe_name

        rid = uuid.uuid4().hex
        rp = os.path.join(REPORT_FOLDER, f"{rid}.json")
        with open(rp, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2)

        result["report_id"] = rid
        return jsonify(result)

    except Exception as e:
        if os.path.exists(path):
            try:
                os.remove(path)
            except OSError:
                pass
        return jsonify(
            error=str(e),
            hint="Ensure the image is a valid, uncorrupted image file. The AI ensemble runs locally with pre-cached weights."
        ), 500

@app.route("/report/<rid>")
def report(rid):
    path = os.path.join(REPORT_FOLDER, f"{secure_filename(rid)}.json")
    if not os.path.exists(path):
        return jsonify(error="Report not found."), 404
    return send_file(path, as_attachment=True, download_name=f"deepshield_evidence_{rid[:8]}.json")

if __name__ == "__main__":
    app.run(debug=True, use_reloader=False)
