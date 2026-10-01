from flask import Flask, render_template, request, jsonify, send_file
from werkzeug.utils import secure_filename
from analyzer import analyze_image
import os, uuid, json
from datetime import datetime, timezone

app = Flask(__name__)
UPLOAD_FOLDER, REPORT_FOLDER = "uploads", "reports"
os.makedirs(UPLOAD_FOLDER, exist_ok=True); os.makedirs(REPORT_FOLDER, exist_ok=True)
app.config["MAX_CONTENT_LENGTH"] = 12 * 1024 * 1024
ALLOWED = {"png", "jpg", "jpeg", "webp"}

def allowed_file(name): return "." in name and name.rsplit(".",1)[1].lower() in ALLOWED

@app.route("/")
def index(): return render_template("index.html")

@app.route("/analyze", methods=["POST"])
def analyze():
    if "image" not in request.files: return jsonify(error="No image was uploaded."), 400
    file=request.files["image"]
    if not file.filename: return jsonify(error="Please choose an image."), 400
    if not allowed_file(file.filename): return jsonify(error="Allowed formats: PNG, JPG, JPEG, WEBP."), 400
    ext=file.filename.rsplit(".",1)[1].lower(); safe=secure_filename(file.filename)
    path=os.path.join(UPLOAD_FOLDER, f"{uuid.uuid4().hex}.{ext}"); file.save(path)
    try:
        result=analyze_image(path); result["filename"]=safe
        case_id = f"DS-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:8].upper()}"
        result["case_id"] = case_id
        result["analyzed_at"]=datetime.now(timezone.utc).isoformat()
        rid=uuid.uuid4().hex; rp=os.path.join(REPORT_FOLDER, rid+".json")
        with open(rp,"w",encoding="utf-8") as f: json.dump(result,f,indent=2)
        result["report_id"]=rid; return jsonify(result)
    except Exception as e:
        return jsonify(error=str(e), hint="The first AI analysis needs internet access to download the models (about 2 models, ~350MB total)."), 500

@app.route("/report/<rid>")
def report(rid):
    path=os.path.join(REPORT_FOLDER, f"{secure_filename(rid)}.json")
    if not os.path.exists(path): return jsonify(error="Report not found."),404
    return send_file(path, as_attachment=True, download_name="deepshield_report.json")

if __name__ == "__main__": app.run(debug=True)
