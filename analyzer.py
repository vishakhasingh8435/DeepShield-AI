import os
import io
import re
import socket
import hashlib
import base64
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
import numpy as np
from PIL import Image, ImageChops, ImageEnhance, ImageOps, ExifTags
from transformers import pipeline, AutoImageProcessor, AutoModelForImageClassification

# ============================================================
# DEEPSHIELD AI - ADVANCED FORENSICS & IMAGE INTEGRITY ENGINE
# ============================================================

MODEL_WEIGHTS = {
    "Ateeqq/ai-vs-human-image-detector": 2.0,
    "dima806/ai_vs_human_generated_image_detection": 1.5,
    "Organika/sdxl-detector": 1.0,
}

_classifiers = {}
_unavailable_models = {}


# ============================================================
# 1. DIGITAL EVIDENCE ANALYSIS: CRYPTOGRAPHIC HASHING & INTEGRITY
# ============================================================

def calculate_hashes(path, chunk_size=65536):
    """
    Generate multiple cryptographic hashes for digital evidence chain of custody.
    Standard forensic acquisition requires MD5, SHA-1, and SHA-256 baselines.
    """
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()

    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(chunk_size), b""):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)

    return {
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
        "integrity_status": "Verified Cryptographic Baseline Established"
    }


def inspect_container(path, img):
    """
    Deep digital evidence inspection of file binary header (magic numbers),
    MIME signature consistency, dimensions, and color space.
    Detects extension spoofing and container tampering.
    """
    file_size_bytes = os.path.getsize(path)
    file_size_kb = round(file_size_bytes / 1024, 2)
    file_size_mb = round(file_size_bytes / (1024 * 1024), 3)

    with open(path, "rb") as f:
        header_bytes = f.read(16)

    magic_hex = header_bytes[:8].hex().upper()
    detected_mime = "unknown"
    header_verified = False

    if header_bytes.startswith(b"\xff\xd8\xff"):
        detected_mime = "image/jpeg"
        header_verified = True
    elif header_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        detected_mime = "image/png"
        header_verified = True
    elif header_bytes.startswith(b"RIFF") and b"WEBP" in header_bytes[:16]:
        detected_mime = "image/webp"
        header_verified = True
    elif header_bytes.startswith(b"GIF87a") or header_bytes.startswith(b"GIF89a"):
        detected_mime = "image/gif"
        header_verified = True
    elif header_bytes.startswith(b"BM"):
        detected_mime = "image/bmp"
        header_verified = True
    elif header_bytes.startswith(b"II*\x00") or header_bytes.startswith(b"MM\x00*"):
        detected_mime = "image/tiff"
        header_verified = True

    ext = os.path.splitext(path)[1].lower().replace(".", "")
    expected_exts = {
        "image/jpeg": ["jpg", "jpeg", "jpe"],
        "image/png": ["png"],
        "image/webp": ["webp"],
        "image/gif": ["gif"],
        "image/bmp": ["bmp"],
        "image/tiff": ["tif", "tiff"]
    }

    extension_matches_header = ext in expected_exts.get(detected_mime, [])

    total_pixels = img.width * img.height
    megapixels = round(total_pixels / 1_000_000, 2)
    aspect_ratio = f"{round(img.width / max(1, img.height), 2)}:1"

    return {
        "file_size_bytes": file_size_bytes,
        "file_size_kb": file_size_kb,
        "file_size_mb": file_size_mb,
        "header_magic_bytes": magic_hex,
        "detected_mime": detected_mime,
        "file_extension": ext,
        "extension_matches_header": extension_matches_header,
        "header_verified": header_verified,
        "width": img.width,
        "height": img.height,
        "megapixels": megapixels,
        "aspect_ratio": aspect_ratio,
        "color_mode": img.mode,
        "bits_per_channel": 8 if img.mode in ("RGB", "RGBA", "L") else 16
    }


def _format_meta_value(value):
    """Format EXIF/metadata values cleanly for JSON serialization and display."""
    if isinstance(value, bytes):
        for enc in ("utf-8", "latin-1"):
            try:
                cleaned = value.replace(b"ASCII\x00\x00\x00", b"").replace(b"\x00", b"").decode(enc, errors="ignore").strip()
                if cleaned:
                    return cleaned
            except Exception:
                pass
        return value.hex()[:64]
    return str(value).strip()


def extract_xmp_and_c2pa(path, img):
    """
    Inspects raw container bytes and Pillow info for XMP XML metadata
    and C2PA / JUMBF Content Credentials manifests.
    """
    xmp_fields = {}
    c2pa_detected = False
    c2pa_markers = []
    digital_source_type = "Not specified"

    raw_bytes = b""
    if path and os.path.exists(path):
        try:
            with open(path, "rb") as f:
                raw_bytes = f.read(8 * 1024 * 1024)
        except OSError:
            raw_bytes = b""

    # Collect XMP XML candidate blobs from Pillow info or raw file bytes
    xmp_blobs = []
    if getattr(img, "info", None):
        for k, v in img.info.items():
            if "xmp" in str(k).lower():
                if isinstance(v, bytes):
                    xmp_blobs.append(v.decode("utf-8", errors="ignore"))
                elif isinstance(v, str):
                    xmp_blobs.append(v)

    if raw_bytes:
        start = raw_bytes.find(b"<x:xmpmeta")
        if start != -1:
            end = raw_bytes.find(b"</x:xmpmeta>", start)
            if end != -1:
                xmp_blobs.append(raw_bytes[start:end + 12].decode("utf-8", errors="ignore"))

        # Check binary JUMBF / C2PA signatures (JPEG APP11, PNG caBX, generic c2pa URN)
        lower_bytes = raw_bytes.lower()
        if b"c2pa" in lower_bytes or b"jumb" in lower_bytes or b"cabx" in lower_bytes:
            if b"c2pa" in lower_bytes or b"contentauth" in lower_bytes or b"c2pa.assertions" in lower_bytes:
                c2pa_detected = True
                for kw, label in [
                    (b"openai", "OpenAI"),
                    (b"dall-e", "DALL-E"),
                    (b"adobe", "Adobe"),
                    (b"firefly", "Adobe Firefly"),
                    (b"google", "Google"),
                    (b"imagen", "Google Imagen"),
                    (b"truepic", "Truepic"),
                    (b"leica", "Leica"),
                    (b"sony", "Sony"),
                    (b"trainedalgorithmicmedia", "TrainedAlgorithmicMedia"),
                    (b"compositewithtrainedalgorithmicmedia", "CompositeWithTrainedAlgorithmicMedia"),
                    (b"digitalcapture", "DigitalCapture"),
                ]:
                    if kw in lower_bytes and label not in c2pa_markers:
                        c2pa_markers.append(label)

    for blob in xmp_blobs:
        if "<!ENTITY" in blob.upper() or "<!DOCTYPE" in blob.upper():
            continue
        try:
            root = ET.fromstring(blob)
            for elem in root.iter():
                tag_short = elem.tag.split("}")[-1]
                for attr_k, attr_v in elem.attrib.items():
                    attr_short = attr_k.split("}")[-1]
                    if attr_short in ("CreatorTool", "Software", "SoftwareAgent", "DigitalSourceType", "creator", "format") and attr_v.strip():
                        xmp_fields[attr_short] = attr_v.strip()[:250]
                if elem.text and elem.text.strip():
                    if tag_short in ("CreatorTool", "Software", "SoftwareAgent", "DigitalSourceType", "li", "description") and len(xmp_fields) < 20:
                        key_name = tag_short if tag_short != "li" else "Item"
                        if key_name not in xmp_fields:
                            xmp_fields[key_name] = elem.text.strip()[:250]
        except ET.ParseError:
            for key_name in ("CreatorTool", "SoftwareAgent", "DigitalSourceType", "Software"):
                m = re.search(rf"{key_name}[^>]*>([^<]+)<", blob)
                if m and m.group(1).strip():
                    xmp_fields[key_name] = m.group(1).strip()[:250]

    dst = xmp_fields.get("DigitalSourceType", "")
    if dst:
        digital_source_type = dst.split("/")[-1]
    elif any("TrainedAlgorithmicMedia" in m for m in c2pa_markers):
        digital_source_type = "trainedAlgorithmicMedia"
    elif any("CompositeWithTrainedAlgorithmicMedia" in m for m in c2pa_markers):
        digital_source_type = "compositeWithTrainedAlgorithmicMedia"
    elif any("DigitalCapture" in m for m in c2pa_markers):
        digital_source_type = "digitalCapture"

    if c2pa_detected:
        c2pa_details = (
            f"C2PA manifest detected ({', '.join(c2pa_markers)})"
            if c2pa_markers else "C2PA / JUMBF provenance signature detected"
        )
    else:
        c2pa_details = "No C2PA Content Credentials embedded"

    return {
        "xmp_found": bool(xmp_blobs) or bool(xmp_fields),
        "xmp_fields": xmp_fields,
        "c2pa_detected": c2pa_detected,
        "c2pa_markers": c2pa_markers,
        "c2pa_details": c2pa_details,
        "digital_source_type": digital_source_type,
    }


def extract_comprehensive_metadata(img, path=None):
    """
    Extracts all available EXIF tags, PNG/WebP text chunks, XMP, C2PA markers,
    GPS telemetry, camera parameters, and inspects for editing/AI software traces.
    """
    raw_exif = {}
    gps_info = {}
    software_flags = []

    try:
        exif = img.getexif()
        if exif:
            for tag_id, value in exif.items():
                tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                val_str = _format_meta_value(value)
                if val_str:
                    raw_exif[tag_name] = val_str

            # Check IFD sub-exif if available
            try:
                for ifd_id in (ExifTags.IFD.Exif, ExifTags.IFD.GPSInfo):
                    try:
                        ifd_data = exif.get_ifd(ifd_id)
                        if ifd_id == ExifTags.IFD.GPSInfo:
                            for gps_tag, gps_val in ifd_data.items():
                                g_name = ExifTags.GPSTAGS.get(gps_tag, str(gps_tag))
                                gps_info[g_name] = _format_meta_value(gps_val)
                        else:
                            for sub_tag, sub_val in ifd_data.items():
                                s_name = ExifTags.TAGS.get(sub_tag, str(sub_tag))
                                raw_exif[s_name] = _format_meta_value(sub_val)
                    except Exception:
                        pass
            except Exception:
                pass
    except Exception:
        pass

    # Also inspect container text chunks (e.g., PNG tEXt/iTXt chunks used by SD/ComfyUI/Midjourney/Adobe)
    text_chunks = {}
    if getattr(img, "info", None):
        skip_keys = {"icc_profile", "exif", "jfif", "jfif_version", "jfif_unit", "jfif_density", "dpi", "progressive", "progression"}
        for k, v in img.info.items():
            if k in skip_keys:
                continue
            val_str = _format_meta_value(v)
            if val_str:
                text_chunks[str(k)] = val_str[:500]
                if str(k) not in raw_exif:
                    raw_exif[f"Info:{k}"] = val_str[:300]

    # Inspect XMP & C2PA Content Credentials
    xmp_c2pa = extract_xmp_and_c2pa(path, img)
    for k, v in xmp_c2pa["xmp_fields"].items():
        if f"XMP:{k}" not in raw_exif:
            raw_exif[f"XMP:{k}"] = v

    # Inspect software and signature fields for manipulation or generator signatures
    known_editing_tools = {
        "photoshop": "Adobe Photoshop",
        "lightroom": "Adobe Lightroom",
        "adobe firefly": "Adobe Firefly",
        "gimp": "GIMP",
        "canva": "Canva",
        "snapseed": "Snapseed",
        "picsart": "PicsArt",
        "pixlr": "Pixlr",
        "affinity": "Affinity",
        "coreldraw": "CorelDRAW",
        "paint.net": "Paint.NET",
        "procreate": "Procreate",
        "midjourney": "Midjourney",
        "stable diffusion": "Stable Diffusion",
        "dall-e": "DALL-E",
        "openai": "OpenAI",
        "novelai": "NovelAI",
        "comfyui": "ComfyUI",
        "automatic1111": "Automatic1111",
        "invokeai": "InvokeAI",
        "ideogram": "Ideogram",
        "leonardo": "Leonardo AI",
        "imagen": "Imagen",
        "flux": "Flux",
        "faceapp": "FaceApp",
        "remini": "Remini",
        "deepfacelab": "DeepFaceLab",
    }

    software_field = raw_exif.get("Software", text_chunks.get("Software", xmp_c2pa["xmp_fields"].get("CreatorTool", "")))
    description_field = raw_exif.get("ImageDescription", text_chunks.get("Description", ""))
    comment_field = raw_exif.get("UserComment", text_chunks.get("Comment", ""))
    chunk_blob = " ".join(f"{k} {v}" for k, v in text_chunks.items())
    xmp_blob = " ".join(f"{k} {v}" for k, v in xmp_c2pa["xmp_fields"].items())
    c2pa_blob = " ".join(xmp_c2pa["c2pa_markers"])
    combined_meta_text = f"{software_field} {description_field} {comment_field} {chunk_blob} {xmp_blob} {c2pa_blob}".lower()

    for tool_key, display_name in known_editing_tools.items():
        if tool_key in combined_meta_text and display_name not in software_flags:
            software_flags.append(display_name)

    if "trainedalgorithmicmedia" in xmp_c2pa["digital_source_type"].lower():
        if "C2PA TrainedAlgorithmicMedia" not in software_flags:
            software_flags.append("C2PA TrainedAlgorithmicMedia")

    # PNG generation parameter keys (e.g., Automatic1111 'parameters', ComfyUI 'prompt'/'workflow')
    if any(k.lower() in ("parameters", "prompt", "workflow") for k in text_chunks):
        if "Generative Pipeline Metadata" not in software_flags:
            software_flags.append("Generative Pipeline Metadata")

    # Assess metadata richness and authenticity
    exif_found = bool(raw_exif)
    camera_make = raw_exif.get("Make", "Not specified")
    camera_model = raw_exif.get("Model", "Not specified")
    lens_model = raw_exif.get("LensModel", "Not specified")
    iso = raw_exif.get("ISOSpeedRatings", raw_exif.get("PhotographicSensitivity", "Not recorded"))
    exposure_time = raw_exif.get("ExposureTime", "Not recorded")
    f_number = raw_exif.get("FNumber", "Not recorded")
    focal_length = raw_exif.get("FocalLength", "Not recorded")
    date_original = raw_exif.get("DateTimeOriginal", raw_exif.get("DateTime", "Not recorded"))
    artist = raw_exif.get("Artist", "Not specified")

    if not exif_found:
        provenance_rating = "Metadata Stripped / Absent"
        provenance_note = "Common in online platforms, messaging exports, screenshots, and synthetic generators. Neutral evidentiary weight."
    elif software_flags:
        provenance_rating = "Editing/Generation Software Footprint Detected"
        provenance_note = f"Identified software traces: {', '.join(software_flags)}. Indicates post-capture modification or synthetic pipeline."
    elif camera_make != "Not specified" and iso != "Not recorded":
        provenance_rating = "Authentic Hardware Camera Footprint"
        provenance_note = "Valid camera device telemetry, exposure parameters, and optical sensor data present."
    else:
        provenance_rating = "Partial Metadata Present"
        provenance_note = "Some EXIF fields recorded, but complete optical telemetry is missing."

    return {
        "exif_found": exif_found,
        "total_fields_extracted": len(raw_exif),
        "camera_make": camera_make,
        "camera_model": camera_model,
        "lens_model": lens_model,
        "iso": iso,
        "exposure_time": exposure_time,
        "f_number": f_number,
        "focal_length": focal_length,
        "date_original": date_original,
        "artist_creator": artist,
        "software": software_field if software_field else "None detected",
        "software_tampering_flags": software_flags,
        "has_gps": bool(gps_info),
        "gps_info": gps_info,
        "provenance_rating": provenance_rating,
        "provenance_note": provenance_note,
        "xmp_found": xmp_c2pa["xmp_found"],
        "c2pa_detected": xmp_c2pa["c2pa_detected"],
        "c2pa_details": xmp_c2pa["c2pa_details"],
        "digital_source_type": xmp_c2pa["digital_source_type"],
        "raw_exif": {k: v for i, (k, v) in enumerate(raw_exif.items()) if i < 40}
    }


# ============================================================
# 2. EXPLAINABLE IMAGE FORGERY DETECTION MODULE
# ============================================================

def error_level_analysis(img, quality=90, scale=18):
    """
    Error Level Analysis (ELA):
    Re-compresses an image at a known JPEG compression rate (90%) and calculates
    the pixel error difference against the input image.
    In an unmodified image, all regions compress at uniform error levels.
    Spliced, copy-moved, or inpainted elements exhibit distinct compression
    error gradients, producing high-contrast signatures in the ELA residual.
    """
    rgb_img = img.convert("RGB")

    # In-memory JPEG recompression
    buf = io.BytesIO()
    rgb_img.save(buf, "JPEG", quality=quality)
    buf.seek(0)
    recompressed = Image.open(buf)

    # Pixel difference
    diff = ImageChops.difference(rgb_img, recompressed)
    diff_arr = np.array(diff, dtype=np.float32)

    mean_error = float(np.mean(diff_arr))
    max_error = float(np.max(diff_arr))
    std_error = float(np.std(diff_arr))

    # Calculate high-error anomaly coverage
    # In consistent images, error distribution is tight. Anomalies exceed mean + 2.5*std
    anomaly_threshold = max(12.0, mean_error + 2.5 * std_error)
    high_error_mask = np.any(diff_arr > anomaly_threshold, axis=-1)
    total_pixels = diff_arr.shape[0] * diff_arr.shape[1]
    anomaly_pixel_count = int(np.sum(high_error_mask))
    anomaly_ratio_pct = round((anomaly_pixel_count / max(1, total_pixels)) * 100, 2)

    # Generate high-contrast False-Color Forensic ELA Heatmap
    # Amplify the difference to make subtle compression discrepancies human-inspectable
    scaled_diff = np.clip(diff_arr * scale, 0, 255).astype(np.uint8)
    
    # Create vivid forensic visual overlay:
    # Low error = Dark Navy/Black, Mid = Electric Cyan, High = Neon Yellow/Red
    lum = np.mean(scaled_diff, axis=2) / 255.0
    r_chan = np.clip((lum - 0.45) * 2.2 * 255, 0, 255).astype(np.uint8)
    g_chan = np.clip((1.0 - np.abs(lum - 0.5) * 2.0) * 240, 0, 255).astype(np.uint8)
    b_chan = np.clip((0.6 - lum) * 1.8 * 255 + (lum < 0.2) * 50, 0, 255).astype(np.uint8)
    
    ela_overlay = np.stack([r_chan, g_chan, b_chan], axis=-1)
    ela_pil = Image.fromarray(ela_overlay)

    # Optimize thumbnail resolution for fast frontend delivery
    ela_preview = ela_pil.copy()
    ela_preview.thumbnail((900, 900), Image.Resampling.LANCZOS)
    out_buf = io.BytesIO()
    ela_preview.save(out_buf, format="PNG")
    ela_base64 = f"data:image/png;base64,{base64.b64encode(out_buf.getvalue()).decode('utf-8')}"

    # ELA Assessment & Explainability
    if anomaly_ratio_pct > 15.0 or (max_error > 80 and anomaly_ratio_pct > 8.0):
        ela_verdict = "Suspicious Compression Discrepancies"
        ela_severity = "high"
        ela_explanation = (
            f"Detected {anomaly_ratio_pct}% of the image exhibiting statistically divergent error levels "
            f"(mean error: {round(mean_error, 2)}, max error: {round(max_error, 2)}). "
            f"This indicates localized post-save splicing, copy-move insertion, or targeted digital tampering."
        )
    elif anomaly_ratio_pct > 6.0:
        ela_verdict = "Moderate Compression Variance"
        ela_severity = "medium"
        ela_explanation = (
            f"Detected moderate localized error variance ({anomaly_ratio_pct}% anomaly ratio). "
            "May indicate subtle editing, text/graphic overlay, or multiple re-compression passes."
        )
    else:
        ela_verdict = "Uniform Compression Grid"
        ela_severity = "low"
        ela_explanation = (
            f"Error levels are uniformly distributed across the image (anomaly ratio: {anomaly_ratio_pct}%, "
            f"mean error: {round(mean_error, 2)}). Consistent with a single-source original capture or full-frame generation."
        )

    return {
        "mean_error": round(mean_error, 2),
        "max_error": round(max_error, 2),
        "std_error": round(std_error, 2),
        "anomaly_ratio_pct": anomaly_ratio_pct,
        "ela_verdict": ela_verdict,
        "ela_severity": ela_severity,
        "ela_explanation": ela_explanation,
        "ela_heatmap": ela_base64
    }


def noise_residual_analysis(img):
    """
    Sensor Pattern Noise / High-Frequency Residual Inconsistency:
    Authentic digital cameras impart a continuous, uniform sensor pattern noise across
    the imaging array. Spliced objects, digital retouching, and AI inpainting disturb
    this noise distribution, leading to localized noise inconsistencies.
    Extracts edge-suppressed Immerkaer 3x3 high-pass noise residuals and evaluates
    spatial noise floor dispersion across grid blocks.
    """
    gray = np.array(img.convert("L"), dtype=np.float32)
    h, w = gray.shape

    if h < 48 or w < 48:
        return {
            "mean_noise_variance": 0.0,
            "variance_dispersion_cv": 0.0,
            "inconsistent_block_pct": 0.0,
            "noise_verdict": "Image too small for noise distribution mapping",
            "noise_severity": "info",
            "noise_explanation": "Insufficient spatial resolution to compute multi-block noise residuals.",
            "noise_heatmap": None
        }

    # Immerkaer 3x3 zero-mean noise estimation operator (suppresses linear gradients)
    imm = np.abs(
        4.0 * gray[1:-1, 1:-1]
        - 2.0 * (gray[:-2, 1:-1] + gray[2:, 1:-1] + gray[1:-1, :-2] + gray[1:-1, 2:])
        + (gray[:-2, :-2] + gray[:-2, 2:] + gray[2:, :-2] + gray[2:, 2:])
    )

    # Local gradient magnitude to exclude strong structural edges from sensor noise floor
    gx = 0.5 * (gray[1:-1, 2:] - gray[1:-1, :-2])
    gy = 0.5 * (gray[2:, 1:-1] - gray[:-2, 1:-1])
    grad = np.hypot(gx, gy)

    g_med = float(np.median(grad))
    g_mad = float(np.median(np.abs(grad - g_med))) * 1.4826
    edge_thresh = max(8.0, g_med + 2.5 * g_mad)
    smooth_mask = grad <= edge_thresh

    # Block partitioning
    block_size = 32 if min(h, w) >= 640 else 16
    grid_h = imm.shape[0] // block_size
    grid_w = imm.shape[1] // block_size

    if grid_h > 1 and grid_w > 1:
        cropped_imm = imm[:grid_h * block_size, :grid_w * block_size]
        cropped_mask = smooth_mask[:grid_h * block_size, :grid_w * block_size]
        blocks_imm = cropped_imm.reshape(grid_h, block_size, grid_w, block_size).swapaxes(1, 2)
        blocks_mask = cropped_mask.reshape(grid_h, block_size, grid_w, block_size).swapaxes(1, 2)

        block_noise = np.zeros((grid_h, grid_w), dtype=np.float32)
        valid_blocks = np.zeros((grid_h, grid_w), dtype=bool)
        scale = float(np.sqrt(np.pi / 2.0) / 6.0)
        min_smooth_px = max(16, (block_size * block_size) // 4)

        for i in range(grid_h):
            for j in range(grid_w):
                m = blocks_mask[i, j]
                vals = blocks_imm[i, j]
                if int(np.sum(m)) >= min_smooth_px:
                    sub = np.sort(vals[m])
                    keep = max(4, int(len(sub) * 0.90))
                    block_noise[i, j] = float(np.mean(sub[:keep])) * scale
                    valid_blocks[i, j] = True
                else:
                    sub = np.sort(vals.ravel())
                    keep = max(4, int(len(sub) * 0.75))
                    block_noise[i, j] = float(np.mean(sub[:keep])) * scale

        eval_vals = block_noise[valid_blocks] if int(np.sum(valid_blocks)) >= 4 else block_noise.ravel()
        med_noise = float(np.median(eval_vals))
        mad_noise = float(np.median(np.abs(eval_vals - med_noise))) * 1.4826
        mean_var = float(np.mean(eval_vals))
        std_var = float(np.std(eval_vals))

        # Stabilized dispersion CV prevents zero-division spikes on heavily compressed images
        cv = float(std_var / (mean_var + 0.15))

        # Flag outlier blocks deviating significantly from global median noise floor
        tol = max(3.5 * mad_noise, 0.80 * med_noise, 0.55)
        outlier_blocks = np.abs(block_noise - med_noise) > tol
        if int(np.sum(valid_blocks)) >= 4:
            inconsistent_pct = round(float((np.sum(outlier_blocks & valid_blocks) / np.sum(valid_blocks)) * 100), 2)
        else:
            inconsistent_pct = round(float((np.sum(outlier_blocks) / block_noise.size) * 100), 2)

        # Generate Noise Distribution Heatmap
        lo, hi = float(np.percentile(block_noise, 2)), float(np.percentile(block_noise, 98))
        span = max(hi - lo, 0.25)
        norm_var = np.clip((block_noise - lo) / span * 255.0, 0, 255).astype(np.uint8)
        norm_img = Image.fromarray(norm_var).resize((min(w, 500), min(h, 500)), Image.Resampling.NEAREST)

        # False color map (Deep Blue = low noise/smooth, Cyan = standard, Amber/Red = intense noise)
        v_arr = np.array(norm_img, dtype=np.float32) / 255.0
        r_c = np.clip(v_arr * 255 * 1.6, 0, 255).astype(np.uint8)
        g_c = np.clip((1.0 - np.abs(v_arr - 0.5) * 2.0) * 255, 0, 255).astype(np.uint8)
        b_c = np.clip((1.0 - v_arr) * 255 * 1.3, 0, 255).astype(np.uint8)
        noise_rgb = np.stack([r_c, g_c, b_c], axis=-1)

        noise_pil = Image.fromarray(noise_rgb)
        out_buf = io.BytesIO()
        noise_pil.save(out_buf, format="PNG")
        noise_base64 = f"data:image/png;base64,{base64.b64encode(out_buf.getvalue()).decode('utf-8')}"
    else:
        mean_var = float(np.mean(imm)) * float(np.sqrt(np.pi / 2.0) / 6.0)
        cv = 0.0
        inconsistent_pct = 0.0
        noise_base64 = None

    # Assessment & Explainability
    if cv > 1.05 or inconsistent_pct > 18.0:
        noise_verdict = "Severe Noise Inconsistency (Splicing/Patching Signature)"
        noise_severity = "high"
        noise_explanation = (
            f"Detected high dispersion in localized sensor noise (CV: {round(cv, 2)}, "
            f"inconsistent blocks: {inconsistent_pct}%). Different regions possess discordant noise floors, "
            "a classic indicator of composite splicing, localized inpainting, or synthetic patching."
        )
    elif cv > 0.75 or inconsistent_pct > 10.0:
        noise_verdict = "Moderate Noise Variance"
        noise_severity = "medium"
        noise_explanation = (
            f"Localized noise variance shows moderate divergence (CV: {round(cv, 2)}, "
            f"inconsistent blocks: {inconsistent_pct}%). Could stem from localized depth-of-field blur, compression, or selective editing."
        )
    elif mean_var < 0.08:
        noise_verdict = "Unnaturally Smooth (Synthetic Texture Characteristic)"
        noise_severity = "medium"
        noise_explanation = (
            f"Extremely low overall high-frequency residual (mean floor: {round(mean_var, 2)}). "
            "Natural camera sensors rarely produce zero-noise fields; often seen in pure AI generation or aggressive denoising."
        )
    else:
        noise_verdict = "Uniform Camera Sensor Noise Field"
        noise_severity = "low"
        noise_explanation = (
            f"High-frequency sensor pattern noise is uniformly distributed across the imaging plane "
            f"(CV: {round(cv, 2)}, mean floor: {round(mean_var, 2)}). Consistent with an authentic single-exposure capture."
        )

    return {
        "mean_noise_variance": round(mean_var, 2),
        "variance_dispersion_cv": round(cv, 2),
        "inconsistent_block_pct": inconsistent_pct,
        "noise_verdict": noise_verdict,
        "noise_severity": noise_severity,
        "noise_explanation": noise_explanation,
        "noise_heatmap": noise_base64
    }


def edge_gradient_analysis(img):
    """
    Analyzes edge transition sharpness and gradient boundary continuity.
    Forged composite edges often have abrupt gradient discontinuities or unnatural boundary transitions.
    """
    gray = np.array(img.convert("L"), dtype=np.float32)
    if gray.shape[0] < 10 or gray.shape[1] < 10:
        return {
            "gradient_mean": 0.0,
            "gradient_std": 0.0,
            "high_contrast_edge_pct": 0.0,
            "edge_assessment": "Dimensions too small for gradient inspection."
        }

    # Gradient magnitude across matching interior pixels
    gx = np.abs(gray[:-1, 1:] - gray[:-1, :-1])
    gy = np.abs(gray[1:, :-1] - gray[:-1, :-1])
    grad_mag = np.hypot(gx, gy)

    grad_mean = float(np.mean(grad_mag))
    grad_std = float(np.std(grad_mag))
    high_grad_ratio = float(np.mean(grad_mag > (grad_mean + 3.0 * grad_std))) * 100.0

    return {
        "gradient_mean": round(grad_mean, 2),
        "gradient_std": round(grad_std, 2),
        "high_contrast_edge_pct": round(high_grad_ratio, 2),
        "edge_assessment": "Natural edge transitions" if high_grad_ratio < 5.0 else "High-contrast edge boundaries present"
    }


def frequency_spectrum_analysis(img):
    """
    2D Fast Fourier Transform (FFT) Spectral Analysis:
    Inspects radial frequency roll-off and periodic upsampling peaks in the
    centered 2D log-magnitude spectrum, and renders a false-color FFT heatmap.
    """
    work = img.convert("L")
    if max(work.size) > 512:
        work = work.copy()
        work.thumbnail((512, 512), Image.Resampling.BILINEAR)
    gray = np.array(work, dtype=np.float32)
    h, w = gray.shape

    if h < 32 or w < 32:
        return {
            "high_freq_ratio": 0.0,
            "spectral_peak_pct": 0.0,
            "fft_verdict": "Image too small for spectral analysis",
            "fft_severity": "info",
            "fft_explanation": "Insufficient dimensions to compute reliable 2D frequency spectrum.",
            "fft_heatmap": None,
        }

    # Subtract mean and apply 2D Hann window to prevent edge-wrap cross artifacts
    wy = np.hanning(h)[:, None]
    wx = np.hanning(w)[None, :]
    windowed = (gray - np.mean(gray)) * (wy * wx)

    fshift = np.fft.fftshift(np.fft.fft2(windowed))
    log_mag = np.log1p(np.abs(fshift)).astype(np.float32)

    cy, cx = h // 2, w // 2
    yy, xx = np.ogrid[:h, :w]
    dist = np.sqrt((yy - cy) ** 2 + (xx - cx) ** 2)
    max_r = max(1.0, float(min(cy, cx)))
    norm_r = dist / max_r

    mid_band = (norm_r >= 0.20) & (norm_r < 0.60)
    high_band = (norm_r >= 0.60) & (norm_r <= 1.00)

    mid_energy = float(np.mean(log_mag[mid_band])) if np.any(mid_band) else 0.0
    high_energy = float(np.mean(log_mag[high_band])) if np.any(high_band) else 0.0
    high_freq_ratio = round(high_energy / (mid_energy + 1e-5), 3)

    # Detect periodic grid/upsampling spikes in mid-to-high frequencies
    outer_ring = log_mag[(norm_r >= 0.25) & (norm_r <= 0.95)]
    if outer_ring.size > 16:
        med = float(np.median(outer_ring))
        mad = float(np.median(np.abs(outer_ring - med))) * 1.4826
        peak_thresh = med + max(4.5 * mad, 1.5)
        spectral_peak_pct = round(float(np.mean(outer_ring > peak_thresh)) * 100.0, 2)
    else:
        spectral_peak_pct = 0.0

    # Render False-Color FFT Spectrum Heatmap (Deep Violet/Navy -> Cyan -> Bright Gold)
    lo, hi = float(np.percentile(log_mag, 5)), float(np.percentile(log_mag, 99.5))
    span = max(hi - lo, 1e-3)
    norm_spec = np.clip((log_mag - lo) / span, 0.0, 1.0)
    r_c = np.clip((norm_spec - 0.35) * 1.8 * 255, 0, 255).astype(np.uint8)
    g_c = np.clip((1.0 - np.abs(norm_spec - 0.6) * 2.1) * 235 + (norm_spec > 0.85) * 180, 0, 255).astype(np.uint8)
    b_c = np.clip((0.75 - norm_spec) * 1.6 * 255 + 25, 0, 255).astype(np.uint8)
    fft_rgb = np.stack([r_c, g_c, b_c], axis=-1)

    fft_pil = Image.fromarray(fft_rgb)
    if max(fft_pil.size) < 360:
        fft_pil = fft_pil.resize((360, max(120, int(360 * h / max(1, w)))), Image.Resampling.BILINEAR)
    out_buf = io.BytesIO()
    fft_pil.save(out_buf, format="PNG")
    fft_base64 = f"data:image/png;base64,{base64.b64encode(out_buf.getvalue()).decode('utf-8')}"

    if spectral_peak_pct >= 2.5:
        fft_verdict = "Periodic Frequency Spikes Detected"
        fft_severity = "high"
        fft_explanation = (
            f"2D FFT identified {spectral_peak_pct}% high-amplitude spectral outliers (HF/MF ratio: {high_freq_ratio}). "
            "Periodic grid peaks frequently stem from neural upsampling or resampling passes."
        )
    elif spectral_peak_pct >= 1.0 or high_freq_ratio < 0.42:
        fft_verdict = "Moderate Spectral Roll-Off / Variance"
        fft_severity = "medium"
        fft_explanation = (
            f"Frequency spectrum shows elevated peaks ({spectral_peak_pct}%) or damped high-frequency energy "
            f"(HF/MF ratio: {high_freq_ratio}), consistent with heavy denoising, diffusion synthesis, or downscaling."
        )
    else:
        fft_verdict = "Natural 1/f Spectral Decay"
        fft_severity = "low"
        fft_explanation = (
            f"2D Fourier spectrum exhibits smooth radial decay (HF/MF ratio: {high_freq_ratio}, "
            f"spectral outliers: {spectral_peak_pct}%) without periodic upsampling grid artifacts."
        )

    return {
        "high_freq_ratio": high_freq_ratio,
        "spectral_peak_pct": spectral_peak_pct,
        "fft_verdict": fft_verdict,
        "fft_severity": fft_severity,
        "fft_explanation": fft_explanation,
        "fft_heatmap": fft_base64,
    }


def jpeg_ghost_analysis(img):
    """
    Multi-Quality JPEG Ghost Detection:
    Recompresses the image across quality levels [60, 70, 80, 85, 90, 95] to spot
    localized patches whose optimal compression quality diverges from the image baseline.
    """
    work = img.convert("RGB")
    if max(work.size) > 512:
        work = work.copy()
        work.thumbnail((512, 512), Image.Resampling.BILINEAR)
    arr = np.array(work, dtype=np.float32)
    h, w, _ = arr.shape

    if h < 48 or w < 48:
        return {
            "dominant_quality": None,
            "ghost_outlier_pct": 0.0,
            "ghost_verdict": "Image too small for JPEG ghost sweep",
            "ghost_severity": "info",
            "ghost_explanation": "Insufficient spatial resolution for multi-quality compression sweep.",
        }

    qualities = [60, 70, 80, 85, 90, 95]
    block_size = 16
    gh, gw = h // block_size, w // block_size
    if gh < 2 or gw < 2:
        return {
            "dominant_quality": None,
            "ghost_outlier_pct": 0.0,
            "ghost_verdict": "Insufficient grid blocks for JPEG ghost sweep",
            "ghost_severity": "info",
            "ghost_explanation": "Image dimensions yield too few spatial blocks.",
        }

    # Measure local texture so flat sky/wall blocks don't dominate quality voting
    gray = np.mean(arr[:gh * block_size, :gw * block_size], axis=2)
    g_blocks = gray.reshape(gh, block_size, gw, block_size).swapaxes(1, 2)
    textured = np.std(g_blocks, axis=(2, 3)) > 4.0

    q_errors = []
    for q in qualities:
        buf = io.BytesIO()
        work.save(buf, "JPEG", quality=q)
        buf.seek(0)
        recomp = np.array(Image.open(buf), dtype=np.float32)
        diff = np.mean(np.abs(arr - recomp), axis=2)[:gh * block_size, :gw * block_size]
        b_err = np.mean(diff.reshape(gh, block_size, gw, block_size).swapaxes(1, 2), axis=(2, 3))
        q_errors.append(b_err)

    err_stack = np.stack(q_errors, axis=0)  # (Q, gh, gw)
    min_err = np.min(err_stack, axis=0)
    best_q_idx = np.argmin(err_stack, axis=0)

    mask = textured if int(np.sum(textured)) >= 6 else np.ones((gh, gw), dtype=bool)
    counts = np.bincount(best_q_idx[mask].ravel(), minlength=len(qualities))
    dom_idx = int(np.argmax(counts))
    dominant_quality = qualities[dom_idx]

    dom_err = err_stack[dom_idx]
    ghost_mask = (dom_err > (min_err * 2.2 + 1.5)) & (best_q_idx != dom_idx) & mask
    ghost_outlier_pct = round(float(np.sum(ghost_mask) / max(1, int(np.sum(mask)))) * 100.0, 2)

    if ghost_outlier_pct >= 18.0:
        ghost_verdict = "JPEG Ghost / Dual-Compression Discrepancy"
        ghost_severity = "high"
        ghost_explanation = (
            f"{ghost_outlier_pct}% of textured regions exhibit optimal compression curves diverging from "
            f"the dominant Q={dominant_quality} baseline, a signature of multi-source splicing."
        )
    elif ghost_outlier_pct >= 8.0:
        ghost_verdict = "Minor Multi-Pass Compression Variance"
        ghost_severity = "medium"
        ghost_explanation = (
            f"{ghost_outlier_pct}% of blocks deviate slightly from dominant Q={dominant_quality}, "
            "which can arise from selective retouching or re-encoding."
        )
    else:
        ghost_verdict = "Consistent Compression History"
        ghost_severity = "low"
        ghost_explanation = (
            f"Multi-quality sweep (Q60–Q95) indicates uniform compression history anchored near Q={dominant_quality} "
            f"(ghost divergence: {ghost_outlier_pct}%)."
        )

    return {
        "dominant_quality": dominant_quality,
        "ghost_outlier_pct": ghost_outlier_pct,
        "ghost_verdict": ghost_verdict,
        "ghost_severity": ghost_severity,
        "ghost_explanation": ghost_explanation,
    }


def evaluate_forgery(ela_res, noise_res, edge_res, metadata_res, fft_res=None, ghost_res=None):
    """
    Synthesizes ELA, noise inconsistency, JPEG ghosting, 2D FFT spectral cues,
    gradient analysis, and metadata into an Explainable Image Forgery Detection verdict.
    """
    forgery_score = 0
    indicators = []

    # ELA contribution (up to 35 pts)
    if ela_res["ela_severity"] == "high":
        forgery_score += 35
        indicators.append({
            "module": "Error Level Analysis (ELA)",
            "severity": "high",
            "title": ela_res["ela_verdict"],
            "detail": ela_res["ela_explanation"]
        })
    elif ela_res["ela_severity"] == "medium":
        forgery_score += 18
        indicators.append({
            "module": "Error Level Analysis (ELA)",
            "severity": "medium",
            "title": ela_res["ela_verdict"],
            "detail": ela_res["ela_explanation"]
        })
    else:
        indicators.append({
            "module": "Error Level Analysis (ELA)",
            "severity": "low",
            "title": ela_res["ela_verdict"],
            "detail": ela_res["ela_explanation"]
        })

    # Noise Residual contribution (up to 35 pts)
    if noise_res["noise_severity"] == "high":
        forgery_score += 35
        indicators.append({
            "module": "Sensor Noise Distribution",
            "severity": "high",
            "title": noise_res["noise_verdict"],
            "detail": noise_res["noise_explanation"]
        })
    elif noise_res["noise_severity"] == "medium":
        forgery_score += 18
        indicators.append({
            "module": "Sensor Noise Distribution",
            "severity": "medium",
            "title": noise_res["noise_verdict"],
            "detail": noise_res["noise_explanation"]
        })
    else:
        indicators.append({
            "module": "Sensor Noise Distribution",
            "severity": "low",
            "title": noise_res["noise_verdict"],
            "detail": noise_res["noise_explanation"]
        })

    # Multi-Quality JPEG Ghost contribution (up to 20 pts)
    if ghost_res:
        if ghost_res["ghost_severity"] == "high":
            forgery_score += 20
        elif ghost_res["ghost_severity"] == "medium":
            forgery_score += 10
        indicators.append({
            "module": "JPEG Ghost Sweep",
            "severity": ghost_res["ghost_severity"],
            "title": ghost_res["ghost_verdict"],
            "detail": ghost_res["ghost_explanation"]
        })

    # 2D FFT Spectral contribution (up to 15 pts)
    if fft_res:
        if fft_res["fft_severity"] == "high":
            forgery_score += 15
        elif fft_res["fft_severity"] == "medium":
            forgery_score += 8
        indicators.append({
            "module": "2D FFT Spectral Analysis",
            "severity": fft_res["fft_severity"],
            "title": fft_res["fft_verdict"],
            "detail": fft_res["fft_explanation"]
        })

    # Software Tampering footprint (up to 20 pts)
    if metadata_res["software_tampering_flags"]:
        forgery_score += 20
        indicators.append({
            "module": "Software Provenance",
            "severity": "high",
            "title": "Editing/Generation Software Signatures Found",
            "detail": f"Metadata contains explicit markers of: {', '.join(metadata_res['software_tampering_flags'])}."
        })

    forgery_score = min(100, max(0, forgery_score))

    if forgery_score >= 65:
        verdict = "High Likelihood of Image Forgery / Splicing"
        confidence = "High"
    elif forgery_score >= 35:
        verdict = "Suspicious Manipulation Artifacts Detected"
        confidence = "Moderate"
    else:
        verdict = "Authentic / No Tampering Detected"
        confidence = "High"

    return {
        "forgery_score": forgery_score,
        "verdict": verdict,
        "confidence": confidence,
        "indicators": indicators,
        "ela": ela_res,
        "noise": noise_res,
        "edge": edge_res,
        "fft": fft_res,
        "jpeg_ghost": ghost_res,
    }


# ============================================================
# 3. AI DETECTION ENSEMBLE (VISION TRANSFORMERS + DIFFUSION DETECTOR)
# ============================================================

def _huggingface_reachable(timeout=1.5):
    if os.environ.get("DEEPSHIELD_OFFLINE", "0") == "1":
        return False
    try:
        sock = socket.create_connection(("huggingface.co", 443), timeout=timeout)
        sock.close()
        return True
    except OSError:
        return False


def get_classifier(model_id):
    if model_id in _classifiers:
        return _classifiers[model_id]
    if model_id in _unavailable_models:
        raise RuntimeError(_unavailable_models[model_id])

    print(f"Loading model: {model_id}")
    try:
        processor = AutoImageProcessor.from_pretrained(model_id, local_files_only=True)
        model = AutoModelForImageClassification.from_pretrained(model_id, local_files_only=True)
        _classifiers[model_id] = pipeline(
            "image-classification",
            model=model,
            image_processor=processor,
            device=-1
        )
        return _classifiers[model_id]
    except Exception as local_err:
        if not _huggingface_reachable():
            msg = "Model weights not cached locally (offline mode)"
            _unavailable_models[model_id] = msg
            raise RuntimeError(msg) from local_err
        try:
            _classifiers[model_id] = pipeline(
                "image-classification",
                model=model_id,
                device=-1
            )
            return _classifiers[model_id]
        except Exception as online_err:
            _unavailable_models[model_id] = str(online_err)
            raise


def kind(label):
    """
    Map diverse model output labels into canonical: 'ai', 'real', or 'unknown'
    """
    s = str(label).lower().strip().replace("_", " ").replace("-", " ")

    if re.search(r"\b(ai|ai generated|generated|synthetic|artificial|fake|deepfake|sdxl|fake image)\b", s):
        return "ai"
    if re.search(r"\b(hum|human|real|authentic|natural|real image)\b", s):
        return "real"
    return "unknown"


def single_model_scores(model_id, image_input):
    classifier = get_classifier(model_id)
    predictions = classifier(image_input, top_k=10)

    ai_score = 0.0
    real_score = 0.0

    for pred in predictions:
        c = kind(pred["label"])
        score = float(pred["score"])
        if c == "ai":
            ai_score += score
        elif c == "real":
            real_score += score

    total = ai_score + real_score
    if total > 0:
        return ai_score / total, real_score / total, predictions
    return None, None, predictions


def ai_analysis(image_input):
    per_model = []
    model_results = []

    for model_id in MODEL_WEIGHTS.keys():
        try:
            ai_p, real_p, predictions = single_model_scores(model_id, image_input)
            result = {
                "model": model_id,
                "ai_probability": round(ai_p * 100, 2) if ai_p is not None else None,
                "real_probability": round(real_p * 100, 2) if real_p is not None else None,
                "raw_predictions": [
                    {
                        "label": p["label"],
                        "score": round(float(p["score"]) * 100, 2)
                    }
                    for p in predictions
                ]
            }
            per_model.append(result)
            if ai_p is not None and real_p is not None:
                model_results.append({
                    "model": model_id,
                    "weight": MODEL_WEIGHTS.get(model_id, 1.0),
                    "ai": ai_p,
                    "real": real_p
                })
        except RuntimeError as e:
            msg = str(e)
            if "not cached locally" in msg.lower():
                per_model.append({"model": model_id, "skipped": True, "reason": msg})
            else:
                per_model.append({"model": model_id, "error": msg})
        except Exception as e:
            per_model.append({"model": model_id, "error": str(e)})

    if not model_results:
        return {
            "models_used": [],
            "ai_probability": None,
            "real_probability": None,
            "verdict": "AI model inference unavailable",
            "confidence": 0,
            "per_model_results": per_model
        }

    ai_values = [r["ai"] for r in model_results]
    real_values = [r["real"] for r in model_results]
    total_weight = sum(r["weight"] for r in model_results) or 1.0

    weighted_ai = sum(r["ai"] * r["weight"] for r in model_results) / total_weight
    weighted_real = sum(r["real"] * r["weight"] for r in model_results) / total_weight
    strongest_ai = max(ai_values)
    strongest_real = max(real_values)

    # Multi-model calibration logic: detect strong disagreement before high-confidence verdicts
    if strongest_ai >= 0.60 and strongest_real >= 0.60:
        ai_prob = weighted_ai
        real_prob = weighted_real
        verdict = "Uncertain — models disagree"
        confidence = max(ai_prob, real_prob)
    elif all(v >= 0.80 for v in ai_values):
        ai_prob = strongest_ai
        real_prob = 1.0 - ai_prob
        verdict = "Likely AI-generated"
        confidence = ai_prob
    elif all(v >= 0.80 for v in real_values):
        real_prob = strongest_real
        ai_prob = 1.0 - real_prob
        verdict = "Likely human/real"
        confidence = real_prob
    elif weighted_ai >= 0.65:
        ai_prob = weighted_ai
        real_prob = weighted_real
        verdict = "Likely AI-generated"
        confidence = ai_prob
    elif weighted_real >= 0.65:
        real_prob = weighted_real
        ai_prob = weighted_ai
        verdict = "Likely human/real"
        confidence = real_prob
    elif weighted_ai >= 0.50:
        ai_prob = weighted_ai
        real_prob = weighted_real
        verdict = "Possibly AI-generated"
        confidence = max(ai_prob, real_prob)
    elif weighted_real >= 0.50:
        real_prob = weighted_real
        ai_prob = weighted_ai
        verdict = "Possibly human/real"
        confidence = max(ai_prob, real_prob)
    else:
        ai_prob = weighted_ai
        real_prob = weighted_real
        verdict = "Uncertain — inspect further"
        confidence = max(ai_prob, real_prob)

    return {
        "models_used": [r["model"] for r in model_results],
        "ai_probability": round(ai_prob * 100, 2),
        "real_probability": round(real_prob * 100, 2),
        "verdict": verdict,
        "confidence": round(confidence * 100, 2),
        "per_model_results": per_model
    }


# ============================================================
# 4. MASTER ANALYSIS INTEGRATOR
# ============================================================

def analyze_image(path):
    """
    Executes the full DeepShield Forensics Pipeline:
    1. Cryptographic Evidence Hashing (MD5, SHA-1, SHA-256)
    2. File Container & Header Magic Bytes Verification
    3. Comprehensive Metadata & Camera Provenance Extraction
    4. Explainable Image Forgery Detection (Error Level Analysis + Sensor Noise Distribution + Gradient Analysis)
    5. Vision Transformer & Diffusion Model Ensemble AI Detection
    6. Multi-Factor Evidence Fusion & Explainable Risk Scoring
    """
    # 1. Hashes & Digital Evidence
    hashes = calculate_hashes(path)

    # Load PIL image
    with Image.open(path) as raw_img:
        raw_img.load()

        # 2. Container inspection (on original file)
        container = inspect_container(path, raw_img)

        # 3. Provenance & Metadata (before exif_transpose alters orientation tag)
        provenance = extract_comprehensive_metadata(raw_img, path=path)

        # Align pixel orientation with browser EXIF rendering so heatmaps match the original view
        analysis_img = ImageOps.exif_transpose(raw_img).convert("RGB")

    # 4. Explainable Image Forgery Detection
    ela_res = error_level_analysis(analysis_img)
    noise_res = noise_residual_analysis(analysis_img)
    edge_res = edge_gradient_analysis(analysis_img)
    fft_res = frequency_spectrum_analysis(analysis_img)
    ghost_res = jpeg_ghost_analysis(analysis_img)
    forgery = evaluate_forgery(ela_res, noise_res, edge_res, provenance, fft_res=fft_res, ghost_res=ghost_res)

    # 5. AI Detection Ensemble
    ai = ai_analysis(analysis_img)

    # 6. Composite Risk Engine (Noisy-OR fusion so either AI or splicing alone raises risk)
    ai_prob = ai["ai_probability"]
    forgery_score = forgery["forgery_score"]

    if ai_prob is not None:
        # Discount AI contribution slightly when ensemble models strongly disagree
        effective_ai = ai_prob * 0.65 if ai.get("verdict") == "Uncertain — models disagree" else ai_prob
        p_ai = min(1.0, max(0.0, effective_ai / 100.0))
        p_forg = min(1.0, max(0.0, forgery_score / 100.0))
        composite_risk = round((1.0 - (1.0 - p_ai) * (1.0 - p_forg)) * 100)
    else:
        composite_risk = round(forgery_score)

    composite_risk = max(0, min(100, composite_risk))

    if composite_risk >= 70:
        risk_label = "High Authenticity Risk"
        overall_verdict = "High probability of synthetic creation or deliberate digital manipulation"
    elif composite_risk >= 45:
        risk_label = "Moderate Authenticity Risk"
        overall_verdict = "Suspicious signals detected — inspection of ELA and noise residuals advised"
    elif composite_risk >= 20:
        risk_label = "Low Authenticity Risk"
        if ai.get("verdict") == "Uncertain — models disagree" and forgery_score < 35:
            overall_verdict = "No structural tampering detected; conflicting AI model signals — manual review advised"
        else:
            overall_verdict = "Minor variances observed; primarily consistent with authentic media"
    else:
        risk_label = "Minimal Authenticity Risk"
        overall_verdict = "High confidence in authentic, unmodified digital capture"

    # Assemble Forensic Summary Statement
    findings_summary = []
    if ai_prob is not None and ai_prob >= 70:
        findings_summary.append(f"AI Vision Ensemble identified strong synthetic pattern indicators ({ai_prob}% probability).")
    elif ai.get("verdict") == "Uncertain — models disagree":
        per_m = [
            f"{m['model'].split('/')[-1]}: {m['ai_probability']}% AI"
            for m in ai.get("per_model_results", [])
            if m.get("ai_probability") is not None
        ]
        detail = f" ({', '.join(per_m)})" if per_m else ""
        findings_summary.append(
            f"AI Vision Ensemble produced divergent model scores{detail}; weighted AI likelihood is {ai_prob}%."
        )
    if forgery["forgery_score"] >= 35:
        findings_summary.append(f"Explainable forgery analysis revealed localized tampering cues ({forgery['verdict']}).")
    if not container["extension_matches_header"]:
        findings_summary.append(f"Container mismatch: file extension '.{container['file_extension']}' does not match binary signature ({container['detected_mime']}).")
    if provenance["software_tampering_flags"]:
        findings_summary.append(f"Metadata verified editing application traces: {', '.join(provenance['software_tampering_flags'])}.")
    if not provenance["exif_found"]:
        findings_summary.append("Original camera EXIF tags are absent (neutral provenance signal).")
    if not findings_summary:
        findings_summary.append("Image exhibits uniform sensor pattern noise, consistent ELA compression, and natural edge transitions.")

    return {
        "verdict": overall_verdict,
        "risk_label": risk_label,
        "risk_score": composite_risk,
        "findings_summary": findings_summary,
        "digital_evidence": {
            "hashes": hashes,
            "container": container,
            "chain_of_custody": {
                "acquisition_status": "Preserved Local Evidence",
                "hash_algorithm": "SHA-256 / SHA-1 / MD5",
                "sha256": hashes["sha256"],
                "file_size": f"{container['file_size_kb']} KB ({container['file_size_bytes']} bytes)",
                "mime_type": container["detected_mime"],
                "header_verified": container["header_verified"],
                "examiner_engine": "DeepShield AI Multi-Signal Forensics v2.5"
            }
        },
        "forgery_detection": forgery,
        "ai_detection": ai,
        "provenance": provenance,
        "image_properties": {
            "width": container["width"],
            "height": container["height"],
            "megapixels": container["megapixels"],
            "aspect_ratio": container["aspect_ratio"],
            "format": container["detected_mime"],
            "color_mode": container["color_mode"],
            "file_size_kb": container["file_size_kb"]
        },
        "disclaimer": (
            "DeepShield AI digital forensics is probabilistic and evidence-driven. "
            "Findings should be correlated across cryptographic hashes, ELA heatmaps, "
            "sensor noise residuals, and provenance telemetry in accordance with forensic protocols."
        )
    }