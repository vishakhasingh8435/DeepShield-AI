# 🛡️ DeepShield AI
### Explainable Image Forgery Detection & Digital Evidence Analysis

**DeepShield AI** is an AI-powered image authenticity analysis platform designed to estimate whether an uploaded image is AI-generated or human-created. It combines deep learning models, image metadata inspection, and supporting forensic indicators to generate an explainable assessment.

The project aims to support digital forensics by providing multiple technical signals instead of relying on a single AI detection result.

---

## 🚀 Key Features

- **AI Image Detection:** Identifies whether an image is likely AI-generated or human-created.
- **Dual-Model Ensemble:** Uses two pretrained Hugging Face image-classification models.
- **Vision Transformer (ViT):** Analyzes image pixels to identify patterns associated with synthetic images.
- **EXIF Metadata Analysis:** Extracts available creator, camera, software, and description information.
- **Digital Forensic Indicators:** Examines image characteristics and metadata for supporting evidence.
- **Combined Risk Score:** Generates an overall risk assessment using AI detection and forensic signals.
- **Explainable Results:** Displays individual model predictions and supporting indicators.
- **JSON Evidence Report:** Allows users to download the analysis report.
- **Interactive Web Interface:** Provides a responsive interface for uploading and analyzing images.

---

## 🧠 AI Models Used

DeepShield AI uses two pretrained models from Hugging Face:

| Model | Purpose |
|---|---|
| `dima806/ai_vs_human_generated_image_detection` | Classifies AI-generated and human-created images |
| `Organika/sdxl-detector` | Provides additional detection signals for diffusion-model-generated images |

### Ensemble Detection

Instead of depending on only one model, DeepShield evaluates the predictions from both models.

The system uses decision rules to:
- Identify strong AI-generated predictions.
- Identify strong human/real predictions.
- Detect disagreements between models.
- Handle uncertain predictions.
- Generate a final assessment with confidence information.

This approach provides additional perspectives during image analysis. However, it does not guarantee correct detection.

---

## ⚙️ Technology Stack

| Technology | Purpose |
|---|---|
| Python | Backend programming |
| Flask | Web application framework |
| PyTorch | Deep learning framework |
| Hugging Face Transformers | Pretrained AI models |
| Pillow (PIL) | Image processing and EXIF extraction |
| HTML5 | Webpage structure |
| CSS3 | User interface design |
| JavaScript | Frontend interactions |
| JSON | Evidence report generation |

---

## 🏗️ System Architecture

```text
          USER
            |
            v
      Upload Image
            |
            v
      Flask Backend
            |
            v
      Image Processing
            |
      +-----+------+
      |            |
      v            v
  AI Detection   Metadata
      |          Analysis
      v            |
  +--------+       |
  |        |       |
  v        v       |
 Model 1  Model 2  |
  |        |       |
  +----+---+       |
       |           |
       v           v
  Ensemble     Forensic
  Decision     Indicators
       |           |
       +-----+-----+
             |
             v
      Risk Assessment
             |
             v
      Final Analysis
             |
       +-----+------+
       |            |
       v            v
   Web Results   JSON Report
```

---

## 🔍 How It Works

**Step 1: Image Upload**

The user uploads an image in PNG, JPG, JPEG, or WEBP format through the web interface.

**Step 2: Image Processing**

The Flask backend receives the image and processes it using the Pillow library.

**Step 3: AI Detection**

Both pretrained models analyze the image and generate classification predictions.

**Step 4: Metadata Analysis**

The system extracts available EXIF information, including:
- Creator information
- Camera manufacturer
- Camera model
- Software information
- Image description

**Step 5: Forensic Analysis**

The system examines supporting indicators such as missing EXIF metadata, image format, resolution, and software metadata.

**Step 6: Risk Assessment**

AI predictions and forensic indicators are used to calculate a combined risk score.

**Step 7: Final Report**

The application displays the assessment, individual model predictions, metadata information, forensic indicators, and downloadable JSON report.

---

## 📊 Analysis Results

DeepShield AI provides:

- AI-generated probability
- Human/real probability
- Individual model predictions
- Final assessment
- Overall risk score (0–100)
- Image dimensions and format
- EXIF metadata information
- Supporting forensic indicators
- Downloadable JSON report

---

## 💻 Installation & Setup

### 1. Clone the Repository

```bash
git clone https://github.com/YOUR_USERNAME/DeepShield-AI-Ensemble.git
```

### 2. Open the Project Folder

```bash
cd DeepShield-AI-Ensemble
```

### 3. Create a Virtual Environment

```bash
python -m venv venv
```

### 4. Activate Virtual Environment

**Windows PowerShell:**

```powershell
.\venv\Scripts\Activate.ps1
```

### 5. Install Dependencies

```bash
python -m pip install -r requirements.txt
```

### 6. Run the Application

```bash
python app.py
```

### 7. Open in Browser

Visit:

```text
http://127.0.0.1:5000
```

The application will be available locally.

**Note:** Internet access is required during the first AI model download. The pretrained models are cached locally for subsequent use.

---

## 📁 Project Structure

```text
DeepShield-AI-Ensemble/
│
├── app.py
├── analyzer.py
├── requirements.txt
├── README.md
├── PROJECT_REPORT.md
├── TEACHER_EXPLANATION.md
│
├── templates/
│   └── index.html
│
├── static/
│   ├── style.css
│   └── script.js
│
├── uploads/
│   └── .gitkeep
│
└── reports/
    └── .gitkeep
```

### Important Files

- `app.py` – Flask application, image upload handling, and report generation.
- `analyzer.py` – AI inference, metadata extraction, forensic analysis, and risk calculation.
- `index.html` – Main web interface.
- `style.css` – Website styling.
- `script.js` – Frontend functionality and result display.
- `requirements.txt` – Required Python libraries.

---

## 🔐 Cybersecurity Relevance

DeepShield AI is related to cybersecurity and digital forensics because AI-generated and manipulated images can be misused for:

- Identity impersonation
- Fake digital evidence
- Online misinformation
- Social engineering attacks
- Synthetic media manipulation

By analyzing image authenticity and available metadata, DeepShield AI demonstrates how AI and digital forensic techniques can support investigations.

---

## ⚠️ Limitations

- AI detection is probabilistic and cannot guarantee 100% accuracy.
- Newer image generators may not be detected correctly.
- Image editing, compression, and screenshots can affect predictions.
- EXIF metadata can be removed or modified.
- Missing metadata does not prove that an image is AI-generated.
- The risk score is an experimental assessment, not a legally validated forensic conclusion.
- The application is currently designed as a local educational prototype.

---

## 🔮 Future Improvements

- Integration of C2PA Content Credentials.
- Advanced image manipulation and deepfake detection.
- Reverse image search integration.
- Improved model calibration and benchmarking.
- User authentication and access control.
- API-based deployment.
- Cloud hosting and scalable processing.
- Improved digital evidence verification.

---

## 🎯 Project Objective

The primary objective of DeepShield AI is to develop an intelligent image authenticity analysis system that combines machine learning and digital forensic techniques to provide explainable insights into potentially AI-generated images.

It demonstrates the practical application of Artificial Intelligence, Deep Learning, Python, and Cybersecurity in digital evidence analysis.

---

**Disclaimer:** DeepShield AI is an educational cybersecurity and digital forensics project. Its results should be treated as supporting evidence and not as definitive proof of image authenticity.