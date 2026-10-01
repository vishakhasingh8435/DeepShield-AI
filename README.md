# DeepShield AI — Final Website + AI Detector

This version upgrades the original prototype with a real pretrained image-classifier **ensemble**, metadata/provenance analysis, supporting forensic indicators, a combined risk score, and a professional responsive website.

AI models (both from Hugging Face, run locally, no API key):
- `dima806/ai_vs_human_generated_image_detection` — ViT, ~97.87% accuracy on its own evaluation set, but its own model card warns of "significant concept drift" against newer generators (Midjourney v6, DALL-E 3, Flux, SD3, etc.) and can misjudge recent AI images as "human."
- `Organika/sdxl-detector` — fine-tuned specifically on more recent diffusion-model output (SDXL) to improve detection of newer generators; ~98% validation accuracy.

DeepShield averages both models' probabilities instead of relying on one. This closes some of the concept-drift blind spot but is still not a guarantee — no free/local detector generalizes perfectly to every current or future generator, so treat results as one signal among several, not a verdict.

## Run in VS Code (Windows)

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000`.

The first AI scan downloads the model automatically, so internet access is required for the first scan. The model is then cached locally.

## Features
- AI-generated vs human/real image probability
- Vision Transformer inference
- EXIF metadata and provenance fields
- Lightweight forensic indicators
- Combined risk score
- Explainable report
- JSON report download
- Responsive web interface
- No paid API key

## Important limitation
This is an educational AI-forensics prototype. AI detection is probabilistic and can produce false positives/negatives, especially for new generators, edits, screenshots and compressed images. Metadata absence is not proof of AI generation.
