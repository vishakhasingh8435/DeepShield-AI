# DeepShield AI Project Report

## Aim
Develop a web-based cybersecurity/digital-forensics application that estimates whether an image is AI-generated or human/real and provides supporting metadata and provenance information.

## Workflow
User upload -> Flask -> ViT AI classifier -> Pillow metadata analysis -> forensic indicators -> combined risk score -> web report.

## Technologies
HTML, CSS, JavaScript, Python Flask, Pillow, PyTorch and Hugging Face Transformers.

## AI component
The project uses a two-model ensemble instead of a single classifier: `dima806/ai_vs_human_generated_image_detection` (a pretrained Vision Transformer, ~97.87% accuracy on its own evaluation set) and `Organika/sdxl-detector` (fine-tuned on more recent diffusion-model output, ~98% validation accuracy). The first model's own card explicitly warns of concept drift against newer generators (Midjourney v6, DALL-E 3, Flux) since its training data is roughly a year old; the second model was fine-tuned specifically to reduce that gap. DeepShield averages both models' probabilities and reports the individual per-model results for transparency, rather than claiming certainty from a single source.

## Future scope
C2PA Content Credentials, reverse-image search, a newer calibrated model, dedicated manipulation/deepfake detection, benchmark testing, authentication, rate limiting and cloud deployment.
