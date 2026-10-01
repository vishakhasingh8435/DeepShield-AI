# Viva Explanation

**What is DeepShield AI?**
A web-based image-forensics tool that estimates whether an uploaded image is AI-generated or human/real and gives metadata/provenance information.

**Where is the AI?**
A pretrained Vision Transformer analyzes the actual image pixels and outputs AI-generated and human/real probabilities.

**How does it work?**
Upload -> Flask backend -> ViT inference + EXIF analysis -> supporting forensic checks -> risk engine -> explainable report.

**Why metadata?**
Metadata can provide useful context such as creator, software and camera information, but it can be removed or modified, so it is supporting evidence only.

**Why not 100% certainty?**
AI detection is probabilistic. New generators, editing, compression and screenshots can cause false positives and false negatives.

**Cybersecurity connection?**
Synthetic media can support impersonation, misinformation and social engineering, making authenticity analysis relevant to digital forensics.
