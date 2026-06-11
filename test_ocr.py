import pytesseract
from PIL import Image
from scam_detector import analyze_text

# 🖼 Image Path
image_path = "test_image.png"   # change if needed

# 🔎 OCR Extraction
image = Image.open(image_path)
text = pytesseract.image_to_string(image)

print("\nExtracted Text:\n")
print(text)

print("\n--- Hybrid Scam Analysis ---\n")

# 🧠 Analyze
result = analyze_text(text)

# 📊 Output
print("Final Risk Score:", result["risk_score"], "/ 100")
print("Risk Level:", result["risk_level"])
print("Confidence:", result["confidence"])
print()

print("🚩 Red Flags Detected:")
if result["red_flags"]:
    for flag in result["red_flags"]:
        print("-", flag)
else:
    print("None")

print("\n🧠 Why It Was Flagged:")
if result["reasons"]:
    for reason in result["reasons"]:
        print("-", reason)
else:
    print("No major scam indicators detected.")