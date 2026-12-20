"""Interactive command-line demo for the AI-based IDS mini project."""
from pathlib import Path
import joblib
import pandas as pd

ROOT = Path(__file__).resolve().parent
MODEL_PATH = ROOT / "ids_model.joblib"
FEATURES = ["packet_count", "failed_connections", "avg_packet_size",
            "duration_seconds", "unique_ports", "bytes_sent"]

def load_model():
    if not MODEL_PATH.exists():
        print("Model not found. Training it now...")
        from train import main as train
        train()
    bundle = joblib.load(MODEL_PATH)
    return bundle["model"], bundle.get("features", FEATURES)

def classify(model, values):
    row = pd.DataFrame([values], columns=FEATURES)
    prediction = model.predict(row)[0]
    probabilities = model.predict_proba(row)[0]
    confidence = float(max(probabilities)) * 100
    return prediction, confidence

def get_number(prompt, minimum=0):
    while True:
        raw = input(prompt).strip()
        try:
            value = float(raw)
            if value < minimum:
                print(f"Enter a value greater than or equal to {minimum}.")
                continue
            return value
        except ValueError:
            print("Please enter a valid number.")

def show_result(prediction, confidence):
    print("\n--------- IDS RESULT ---------")
    if prediction == "Attack":
        print("ALERT: Suspicious traffic pattern detected.")
        print("Suggested action: investigate the source and review network logs.")
    else:
        print("STATUS: Traffic classified as Normal.")
    print(f"Model confidence: {confidence:.1f}%")
    print("------------------------------")
    print("Confidence is the model's estimate, not a guarantee.")

def demo_examples(model):
    examples = [
        ("Typical normal example", [25, 0, 800, 60, 2, 12000]),
        ("High-volume suspicious example", [260, 32, 300, 8, 22, 160000]),
    ]
    print("\n=== DEMO TEST CASES ===")
    for name, values in examples:
        prediction, confidence = classify(model, values)
        print(f"\n{name}: {dict(zip(FEATURES, values))}")
        show_result(prediction, confidence)

def main():
    model, _ = load_model()
    while True:
        print("\n======================================")
        print(" AI-BASED INTRUSION DETECTION SYSTEM")
        print("======================================")
        print("1. Check network traffic")
        print("2. Run built-in demo examples")
        print("3. Exit")
        choice = input("Choose an option (1-3): ").strip()

        if choice == "1":
            values = [
                get_number("Packet count: "),
                get_number("Failed connections: "),
                get_number("Average packet size (bytes): "),
                get_number("Connection duration (seconds): "),
                get_number("Number of unique ports: "),
                get_number("Bytes sent: "),
            ]
            prediction, confidence = classify(model, values)
            show_result(prediction, confidence)
        elif choice == "2":
            demo_examples(model)
        elif choice == "3":
            print("Thank you for using the academic IDS demo.")
            break
        else:
            print("Invalid choice. Please select 1, 2, or 3.")

if __name__ == "__main__":
    main()
