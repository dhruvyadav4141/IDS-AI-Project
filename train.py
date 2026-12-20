"""Train and evaluate the machine-learning IDS classifier."""
from pathlib import Path
import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.model_selection import train_test_split

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "network_traffic.csv"
MODEL = ROOT / "ids_model.joblib"
FEATURES = ["packet_count", "failed_connections", "avg_packet_size",
            "duration_seconds", "unique_ports", "bytes_sent"]

def main():
    if not DATA.exists():
        from generate_data import main as generate
        generate()

    df = pd.read_csv(DATA)
    X = df[FEATURES]
    y = df["label"]
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )

    model = RandomForestClassifier(
        n_estimators=150, random_state=42, class_weight="balanced"
    )
    model.fit(X_train, y_train)
    predictions = model.predict(X_test)

    joblib.dump({"model": model, "features": FEATURES}, MODEL)
    print("\n=== AI-BASED INTRUSION DETECTION SYSTEM ===")
    print(f"Test accuracy on synthetic data: {accuracy_score(y_test, predictions):.3f}")
    print("\nClassification report:")
    print(classification_report(y_test, predictions, zero_division=0))
    print("Confusion matrix [Attack, Normal] order follows sklearn label sorting:")
    print(confusion_matrix(y_test, predictions))
    print(f"\nSaved trained model: {MODEL.name}")
    print("Note: this is a classroom simulation, not a production security sensor.")

if __name__ == "__main__":
    main()
