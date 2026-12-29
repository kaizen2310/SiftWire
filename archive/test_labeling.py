import pandas as pd
import os
import joblib
import numpy as np

# Mock model
class MockModel:
    def predict(self, X):
        return np.array([0, 1] * (len(X) // 2 + 1))[:len(X)]
    
    @property
    def feature_names_in_(self):
        return ["feature1", "feature2"]

# Mock pipeline functions
def process_csv_test():
    # Create dummy CSV
    df = pd.DataFrame({
        "feature1": [1, 2, 3, 4],
        "feature2": [5, 6, 7, 8],
        "dst_ip": ["1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4"]
    })
    csv_path = "test_dummy.csv"
    df.to_csv(csv_path, index=False)
    
    print("Created dummy CSV")
    
    # Load model (mock or real)
    try:
        model = joblib.load(r"C:\Users\Lenovo\cp\CICIDS2017\web_safety_model.joblib")
        print("Loaded REAL model")
    except:
        model = MockModel()
        print("Loaded MOCK model")

    # Simulate process_csv logic
    try:
        df = pd.read_csv(csv_path)
        
        # Prepare X
        if hasattr(model, "feature_names_in_"):
            features = list(model.feature_names_in_)
            for f in features:
                if f not in df.columns:
                    df[f] = 0
            X = df[features]
        else:
            X = df.select_dtypes(include=[np.number])
            
        preds = model.predict(X)
        
        # Labeling logic
        df["Label"] = ["Attack" if p == 1 else "BENIGN" for p in preds]
        
        print("Labels generated:", df["Label"].tolist())
        
        if "Label" in df.columns:
            print("SUCCESS: Label column exists.")
            labeled_path = csv_path.replace(".csv", ".labeled.csv")
            df.to_csv(labeled_path, index=False)
            print(f"Saved to {labeled_path}")
        else:
            print("FAILURE: Label column missing.")
            
    except Exception as e:
        print(f"Error: {e}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    process_csv_test()
