import os
import pickle
import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier

# Paths for training data and saved model
DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "data")
CSV_PATH = os.path.join(DATA_DIR, "dependency_labels.csv")
MODEL_PATH = os.path.join(DATA_DIR, "risk_classifier.pkl")

class AIRiskEngine:
    def __init__(self):
        self.model = None
        self.features = [
            "vulnerability_score",
            "license_risk",
            "maintenance_risk",
            "dependency_depth",
            "business_criticality_score"
        ]
        self.categories = ["Safe", "Moderate", "High", "Critical", "Very Critical"]
        self.bootstrap()

    def bootstrap(self):
        """Loads existing model or trains a new one if not present."""
        if os.path.exists(MODEL_PATH):
            try:
                with open(MODEL_PATH, "rb") as f:
                    self.model, self.averages = pickle.load(f)
                return
            except Exception as e:
                print(f"Error loading model: {e}. Retraining...")
        
        self.train()

    def train(self):
        """Trains a RandomForestClassifier using dependency_labels.csv."""
        if not os.path.exists(CSV_PATH):
            # Fallback values if dataset couldn't be loaded
            print(f"Warning: training dataset not found at {CSV_PATH}. Creating empty model.")
            self.model = None
            self.averages = {f: 50.0 for f in self.features}
            return
            
        try:
            df = pd.read_csv(CSV_PATH)
            # Ensure correct columns
            X = df[self.features]
            y = df["risk_category"]
            
            # Save averages of features to compute local deviations for explanations
            self.averages = X.mean().to_dict()
            
            # Train Random Forest Classifier
            clf = RandomForestClassifier(n_estimators=100, max_depth=6, random_state=42)
            clf.fit(X, y)
            
            self.model = clf
            
            # Write to file
            os.makedirs(os.path.dirname(MODEL_PATH), exist_ok=True)
            with open(MODEL_PATH, "wb") as f:
                pickle.dump((self.model, self.averages), f)
                
            print("AI Risk Engine trained successfully and stored model.")
        except Exception as e:
            print(f"Failed to train AI Risk Engine: {e}")
            self.model = None
            self.averages = {f: 50.0 for f in self.features}

    def predict(self, vulnerability_score: float, license_risk: float, maintenance_risk: float, dependency_depth: int, business_criticality_score: float):
        """
        Predicts the risk category, confidence level, and generates feature contribution (SHAP-like) details.
        """
        # Feature vector
        input_data = [
            vulnerability_score,
            license_risk,
            maintenance_risk,
            dependency_depth,
            business_criticality_score
        ]
        
        # Fallback if model not trained
        if not self.model:
            # Map score mathematically
            score = 0.40 * vulnerability_score + 0.20 * license_risk + 0.20 * maintenance_risk + 0.10 * (dependency_depth * 10) + 0.10 * business_criticality_score
            if score < 25.0: category = "Safe"
            elif score < 45.0: category = "Moderate"
            elif score < 65.0: category = "High"
            elif score < 85.0: category = "Critical"
            else: category = "Very Critical"
            
            return {
                "category": category,
                "confidence": 0.85,
                "explanations": {
                    "base_value": "Moderate",
                    "contributions": {
                        "vulnerability_score": round(vulnerability_score * 0.4, 2),
                        "license_risk": round(license_risk * 0.2, 2),
                        "maintenance_risk": round(maintenance_risk * 0.2, 2),
                        "dependency_depth": round(dependency_depth * 1.0, 2),
                        "business_criticality": round(business_criticality_score * 0.1, 2)
                    },
                    "text": "Fallback prediction based on composite math formulas."
                }
            }
            
        try:
            # Input df
            X_in = pd.DataFrame([input_data], columns=self.features)
            
            # Predict probability
            probs = self.model.predict_proba(X_in)[0]
            pred_idx = np.argmax(probs)
            predicted_category = self.model.classes_[pred_idx]
            confidence = float(probs[pred_idx])
            
            # Compile local feature contributions (SHAP-like values)
            # Concept: contribution = (input_val - average_val) * feature_importance
            importances = self.model.feature_importances_
            
            contributions = {}
            for name, val, avg, imp in zip(self.features, input_data, self.averages.values(), importances):
                # Scale deviation by feature importance
                dev = val - avg
                # Normalize values roughly to a -50 to +50 scale
                contrib = (dev / 100.0) * imp * 100.0 if "depth" not in name else (dev / 5.0) * imp * 100.0
                contributions[name] = round(float(contrib), 2)
                
            # Compile human-readable explanations based on sign and amplitude
            impact_statements = []
            if vulnerability_score > 50:
                impact_statements.append(f"Vulnerable packages (CVSS weight) increased the risk by +{contributions['vulnerability_score']:.1f}%")
            if license_risk > 40:
                impact_statements.append(f"Restrictive or conflicting licenses introduced a legal exposure risk of +{contributions['license_risk']:.1f}%")
            if maintenance_risk > 50:
                impact_statements.append(f"Abandoned or unmaintained packages degraded system stability security indicators by +{contributions['maintenance_risk']:.1f}%")
            if dependency_depth > 3:
                impact_statements.append(f"Deep dependency chain (depth {dependency_depth}) expanded transitive vulnerability blast radius +{contributions['dependency_depth']:.1f}%")
            if business_criticality_score > 60:
                impact_statements.append(f"High business criticality tagging elevated organizational impact +{contributions['business_criticality_score']:.1f}%")
                
            explanation_text = " • ".join(impact_statements) if impact_statements else "All metrics are within acceptable parameters. Low exposure risk detected."
            
            # Identify primary driver
            primary_driver = self.features[np.argmax([abs(contributions[f]) for f in self.features])]
            
            return {
                "category": predicted_category,
                "confidence": round(confidence, 2),
                "explanations": {
                    "base_value": "Safe",
                    "contributions": contributions,
                    "primary_driver": primary_driver,
                    "text": explanation_text
                }
            }
        except Exception as e:
            print(f"Prediction failed: {e}")
            # Dynamic fallback
            return {
                "category": "Moderate",
                "confidence": 0.50,
                "explanations": {"base_value": "Safe", "contributions": {}, "text": f"Error performing AI inference: {str(e)}"}
            }

ai_risk_engine = AIRiskEngine()
