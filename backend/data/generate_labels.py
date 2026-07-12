import csv
import random
import os

def generate_dataset(output_path):
    # Set seed for reproducibility
    random.seed(42)
    
    categories = ["Safe", "Moderate", "High", "Critical", "Very Critical"]
    
    headers = [
        "vulnerability_score",
        "license_risk",
        "maintenance_risk",
        "dependency_depth",
        "business_criticality_score",
        "risk_category"
    ]
    
    records = []
    
    for _ in range(500):
        # Generate raw values
        vuln = random.choices(
            [random.uniform(0, 15), random.uniform(15, 45), random.uniform(45, 75), random.uniform(75, 100)],
            weights=[40, 30, 20, 10]
        )[0]
        
        lic = random.choices(
            [random.uniform(0, 10), random.uniform(20, 50), random.uniform(60, 100)],
            weights=[60, 30, 10]
        )[0]
        
        maint = random.choices(
            [random.uniform(0, 20), random.uniform(20, 50), random.uniform(50, 100)],
            weights=[15, 35, 50]
        )[0]
        
        depth = random.choice([0, 1, 2, 3, 4, 5])
        criticality = random.choice([20.0, 40.0, 60.0, 80.0, 100.0]) # Low, Med, High, Critical
        
        # Calculate composite score (mirroring backend logic)
        score = 0.40 * vuln + 0.20 * lic + 0.20 * maint + 0.10 * (depth * 10) + 0.10 * criticality
        
        # Determine category based on score rules
        if score < 25.0:
            category = "Safe"
        elif score < 45.0:
            category = "Moderate"
        elif score < 65.0:
            category = "High"
        elif score < 85.0:
            category = "Critical"
        else:
            category = "Very Critical"
            
        # Add random label noise to simulate real-world data (10% chance)
        if random.random() < 0.10:
            # Shift by +1 or -1 category
            idx = categories.index(category)
            shift = random.choice([-1, 1])
            new_idx = max(0, min(len(categories) - 1, idx + shift))
            category = categories[new_idx]
            
        records.append({
            "vulnerability_score": round(vuln, 2),
            "license_risk": round(lic, 2),
            "maintenance_risk": round(maint, 2),
            "dependency_depth": depth,
            "business_criticality_score": round(criticality, 2),
            "risk_category": category
        })
        
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, mode="w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=headers)
        writer.writeheader()
        writer.writerows(records)
        
    print(f"Generated {len(records)} records at {output_path}")

if __name__ == "__main__":
    out_dir = os.path.dirname(os.path.abspath(__file__))
    generate_dataset(os.path.join(out_dir, "dependency_labels.csv"))
