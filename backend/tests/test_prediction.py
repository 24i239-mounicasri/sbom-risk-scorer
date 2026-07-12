import pytest
from app.services.prediction import AIRiskEngine

def test_prediction_output_structure():
    engine = AIRiskEngine()
    result = engine.predict(
        vulnerability_score=75.0,
        license_risk=10.0,
        maintenance_risk=30.0,
        dependency_depth=2,
        business_criticality_score=80.0
    )
    
    assert "category" in result
    assert "confidence" in result
    assert "explanations" in result
    
    explanations = result["explanations"]
    assert "contributions" in explanations
    assert "text" in explanations

def test_prediction_categories():
    engine = AIRiskEngine()
    # High vuln + highly critical should yield High, Critical, or Very Critical
    extreme_risk = engine.predict(95.0, 95.0, 95.0, 6, 95.0)
    assert extreme_risk["category"] in ["High", "Critical", "Very Critical"]
    
    # Safe metrics should yield Safe or Moderate
    low_risk = engine.predict(0.0, 0.0, 5.0, 1, 10.0)
    assert low_risk["category"] in ["Safe", "Moderate"]
