import pytest
from unittest.mock import MagicMock
from sqlalchemy.orm import Session
from app.services.risk_engines import RiskScoringEngine

def test_compute_license_risk():
    db = MagicMock(spec=Session)
    engine = RiskScoringEngine(db)
    
    # Test permissive license compatible
    score, status, desc = engine.compute_license_risk("MIT", "High")
    assert score == 0.0
    assert status == "Compatible"
    
    # Test strict copyleft conflict on Critical/High app
    score, status, desc = engine.compute_license_risk("GPL-3.0", "Critical")
    assert score == 100.0
    assert status == "Conflicting"

    # Test weak copyleft on Low app
    score, status, desc = engine.compute_license_risk("LGPL", "Low")
    assert score == 40.0
    assert status == "Warning"

def test_compute_maintenance_score():
    db = MagicMock(spec=Session)
    engine = RiskScoringEngine(db)
    
    # Perfect score profile
    m_profile_good = {
        "no_updates_2y": False,
        "archived": False,
        "deprecated": False,
        "bus_factor": 5,
        "open_issues": 10,
        "stars": 1000
    }
    assert engine.compute_maintenance_score(m_profile_good) == 100.0
    
    # Degraded score profile
    m_profile_bad = {
        "no_updates_2y": True,   # -30
        "archived": True,         # -25
        "deprecated": True,       # -40
        "bus_factor": 1           # -15
    }
    assert engine.compute_maintenance_score(m_profile_bad) == 0.0

def test_calculate_composite_score():
    db = MagicMock(spec=Session)
    engine = RiskScoringEngine(db)
    
    # 40% Vuln + 20% License + 20% Maint + 10% Depth + 10% Criticality
    # inputs: vuln_score=60, lic_risk=40, maint_risk=30, max_depth=3, app_criticality="High"
    # Vuln value: 0.40 * 60 = 24
    # License value: 0.20 * 40 = 8
    # Maint value: 0.20 * 30 = 6
    # Depth value: 0.10 * 30 = 3
    # Criticality value: 0.10 * 70 = 7
    # Total = 24 + 8 + 6 + 3 + 7 = 48.0 (Category: High)
    score, category, crit_score = engine.calculate_composite_score(
        vuln_score=60.0,
        lic_risk=40.0,
        maint_risk=30.0,
        max_depth=3,
        app_criticality="High"
    )
    assert score == 48.0
    assert category == "High"
    assert crit_score == 70.0
