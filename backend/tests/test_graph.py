import pytest
from unittest.mock import MagicMock
from sqlalchemy.orm import Session
from app.models.models import Package, Dependency
from app.services.graph import DependencyGraphEngine

def test_graph_calculations():
    db = MagicMock(spec=Session)
    
    # Mock packages
    p_root = Package(id=1, name="app-root", version="1.0.0", depth=0, license="Proprietary", relationship_type="Direct")
    p_a = Package(id=2, name="library-a", version="1.2.0", depth=1, license="MIT", relationship_type="Direct")
    p_b = Package(id=3, name="library-b", version="2.0.0", depth=1, license="Apache-2.0", relationship_type="Direct")
    # library-c with a vulnerability (High) to trigger attack paths
    p_c = Package(id=4, name="library-c", version="3.1.2", depth=2, license="MIT", relationship_type="Transitive")
    
    # Mock vulnerabilities on library-c
    mock_vuln = MagicMock()
    mock_vuln.severity = "High"
    mock_vuln.cvss = 8.2
    p_c.vulnerabilities = [mock_vuln]
    
    # Mock versions conflict packages (another version of library-a)
    p_a_alt = Package(id=5, name="library-a", version="1.1.0", depth=2, license="MIT", relationship_type="Transitive")
    
    # Mock dependency links (edges)
    d1 = Dependency(parent_package_id=1, child_package_id=2) # root -> a
    d2 = Dependency(parent_package_id=1, child_package_id=3) # root -> b
    d3 = Dependency(parent_package_id=2, child_package_id=4) # a -> c
    d4 = Dependency(parent_package_id=3, child_package_id=4) # b -> c (makes diamond)

    def query_mock(model_class):
        q = MagicMock()
        if model_class == Package:
            q.filter.return_value.all.return_value = [p_root, p_a, p_b, p_c, p_a_alt]
        elif model_class == Dependency:
            q.filter.return_value.all.return_value = [d1, d2, d3, d4]
        return q
    
    db.query = query_mock
    
    # Instantiate graph engine
    engine = DependencyGraphEngine(application_id=1, db=db)
    
    # 1. Diamond test
    diamonds = engine.get_diamond_dependencies()
    assert len(diamonds) > 0
    assert diamonds[0]["sink"] == "library-c"
    
    # 2. Conflict test
    conflicts = engine.get_version_conflicts()
    assert len(conflicts) == 1
    assert conflicts[0]["package"] == "library-a"
    assert "1.2.0" in conflicts[0]["versions"]
    assert "1.1.0" in conflicts[0]["versions"]
    
    # 3. Attack Path test (should find root -> a -> c or root -> b -> c)
    attack_paths = engine.get_attack_paths()
    assert len(attack_paths) > 0
    assert "library-c" in attack_paths[0]
    
    # 4. React flow formatter test
    flow_data = engine.get_react_flow_data()
    assert "nodes" in flow_data
    assert "edges" in flow_data
    assert flow_data["diamonds_count"] > 0
    assert len(flow_data["attack_paths"]) > 0
