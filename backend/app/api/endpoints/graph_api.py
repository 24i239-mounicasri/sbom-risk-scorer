from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import require_viewer
from app.services.graph import DependencyGraphEngine

router = APIRouter(prefix="/api/graph", tags=["Dependency Graph"])

@router.get("/applications/{app_id}")
def get_application_graph(app_id: int, db: Session = Depends(get_db), current_user = Depends(require_viewer)):
    """
    Computes Directed Dependency Graphs for an application, 
    detecting cycles, version conflicts, diamond branches, 
    and returning formatted React Flow coordinates.
    """
    try:
        # Check if packages exist
        from app.models.models import Package
        has_packages = db.query(Package).filter(Package.application_id == app_id).first()
        if not has_packages:
            return {
                "nodes": [],
                "edges": [],
                "has_cycles": False,
                "cycles": [],
                "conflicts": [],
                "diamonds_count": 0,
                "attack_paths": []
            }

        graph_engine = DependencyGraphEngine(app_id, db)
        return graph_engine.get_react_flow_data()
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Failed to generate dependency graph: {str(e)}"
        )
