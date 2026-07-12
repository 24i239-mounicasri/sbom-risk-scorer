from fastapi import APIRouter, Depends, HTTPException, Response
from fastapi.responses import HTMLResponse, StreamingResponse
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import require_viewer
from app.services.reports import ReportGenerator
from app.models.models import SBOMFile

router = APIRouter(prefix="/api/reports", tags=["Reports Export"])

@router.get("/json/{scan_id}")
def export_json_report(scan_id: int, db: Session = Depends(get_db), current_user = Depends(require_viewer)):
    scan = db.query(SBOMFile).filter(SBOMFile.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan record not found.")
        
    generator = ReportGenerator(db)
    return generator.generate_json_report(scan.application_id, scan.id)

@router.get("/csv/{scan_id}")
def export_csv_report(scan_id: int, db: Session = Depends(get_db), current_user = Depends(require_viewer)):
    scan = db.query(SBOMFile).filter(SBOMFile.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan record not found.")

    generator = ReportGenerator(db)
    csv_content = generator.generate_csv_report(scan.application_id, scan.id)
    
    response = Response(content=csv_content, media_type="text/csv")
    response.headers["Content-Disposition"] = f"attachment; filename=sbom_audit_report_{scan_id}.csv"
    return response

@router.get("/html/{scan_id}", response_class=HTMLResponse)
def export_html_report(scan_id: int, db: Session = Depends(get_db), current_user = Depends(require_viewer)):
    scan = db.query(SBOMFile).filter(SBOMFile.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan record not found.")

    generator = ReportGenerator(db)
    html_content = generator.generate_html_report(scan.application_id, scan.id)
    return html_content
