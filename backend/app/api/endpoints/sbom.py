import hashlib
from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, Form, status
from sqlalchemy.orm import Session
from typing import List, Optional, Dict, Any

from app.core.database import get_db
from app.core.security import require_developer, require_viewer, UserRole
from app.models.models import Application, SBOMFile, Package, RiskScore, AuditLog
from app.schemas.schemas import SBOMFileResponse, SBOMCompareRequest, SBOMCompareResponse, DependencyDiffItem
from app.tasks.celery_app import scan_sbom_task

router = APIRouter(prefix="/api/sbom", tags=["SBOM Files"])

# Max size limit 100MB
MAX_FILE_SIZE = 100 * 1024 * 1024

@router.post("/upload", response_model=SBOMFileResponse, status_code=status.HTTP_201_CREATED)
async def upload_sbom(
    application_id: Optional[int] = Form(None),
    company_name: Optional[str] = Form(None), # Fallback app name if ID is none
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user = Depends(require_developer)
):
    # Retrieve file reading content
    content_bytes = await file.read()
    file_size = len(content_bytes)
    
    # Validation size limit
    if file_size > MAX_FILE_SIZE:
        raise HTTPException(
            status_code=400,
            detail=f"Uploaded file exceeds size limit (Max: 100MB). Provided: {file_size / (1024*1024):.1f}MB"
        )
        
    try:
        content_text = content_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise HTTPException(
            status_code=400,
            detail="Failed to decode file. Please upload standard UTF-8 text files."
        )

    # Calculate raw file hash
    hasher = hashlib.sha256()
    hasher.update(content_bytes)
    file_hash = hasher.hexdigest()

    # Retrieve or initialize Application
    if application_id:
        app = db.query(Application).filter(Application.id == application_id).first()
        if not app:
            raise HTTPException(status_code=404, detail="Selected application does not exist.")
    else:
        # Create a new application named after file or company_name
        app_name = company_name or f"Imported App - {file.filename.split('.')[0]}"
        # Ensure name unique
        exist = db.query(Application).filter(Application.name == app_name).first()
        if exist:
            app = exist
        else:
            app = Application(
                name=app_name,
                business_criticality="Medium",
                department="General Security",
                owner_id=current_user.id
            )
            db.add(app)
            db.commit()
            db.refresh(app)

    # Format detection
    from app.services.parsers import SBOMParser
    fmt = SBOMParser.detect_format(content_text)
    if fmt == "Unknown":
        raise HTTPException(
            status_code=400,
            detail="Unable to detect SBOM format. Supported: CycloneDX JSON, SPDX JSON, or CSV."
        )

    # Create SBOMFile record
    new_file = SBOMFile(
        application_id=app.id,
        filename=file.filename,
        file_size=file_size,
        format=fmt,
        file_hash=file_hash,
        raw_content=content_text,
        status="Pending"
    )
    
    db.add(new_file)
    db.commit()
    db.refresh(new_file)

    # Audit log
    log = AuditLog(
        user_id=current_user.id,
        action="SBOM_UPLOAD",
        details=f"Uploaded SBOM file '{file.filename}' ({fmt}, size: {file_size} B) for app '{app.name}'."
    )
    db.add(log)
    db.commit()

    # Trigger scanner Celery task
    # (runs in background on Celery worker, or eagerly in same thread if Redis is offline)
    scan_sbom_task.delay(new_file.id)

    return new_file

@router.get("/scans", response_model=List[SBOMFileResponse])
def get_all_scans(
    application_id: Optional[int] = None,
    db: Session = Depends(get_db),
    current_user = Depends(require_viewer)
):
    query = db.query(SBOMFile)
    if application_id:
        query = query.filter(SBOMFile.application_id == application_id)
    return query.order_by(SBOMFile.created_at.desc()).all()

@router.get("/scans/{scan_id}", response_model=SBOMFileResponse)
def get_scan_details(scan_id: int, db: Session = Depends(get_db), current_user = Depends(require_viewer)):
    scan = db.query(SBOMFile).filter(SBOMFile.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan record not found.")
    return scan

@router.post("/compare", response_model=SBOMCompareResponse)
def compare_sbom_scans(req: SBOMCompareRequest, db: Session = Depends(get_db), current_user = Depends(require_viewer)):
    """
    Compares two SBOM version scans of an application.
    Calculates libraries added, removed, or version shifted (upgraded/downgraded),
    and risk influences.
    """
    scan_a = db.query(SBOMFile).filter(SBOMFile.id == req.sbom_a_id).first()
    scan_b = db.query(SBOMFile).filter(SBOMFile.id == req.sbom_b_id).first()

    if not scan_a or not scan_b:
        raise HTTPException(status_code=404, detail="One or both select scans not found.")

    if scan_a.application_id != scan_b.application_id:
        raise HTTPException(status_code=400, detail="Cannot compare scans across different applications.")

    # Packages in Scan A
    pkgs_a = db.query(Package).filter(Package.sbom_file_id == req.sbom_a_id).all()
    # Packages in Scan B
    pkgs_b = db.query(Package).filter(Package.sbom_file_id == req.sbom_b_id).all()

    map_a = {p.name: p for p in pkgs_a}
    map_b = {p.name: p for p in pkgs_b}

    diffs = []
    added_cnt = 0
    removed_cnt = 0
    modified_cnt = 0

    # Risk scores
    score_a_rec = db.query(RiskScore).filter(RiskScore.sbom_file_id == req.sbom_a_id).first()
    score_b_rec = db.query(RiskScore).filter(RiskScore.sbom_file_id == req.sbom_b_id).first()

    score_a = score_a_rec.composite_score if score_a_rec else 50.0
    score_b = score_b_rec.composite_score if score_b_rec else 50.0

    # 1. Added or modified
    for name, p_b in map_b.items():
        if name not in map_a:
            # Added package
            added_cnt += 1
            has_cves = len(p_b.vulnerabilities) > 0
            diffs.append(DependencyDiffItem(
                name=name,
                version_a=None,
                version_b=p_b.version,
                change_type="added",
                risk_influence="negative" if has_cves or p_b.license == "GPL-3.0" else "neutral"
            ))
        else:
            p_a = map_a[name]
            if p_a.version != p_b.version:
                # Version changed
                modified_cnt += 1
                
                # Check if vulnerability profile improved
                cvss_a = max((v.cvss for v in p_a.vulnerabilities), default=0.0)
                cvss_b = max((v.cvss for v in p_b.vulnerabilities), default=0.0)
                
                if cvss_b < cvss_a:
                    risk_inf = "positive"  # Risk decreased
                elif cvss_b > cvss_a:
                    risk_inf = "negative"  # Risk increased
                else:
                    risk_inf = "neutral"

                diffs.append(DependencyDiffItem(
                    name=name,
                    version_a=p_a.version,
                    version_b=p_b.version,
                    change_type="upgraded" if p_b.version > p_a.version else "downgraded", # simple string compare
                    risk_influence=risk_inf
                ))

    # 2. Removed
    for name, p_a in map_a.items():
        if name not in map_b:
            removed_cnt += 1
            has_cves = len(p_a.vulnerabilities) > 0
            diffs.append(DependencyDiffItem(
                name=name,
                version_a=p_a.version,
                version_b=None,
                change_type="removed",
                risk_influence="positive" if has_cves else "neutral"
            ))

    return {
        "application_name": scan_a.application.name,
        "filename_a": scan_a.filename,
        "filename_b": scan_b.filename,
        "added_count": added_cnt,
        "removed_count": removed_cnt,
        "modified_count": modified_cnt,
        "risk_score_a": score_a,
        "risk_score_b": score_b,
        "diff": diffs
    }
