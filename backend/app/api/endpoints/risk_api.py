from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from typing import List, Dict, Any

from app.core.database import get_db
from app.core.security import require_viewer, require_developer, UserRole
from app.models.models import Application, RiskScore, Package, Vulnerability, LicenseDetail, MaintenanceRisk, Recommendation, SBOMFile
from app.schemas.schemas import RiskScoreResponse, WhatIfRequest, WhatIfResponse, ComplianceSummaryResponse, CompliancePolicyItem
from app.services.risk_engines import RiskScoringEngine

router = APIRouter(prefix="/api/risk", tags=["Risk Analysis & Compliance"])

@router.get("/applications/{app_id}", response_model=RiskScoreResponse)
def get_application_risk_details(app_id: int, db: Session = Depends(get_db), current_user = Depends(require_viewer)):
    """Retrieves the latest RiskScore record of an application."""
    score = db.query(RiskScore).filter(
        RiskScore.application_id == app_id
    ).order_by(RiskScore.created_at.desc()).first()
    
    if not score:
        # Generate default score placeholder if scanning is in progress
        from datetime import datetime
        return RiskScoreResponse(
            id=0, application_id=app_id, sbom_file_id=0,
            vulnerability_score=0.0, license_risk=0.0, maintenance_risk=0.0,
            depth_score=0.0, business_criticality_score=40.0, composite_score=0.0,
            category="Safe", predicted_category="Safe", prediction_confidence=1.0,
            ai_explanation={"text": "Scan pending or check configuration"},
            created_at=datetime.utcnow()
        )
    return score

@router.post("/simulate", response_model=WhatIfResponse)
def run_remediation_simulation(req: WhatIfRequest, db: Session = Depends(get_db), current_user = Depends(require_developer)):
    """Recalculates the composite risk score in simulated sandboxes."""
    engine = RiskScoringEngine(db)
    try:
        return engine.simulate_what_if(req.application_id, req.package_id, req.target_version)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Simulation failed: {str(e)}")

@router.get("/blast-radius")
def get_package_blast_radius(package: str, db: Session = Depends(get_db), current_user = Depends(require_viewer)):
    """Finds all systems utilizing B package to identify audit blast-radius."""
    engine = RiskScoringEngine(db)
    affected_list = engine.get_blast_radius(package)
    
    total_exposed = len(affected_list)
    critical_prod_count = sum(1 for a in affected_list if a["business_criticality"] in ["Critical", "High"])
    
    return {
        "package_name": package,
        "blast_radius_factor": total_exposed,
        "critically_exposed_systems": critical_prod_count,
        "affected_applications": affected_list
    }

@router.get("/compliance/{app_id}", response_model=ComplianceSummaryResponse)
def get_compliance_dashboard(app_id: int, db: Session = Depends(get_db), current_user = Depends(require_viewer)):
    """
    Evaluates application assets against policy governance systems:
    - NIST SP 800-218 (Secure Software Development Framework)
    - Executive Order 14028 (Improving the Nation's Cybersecurity - SBOM rule)
    - OWASP Top 10 A06:2021 (Vulnerable and Outdated Components)
    - OpenSSF Scorecard (Code Maintenance / Bus Factors)
    """
    packages = db.query(Package).filter(Package.application_id == app_id).all()
    score_rec = db.query(RiskScore).filter(RiskScore.application_id == app_id).order_by(RiskScore.created_at.desc()).first()
    
    policies = []
    
    # 1. Executive Order 14028: Requires valid SBOM files, suppliers coordinates and purls
    has_purls = all(p.purl is not None for p in packages) if packages else True
    has_suppliers = all(p.supplier != "Unknown" for p in packages) if packages else True
    eo_status = "Pass" if (has_purls and has_suppliers) else "Warning"
    eo_details = "All components feature PURLs and validated suppliers." if eo_status == "Pass" else "Missing components coordinate namespaces (PURLs) or supplier mappings."
    
    policies.append(CompliancePolicyItem(
        id="EO-14028-SBOM",
        name="Executive Order 14028 SBOM Completeness",
        framework="Executive Order 14028",
        description="Verify supplier details, hashes, dependencies links, and standard Package URLs (PURLs).",
        status=eo_status,
        details=eo_details,
        score=100.0 if eo_status == "Pass" else 65.0
    ))

    # 2. OWASP A06:2021: Outdated components - Check for deprecated packages or CVSS >= 7.0 CVEs
    has_severe = any(any(v.cvss >= 7.0 for v in p.vulnerabilities) for p in packages)
    ow_status = "Fail" if has_severe else "Pass"
    ow_details = "Exploitable high/critical threat vectors detected." if has_severe else "All package CVE levels are within compliant bounds."
    
    policies.append(CompliancePolicyItem(
        id="OWASP-A06",
        name="OWASP A06:2021 - Vulnerable Components",
        framework="OWASP",
        description="Assure packages contains no high/critical vulnerabilities or severe exploit alerts.",
        status=ow_status,
        details=ow_details,
        score=40.0 if ow_status == "Fail" else 100.0
    ))

    # 3. NIST SP 800-218: Verifying provenance and license conflicts (no GPL in proprietary systems)
    has_license_conflicts = any(any(l.compatibility_status == "Conflicting" for l in p.license_details) for p in packages)
    ni_status = "Fail" if has_license_conflicts else "Pass"
    ni_details = "Copyleft license violations present in source configurations." if has_license_conflicts else "All licensing parameters comply with corporate legal guidelines."
    
    policies.append(CompliancePolicyItem(
        id="NIST-SP-800-218",
        name="NIST SP 800-218 Provenance Control",
        framework="NIST",
        description="Verify component licensing compliance, preventing copyleft or restricted license exposures.",
        status=ni_status,
        details=ni_details,
        score=50.0 if ni_status == "Fail" else 100.0
    ))

    # 4. OpenSSF Scorecard: Maintenance hazards - check archived libraries or bus factor = 1
    has_archive_or_bus1 = any(any(m.archived or m.bus_factor <= 1 for m in p.maintenance_risks) for p in packages)
    ss_status = "Warning" if has_archive_or_bus1 else "Pass"
    ss_details = "Contains archived packages or Bus Factor = 1 points of failure." if ss_status == "Warning" else "All libraries present active community maintenance markers."
    
    policies.append(CompliancePolicyItem(
        id="OPENSSF-SCORECARD",
        name="OpenSSF Ecosystem Maintenance Score",
        framework="OpenSSF Scorecard",
        description="Track abandoned packages, archived source code branches, and bus factors.",
        status=ss_status,
        details=ss_details,
        score=75.0 if ss_status == "Warning" else 100.0
    ))

    avg_score = sum(p.score for p in policies) / len(policies)
    
    return {
        "compliance_score": round(avg_score, 2),
        "policies": policies
    }

@router.get("/dashboard-summary")
def get_enterprise_dashboard_summary(db: Session = Depends(get_db), current_user = Depends(require_viewer)):
    """Computes global statistics cards for the main SOC console."""
    # Apps count
    total_apps = db.query(Application).count()
    if total_apps == 0:
        return {
            "total_applications": 0, "total_dependencies": 0, "direct_dependencies": 0,
            "transitive_dependencies": 0, "vulnerable_libraries": 0, "license_violations": 0,
            "unmaintained_libraries": 0, "overall_enterprise_risk_score": 0.0,
            "severity_distribution": {"Critical": 0, "High": 0, "Medium": 0, "Low": 0},
            "license_distribution": {},
            "application_ranking": [],
            "heatmap_grid": []
        }

    # Fetch packages metrics of the latest completed scans
    latest_completed_scans = db.query(SBOMFile).filter(SBOMFile.status == "Completed").all()
    latest_scan_ids = [s.id for s in latest_completed_scans]
    
    total_deps = db.query(Package).filter(Package.sbom_file_id.in_(latest_scan_ids)).count() if latest_scan_ids else 0
    direct_cnt = db.query(Package).filter(Package.sbom_file_id.in_(latest_scan_ids), Package.relationship_type == "Direct").count() if latest_scan_ids else 0
    trans_cnt = total_deps - direct_cnt

    # Vulnerable count (packages with at least one CVE)
    vuln_pkg_cnt = db.query(Package).filter(Package.sbom_file_id.in_(latest_scan_ids)).join(Package.vulnerabilities).distinct().count() if latest_scan_ids else 0
    
    # License conflict violations count
    lic_violation_cnt = db.query(Package).filter(Package.sbom_file_id.in_(latest_scan_ids)).join(Package.license_details).filter(
        LicenseDetail.compatibility_status.in_(["Conflicting"])
    ).distinct().count() if latest_scan_ids else 0

    # Unmaintained count (maintenance score <= 40)
    unmaint_cnt = db.query(Package).filter(Package.sbom_file_id.in_(latest_scan_ids)).join(Package.maintenance_risks).filter(
        MaintenanceRisk.maintenance_score <= 40.0
    ).distinct().count() if latest_scan_ids else 0

    # Overall Average Corporate Risk score
    avg_score_query = db.query(RiskScore).filter(RiskScore.sbom_file_id.in_(latest_scan_ids)).all()
    avg_score = sum(rs.composite_score for rs in avg_score_query) / len(avg_score_query) if avg_score_query else 0.0

    # Severity distribution chart data
    severities = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    vulns = db.query(Vulnerability).join(Vulnerability.package).filter(Package.sbom_file_id.in_(latest_scan_ids)).all()
    for v in vulns:
        if v.severity in severities:
            severities[v.severity] += 1

    # License counts chart data
    licenses = {}
    db_lic = db.query(Package.license).filter(Package.sbom_file_id.in_(latest_scan_ids)).all()
    for l in db_lic:
        l_name = l[0]
        licenses[l_name] = licenses.get(l_name, 0) + 1

    # Application risk ranking
    app_rank = []
    apps = db.query(Application).all()
    for app in apps:
        rs = db.query(RiskScore).filter(RiskScore.application_id == app.id).order_by(RiskScore.created_at.desc()).first()
        score = rs.composite_score if rs else 0.0
        cat = rs.category if rs else "Safe"
        app_rank.append({
            "id": app.id,
            "name": app.name,
            "risk_score": score,
            "category": cat,
            "criticality": app.business_criticality
        })
    app_rank = sorted(app_rank, key=lambda x: x["risk_score"], reverse=True)

    # Department Heatmap grid distribution
    heatmap = []
    departments = db.query(Application.department).distinct().all()
    for d in departments:
        dept = d[0] or "Unassigned"
        d_apps = db.query(Application).filter(Application.department == dept).all()
        scores = []
        for da in d_apps:
            rs = db.query(RiskScore).filter(RiskScore.application_id == da.id).order_by(RiskScore.created_at.desc()).first()
            if rs:
                scores.append(rs.composite_score)
        
        avg_dept_score = sum(scores) / len(scores) if scores else 0.0
        heatmap.append({
            "department": dept,
            "applications_count": len(d_apps),
            "average_risk_score": round(avg_dept_score, 2),
            "risk_level": "Safe" if avg_dept_score < 25 else "Moderate" if avg_dept_score < 45 else "High" if avg_dept_score < 65 else "Critical" if avg_dept_score < 85 else "Very Critical"
        })

    return {
        "total_applications": total_apps,
        "total_dependencies": total_deps,
        "direct_dependencies": direct_cnt,
        "transitive_dependencies": trans_cnt,
        "vulnerable_libraries": vuln_pkg_cnt,
        "license_violations": lic_violation_cnt,
        "unmaintained_libraries": unmaint_cnt,
        "overall_enterprise_risk_score": round(avg_score, 2),
        "severity_distribution": severities,
        "license_distribution": licenses,
        "application_ranking": app_rank,
        "heatmap_grid": heatmap
    }
