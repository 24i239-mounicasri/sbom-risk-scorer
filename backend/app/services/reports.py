import json
import csv
import io
from typing import Dict, Any, List
from sqlalchemy.orm import Session
from app.models.models import Application, SBOMFile, Package, RiskScore, Recommendation

class ReportGenerator:
    def __init__(self, db: Session):
        self.db = db

    def generate_json_report(self, application_id: int, sbom_file_id: int) -> Dict[str, Any]:
        """Assembles all scan results into a comprehensive JSON payload."""
        app = self.db.query(Application).filter(Application.id == application_id).first()
        sbom = self.db.query(SBOMFile).filter(SBOMFile.id == sbom_file_id).first()
        risk = self.db.query(RiskScore).filter(RiskScore.sbom_file_id == sbom_file_id).first()
        recs = self.db.query(Recommendation).filter(Recommendation.sbom_file_id == sbom_file_id).all()
        packages = self.db.query(Package).filter(Package.sbom_file_id == sbom_file_id).all()

        report = {
            "metadata": {
                "application_name": app.name if app else "Unknown",
                "business_criticality": app.business_criticality if app else "Medium",
                "department": app.department if app else "Unassigned",
                "filename": sbom.filename if sbom else "Unknown",
                "format": sbom.format if sbom else "Unknown",
                "file_hash": sbom.file_hash if sbom else "",
                "created_at": sbom.created_at.isoformat() if sbom else ""
            },
            "scores": {
                "composite_score": risk.composite_score if risk else 0.0,
                "category": risk.category if risk else "Safe",
                "vulnerability_score": risk.vulnerability_score if risk else 0.0,
                "license_risk": risk.license_risk if risk else 0.0,
                "maintenance_risk": risk.maintenance_risk if risk else 0.0,
                "depth_score": risk.depth_score if risk else 0.0,
                "ai_predicted_category": risk.predicted_category if risk else "Safe",
                "ai_confidence": risk.prediction_confidence if risk else 0.0
            },
            "dependency_summary": {
                "total_dependencies": len(packages),
                "direct_packages": sum(1 for p in packages if p.relationship_type == "Direct"),
                "transitive_packages": sum(1 for p in packages if p.relationship_type == "Transitive"),
            },
            "vulnerabilities": [],
            "license_violations": [],
            "recommendations": []
        }

        # Query and map CVEs
        for p in packages:
            for v in p.vulnerabilities:
                report["vulnerabilities"].append({
                    "package": p.name,
                    "version": p.version,
                    "cve": v.cve,
                    "cvss": v.cvss,
                    "severity": v.severity,
                    "exploit_exists": v.exploit_exists,
                    "patch_exists": v.patch_exists,
                    "recommendation": v.recommendation
                })

            for l in p.license_details:
                if l.compatibility_status in ["Conflicting", "Warning"]:
                    report["license_violations"].append({
                        "package": p.name,
                        "license": p.license,
                        "status": l.compatibility_status,
                        "risk_score": l.legal_risk_score,
                        "description": l.conflict_description
                    })

        # Map recommendations
        for r in recs:
            report["recommendations"].append({
                "action": r.action_type,
                "priority": r.priority,
                "package": r.package.name if r.package else "General",
                "description": r.description,
                "current_val": r.current_value,
                "recommended_val": r.recommended_value
            })

        return report

    def generate_csv_report(self, application_id: int, sbom_file_id: int) -> str:
        """Assembles list of packages and vulnerabilities to a flat CSV stream."""
        packages = self.db.query(Package).filter(Package.sbom_file_id == sbom_file_id).all()
        
        output = io.StringIO()
        writer = csv.writer(output)
        
        # Headers
        writer.writerow([
            "Package Name", "Version", "Relationship", "License", "Has Vulnerability", 
            "Max CVSS", "Vulnerability Count", "Legal Risk Score", "Maintenance Score"
        ])
        
        for p in packages:
            has_vuln = len(p.vulnerabilities) > 0
            max_cvss = max((v.cvss for v in p.vulnerabilities), default=0.0)
            vuln_count = len(p.vulnerabilities)
            lic_risk = p.license_details[0].legal_risk_score if p.license_details else 0.0
            m_score = p.maintenance_risks[0].maintenance_score if p.maintenance_risks else 100.0
            
            writer.writerow([
                p.name, p.version, p.relationship_type, p.license, 
                "Yes" if has_vuln else "No", max_cvss, vuln_count, lic_risk, m_score
            ])
            
        return output.getvalue()

    def generate_html_report(self, application_id: int, sbom_file_id: int) -> str:
        """Renders an executive-friendly HTML dashboard report."""
        rep = self.generate_json_report(application_id, sbom_file_id)
        
        vuln_rows = ""
        for v in rep["vulnerabilities"]:
            vuln_rows += f"""
            <tr>
                <td><b>{v['cve']}</b></td>
                <td>{v['package']} (v{v['version']})</td>
                <td><span class="badge {v['severity'].lower()}">{v['severity']}</span></td>
                <td>{v['cvss']}</td>
                <td>{"Yes" if v['exploit_exists'] else "No"}</td>
                <td>{v['recommendation']}</td>
            </tr>
            """

        lic_rows = ""
        for l in rep["license_violations"]:
            lic_rows += f"""
            <tr>
                <td><b>{l['package']}</b></td>
                <td>{l['license']}</td>
                <td><span class="badge warning">{l['status']}</span></td>
                <td>{l['risk_score']}</td>
                <td>{l['description']}</td>
            </tr>
            """

        rec_rows = ""
        for r in rep["recommendations"]:
            rec_rows += f"""
            <tr>
                <td><span class="badge {r['priority'].lower()}">{r['priority']}</span></td>
                <td><b>{r['action']}</b></td>
                <td>{r['package']}</td>
                <td>{r['description']}</td>
                <td><code>{r['current_val'] or '-'}</code> &rarr; <code>{r['recommended_val'] or '-'}</code></td>
            </tr>
            """

        html = f"""<!DOCTYPE html>
<html>
<head>
    <title>SBOM Security Audit Report</title>
    <style>
        body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; margin: 40px; color: #333; line-height: 1.5; }}
        h1, h2, h3 {{ color: #1e3a8a; }}
        .header {{ border-bottom: 2px solid #1e3a8a; padding-bottom: 20px; margin-bottom: 20px; }}
        .grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 15px; margin-bottom: 30px; }}
        .card {{ background: #f3f4f6; border: 1px solid #e5e7eb; border-radius: 8px; padding: 15px; text-align: center; }}
        .card .title {{ font-size: 12px; text-transform: uppercase; color: #6b7280; margin-bottom: 5px; }}
        .card .value {{ font-size: 24px; font-weight: bold; color: #111827; }}
        .card.danger {{ background: #fee2e2; border-color: #fca5a5; }}
        .card.danger .value {{ color: #dc2626; }}
        .card.warning {{ background: #fef3c7; border-color: #fde047; }}
        .card.warning .value {{ color: #d97706; }}
        table {{ width: 100%; border-collapse: collapse; margin-bottom: 30px; }}
        th, td {{ border: 1px solid #e5e7eb; padding: 10px; text-align: left; font-size: 14px; }}
        th {{ background: #f9fafb; color: #1f2937; }}
        .badge {{ display: inline-block; padding: 3px 8px; border-radius: 9999px; font-size: 11px; font-weight: bold; text-transform: uppercase; }}
        .badge.critical {{ background: #fee2e2; color: #ef4444; }}
        .badge.high {{ background: #ffedd5; color: #f97316; }}
        .badge.medium {{ background: #fef3c7; color: #f59e0b; }}
        .badge.low {{ background: #ecfdf5; color: #10b981; }}
        .badge.warning {{ background: #fffbeb; color: #d97706; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>Software Supply Chain Risk Scorer Audit</h1>
        <p>Report generated for application: <b>{rep['metadata']['application_name']}</b></p>
        <p>SBOM File Reference: {rep['metadata']['filename']} | Format: {rep['metadata']['format']}</p>
    </div>

    <h2>Executive Summary</h2>
    <div class="grid">
        <div class="card danger">
            <div class="title">Composite Risk Score</div>
            <div class="value">{rep['scores']['composite_score']} / 100</div>
        </div>
        <div class="card warning">
            <div class="title">Risk Classification</div>
            <div class="value">{rep['scores']['category']}</div>
        </div>
        <div class="card">
            <div class="title">Total Components</div>
            <div class="value">{rep['dependency_summary']['total_dependencies']}</div>
        </div>
        <div class="card">
            <div class="title">CVE Vulnerabilities</div>
            <div class="value">{len(rep['vulnerabilities'])}</div>
        </div>
    </div>
    
    <p><b>AI Risk prediction rating:</b> {rep['scores']['ai_predicted_category']} (Confidence: {rep['scores']['ai_confidence'] * 100:.1f}%)</p>

    <h2>Remediation Actions Prioritized</h2>
    <table>
        <thead>
            <tr>
                <th>Priority</th>
                <th>Action</th>
                <th>Package</th>
                <th>Remediation Advice</th>
                <th>Update Version</th>
            </tr>
        </thead>
        <tbody>
            {rec_rows or '<tr><td colspan="5">No recommendations generated. The application dependencies appear clean.</td></tr>'}
        </tbody>
    </table>

    <h2>Vulnerabilities (CVEs) Found</h2>
    <table>
        <thead>
            <tr>
                <th>CVE ID</th>
                <th>Affected package</th>
                <th>Severity</th>
                <th>CVSS Score</th>
                <th>Exploit code exists</th>
                <th>Recommendation</th>
            </tr>
        </thead>
        <tbody>
            {vuln_rows or '<tr><td colspan="6">No vulnerabilities matched in the package list. Excellent!</td></tr>'}
        </tbody>
    </table>

    <h2>Legal & License Compliance Warnings</h2>
    <table>
        <thead>
            <tr>
                <th>Package Name</th>
                <th>License Type</th>
                <th>Compliance Status</th>
                <th>Risk Score</th>
                <th>Description</th>
            </tr>
        </thead>
        <tbody>
            {lic_rows or '<tr><td colspan="5">No license conflicts. All packages conform to governance policies.</td></tr>'}
        </tbody>
    </table>
</body>
</html>
"""
        return html
