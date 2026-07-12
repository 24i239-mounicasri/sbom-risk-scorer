import json
import os
from typing import Dict, List, Any, Tuple
from sqlalchemy.orm import Session
from app.models.models import Package, Vulnerability, LicenseDetail, MaintenanceRisk, RiskScore

# Locate vulnerability database
DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "data")
VULN_DB_PATH = os.path.join(DATA_DIR, "vulnerability_db.json")

class RiskScoringEngine:
    def __init__(self, db: Session):
        self.db = db
        self.vuln_database = self._load_vuln_db()

    def _load_vuln_db(self) -> List[Dict[str, Any]]:
        if os.path.exists(VULN_DB_PATH):
            try:
                with open(VULN_DB_PATH, "r") as f:
                    return json.load(f)
            except Exception as e:
                print(f"Error reading vulnerability DB: {e}")
        return []

    def query_vulnerability_oracle(self, package_name: str, version: str) -> Dict[str, Any]:
        """Queries mock vulnerability db for matched package and version bounds."""
        matched_pkg = None
        for item in self.vuln_database:
            if item["package"].lower() == package_name.lower():
                matched_pkg = item
                break
                
        if not matched_pkg:
            # Fallback mock generators for unseeded packages
            return {
                "package": package_name,
                "cves": [],
                "default_license": "MIT",
                "maintenance_profile": {
                    "no_updates_2y": False,
                    "no_maintainer": False,
                    "deprecated": False,
                    "archived": False,
                    "bus_factor": 3,
                    "downloads": 12000,
                    "stars": 45,
                    "forks": 15,
                    "open_issues": 3,
                    "maintenance_score": 100.0
                }
            }

        # Check version compliance
        # Basic affected version match (simplified parser)
        affected_rule = matched_pkg.get("affected_versions", "")
        is_affected = False
        
        # Simulating parsed rules
        if affected_rule == ">=0.0.1" or affected_rule == "":
            is_affected = True
        elif "<=" in affected_rule:
            v_bound = affected_rule.split("<=")[-1].strip()
            # String comparison fallback for versions
            is_affected = version <= v_bound
        elif "<" in affected_rule:
            v_bound = affected_rule.split("<")[-1].strip()
            is_affected = version < v_bound

        cves = matched_pkg.get("cves", []) if is_affected else []
        
        return {
            "package": package_name,
            "cves": cves,
            "default_license": matched_pkg.get("default_license", "MIT"),
            "maintenance_profile": matched_pkg.get("maintenance_profile")
        }

    def compute_license_risk(self, license_name: str, app_criticality: str) -> Tuple[float, str, str]:
        """
        Calculates licensing hazard risk and compliance status.
        Score: 0 to 100
        Status: Compatible, Conflicting, Warning
        """
        lic = license_name.upper()
        
        # Weak Copyleft
        if any(w_lic in lic for w_lic in ["LGPL", "MPL", "EPL"]):
            return 40.0, "Warning", f"Weak copyleft restriction. Ensure dynamic linking limits apply ({license_name})"
        
        # Strong Copyleft (risk to proprietary systems)
        elif any(gpl in lic for gpl in ["GPL", "AGPL", "CC-BY-SA"]):
            # If critical corporate component
            if app_criticality in ["Critical", "High"]:
                return 100.0, "Conflicting", f"GPL license exposure in critical business system ({license_name})"
            else:
                return 60.0, "Warning", f"Copyleft licensing risk: GPL code usage ({license_name})"
            
        # Permissive
        elif any(perm in lic for perm in ["MIT", "APACHE", "BSD", "ISC"]):
            return 0.0, "Compatible", f"Permissive licensing: standard compliance ({license_name})"
            
        # Proprietary / Commercial
        elif "COMMERCIAL" in lic or "PROPRIETARY" in lic:
            return 10.0, "Compatible", "Commercial license node."
            
        # Unknown
        else:
            return 70.0, "Warning", f"Unknown/Unspecified license: legal verification advised ({license_name})"

    def compute_maintenance_score(self, m_profile: Dict[str, Any]) -> float:
        """Returns 0-100 rating based on health factors. 100 is optimal."""
        if not m_profile:
            return 100.0
            
        score = 100.0
        
        if m_profile.get("no_updates_2y"):
            score -= 30.0
        if m_profile.get("archived"):
            score -= 25.0
        if m_profile.get("deprecated"):
            score -= 40.0
        if m_profile.get("bus_factor", 1) <= 1:
            score -= 15.0
            
        # Penalize for active pending requests
        open_issues = m_profile.get("open_issues", 0)
        stars = m_profile.get("stars", 1)
        if open_issues > 300 and stars < 500:
            score -= 10.0
            
        return max(0.0, score)

    def scan_package_details(self, package: Package, app_criticality: str) -> Dict[str, Any]:
        """
        Queries oracle for vulnerabilities, maintenance profiles, and licensing risk,
        writing them into package relations inside the database transaction.
        """
        oracle_info = self.query_vulnerability_oracle(package.name, package.version)
        
        # 1. License Check
        lic_name = package.license if package.license != "Unknown" else oracle_info.get("default_license", "Unknown")
        package.license = lic_name # update if empty
        
        lic_score, comp_status, conflict_desc = self.compute_license_risk(lic_name, app_criticality)
        
        lic_detail = LicenseDetail(
            package_id=package.id,
            spdx_id=lic_name,
            raw_license=lic_name,
            license_type=self._classify_license_type(lic_name),
            legal_risk_score=lic_score,
            compatibility_status=comp_status,
            conflict_description=conflict_desc
        )
        self.db.add(lic_detail)

        # 2. Vulnerability Check
        max_cvss = 0.0
        vuln_score = 0.0
        
        for cve_data in oracle_info.get("cves", []):
            cvss = cve_data.get("cvss", 5.0)
            max_cvss = max(max_cvss, cvss)
            
            vuln = Vulnerability(
                package_id=package.id,
                cve=cve_data.get("cve"),
                cvss=cvss,
                severity=cve_data.get("severity"),
                exploit_exists=cve_data.get("exploit_exists", False),
                patch_exists=cve_data.get("patch_exists", False),
                risk_level=cve_data.get("severity"),
                description=cve_data.get("description"),
                recommendation=cve_data.get("recommendation")
            )
            self.db.add(vuln)
            
        # Vuln score base is max cvss * 10
        vuln_score = max_cvss * 10.0

        # 3. Maintenance Check
        m_profile = oracle_info.get("maintenance_profile") or {
        "no_updates_2y": True,
        "no_maintainer": True,
        "deprecated": False,
        "archived": True,
        "bus_factor": 1,
        "downloads": 1200,
        "stars": 35,
        "forks": 5,
        "open_issues": 90,
        "maintenance_score": 20.0
}

        
        m_score = self.compute_maintenance_score(m_profile)
        
        m_risk = MaintenanceRisk(
            package_id=package.id,
            no_updates_2y=m_profile.get("no_updates_2y", False),
            no_maintainer=m_profile.get("no_maintainer", False),
            deprecated=m_profile.get("deprecated", False),
            archived=m_profile.get("archived", False),
            bus_factor=m_profile.get("bus_factor", 3),
            downloads=m_profile.get("downloads", 1000),
            stars=m_profile.get("stars", 10),
            forks=m_profile.get("forks", 2),
            open_issues=m_profile.get("open_issues", 1),
            maintenance_score=m_score
        )
        self.db.add(m_risk)

        return {
            "vulnerability_score": vuln_score,
            "license_risk": lic_score,
            "maintenance_risk": 100.0 - m_score # represented as risk
        }

    def _classify_license_type(self, lic: str) -> str:
        lic = lic.upper()
        if any(w in lic for w in ["LGPL", "MPL", "EPL"]): return "Weak Copyleft"
        if any(g in lic for g in ["GPL", "AGPL"]): return "Strong Copyleft"
        if any(p in lic for p in ["MIT", "APACHE", "BSD", "ISC"]): return "Permissive"
        if "PROPRIETARY" in lic or "COMMERCIAL" in lic: return "Proprietary"
        return "Unknown"

    def calculate_composite_score(self, vuln_score: float, lic_risk: float, maint_risk: float, max_depth: int, app_criticality: str) -> Tuple[float, str, float]:
        """
        Computes composite security risk indicator weightings:
        40% Vuln + 20% License + 20% Maint + 10% Depth + 10% Criticality
        Returns:
            Tuple(composite_score, category_label, business_criticality_score)
        """
        # Business Criticality Mapping
        criticality_map = {
            "Low": 20.0,
            "Medium": 40.0,
            "High": 70.0,
            "Critical": 100.0
        }
        criticality_score = criticality_map.get(app_criticality, 40.0)

        # Depth score: deeper dependencies are penalized slightly to reflect complexity/blast-radius
        depth_score = min(10.0 * max_depth, 100.0)

        composite = (
            0.40 * vuln_score +
            0.20 * lic_risk +
            0.20 * maint_risk +
            0.10 * depth_score +
            0.10 * criticality_score
        )
        
        composite = round(min(100.0, max(0.0, composite)), 2)

        if composite < 25.0: category = "Safe"
        elif composite < 45.0: category = "Moderate"
        elif composite < 65.0: category = "High"
        elif composite < 85.0: category = "Critical"
        else: category = "Very Critical"

        return composite, category, criticality_score

    def get_blast_radius(self, package_name: str) -> List[Dict[str, Any]]:
        """Finds all applications that reference this package, detailing owner and criticality."""
        affected = []
        pkgs = self.db.query(Package).filter(Package.name == package_name).all()
        for p in pkgs:
            app = p.application
            if app:
                affected.append({
                    "application_id": app.id,
                    "application_name": app.name,
                    "version_used": p.version,
                    "business_criticality": app.business_criticality,
                    "department": app.department,
                    "owner": app.owner.username if app.owner else "Unassigned"
                })
        return affected

    def simulate_what_if(self, application_id: int, package_id: int, target_version: str) -> Dict[str, Any]:
        """
        What-If Simulator:
        Simulate updating a package version and recalculate the application risk index instantly.
        """
        package = self.db.query(Package).filter(Package.id == package_id, Package.application_id == application_id).first()
        if not package:
            raise ValueError("Target package not found in this application.")

        app = package.application
        
        # Load and scan other existing nodes of this app to keep their risk profiles
        other_packages = self.db.query(Package).filter(
            Package.application_id == application_id,
            Package.id != package_id
        ).all()

        vuln_scores = []
        lic_risks = []
        maint_risks = []
        max_depth = package.depth

        # Process other existing packages
        for op in other_packages:
            max_depth = max(max_depth, op.depth)
            
            # Retrieve existing scores from DB details
            if op.vulnerabilities:
                vuln_scores.append(max(v.cvss for v in op.vulnerabilities) * 10.0)
            else:
                vuln_scores.append(0.0)
                
            if op.license_details:
                lic_risks.append(op.license_details[0].legal_risk_score)
            else:
                lic_risks.append(0.0)
                
            if op.maintenance_risks:
                maint_risks.append(100.0 - op.maintenance_risks[0].maintenance_score)
            else:
                maint_risks.append(0.0)

        # Query simulator query for target component
        sim_oracle_info = self.query_vulnerability_oracle(package.name, target_version)
        
        # Vuln simulated score
        sim_cvss = [c.get("cvss", 5.0) for c in sim_oracle_info.get("cves", [])]
        sim_vuln_score = max(sim_cvss) * 10.0 if sim_cvss else 0.0
        vuln_scores.append(sim_vuln_score)

        # License simulated score
        sim_lic = sim_oracle_info.get("default_license", "Unknown")
        sim_lic_score, _, _ = self.compute_license_risk(sim_lic, app.business_criticality)
        lic_risks.append(sim_lic_score)

        # Maintenance simulated score
        sim_maint = sim_oracle_info.get("maintenance_profile")
        sim_maint_score = self.compute_maintenance_score(sim_maint)
        maint_risks.append(100.0 - sim_maint_score)

        # Compute aggregate indices
        avg_vuln = sum(vuln_scores) / len(vuln_scores) if vuln_scores else 0.0
        avg_lic = sum(lic_risks) / len(lic_risks) if lic_risks else 0.0
        avg_maint = sum(maint_risks) / len(maint_risks) if maint_risks else 0.0

        simulated_score, simulated_category, _ = self.calculate_composite_score(
            avg_vuln, avg_lic, avg_maint, max_depth, app.business_criticality
        )

        # Get historical active score details to return compared metrics
        active_score = self.db.query(RiskScore).filter(
            RiskScore.application_id == application_id
        ).order_by(RiskScore.created_at.desc()).first()

        orig_score = active_score.composite_score if active_score else 50.0
        orig_category = active_score.category if active_score else "Moderate"

        # Compare differences
        orig_cve_count = len(package.vulnerabilities)
        sim_cve_count = len(sim_oracle_info.get("cves", []))
        
        vulns_removed = max(0, orig_cve_count - sim_cve_count)
        vulns_added = max(0, sim_cve_count - orig_cve_count)
        
        orig_lic_score = package.license_details[0].legal_risk_score if package.license_details else 0.0
        lic_diff = sim_lic_score - orig_lic_score
        
        orig_maint_score = package.maintenance_risks[0].maintenance_score if package.maintenance_risks else 100.0
        maint_diff = sim_maint_score - orig_maint_score

        return {
            "original_risk_score": orig_score,
            "original_category": orig_category,
            "simulated_risk_score": simulated_score,
            "simulated_category": simulated_category,
            "vulnerabilities_removed_count": vulns_removed,
            "vulnerabilities_added_count": vulns_added,
            "license_replaced_with": sim_lic,
            "license_risk_change": round(lic_diff, 2),
            "maintenance_score_change": round(maint_diff, 2),
            "remediation_applied_successfully": True,
            "remediation_details": f"Simulating version upgrade of {package.name} from {package.version} to {target_version}. Vulns count shifted from {orig_cve_count} to {sim_cve_count}."
        }
