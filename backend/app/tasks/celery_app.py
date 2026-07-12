import os
import hashlib
from celery import Celery
from celery.schedules import crontab
from sqlalchemy.orm import Session

# Initialize Celery app instance
redis_url = os.getenv("CELERY_BROKER_URL", "redis://localhost:6379/0")
celery = Celery("sbom_tasks", broker=redis_url, backend=redis_url)

# Celery configs
celery.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
)

# Optional scheduled rescans
celery.conf.beat_schedule = {
    "nightly-vulnerability-rescan": {
        "task": "app.tasks.celery_app.scheduled_rescan_task",
        "schedule": crontab(hour=0, minute=0), # every night at midnight
    }
}

# If running locally without redis, force eager execution (runs in same thread)
# We test redis connection to override.
try:
    import redis
    r = redis.from_url(redis_url, socket_connect_timeout=1.0)
    r.ping()
except Exception:
    print("Warning: Redis broker offline. Celery will execute tasks in synchronous Eager Mode.")
    celery.conf.task_always_eager = True
    celery.conf.task_eager_propagates = True

@celery.task
def scan_sbom_task(sbom_file_id: int):
    """
    Background Task:
    1. Parse SBOM nodes and relationships.
    2. Populate Packages and Dependencies tables.
    3. Run Vulnerability check, License analyzer, and Maintenance profiles.
    4. Calculate Composite score & execute ML Risk Inference.
    5. Formulate prioritizing recommendations.
    6. Update SBOM status to Completed or Failed.
    """
    # Lazy imports to prevent startup loops
    from app.core.database import SessionLocal
    from app.models.models import SBOMFile, Package, Dependency, RiskScore, Recommendation, AuditLog, Notification
    from app.services.parsers import SBOMParser
    from app.services.risk_engines import RiskScoringEngine
    from app.services.prediction import ai_risk_engine
    
    db = SessionLocal()
    try:
        sbom = db.query(SBOMFile).filter(SBOMFile.id == sbom_file_id).first()
        if not sbom:
            return f"SBOM File {sbom_file_id} not found."
            
        sbom.status = "Scanning"
        db.commit()

        app = sbom.application
        
        # 1. Parse content
        app_name, parsed_pkgs, edges = SBOMParser.parse(sbom.raw_content, sbom.filename)
        
        # Update App name if it remains generic
        if app.name.startswith("Imported App") or app.name == "temp":
            app.name = app_name
            db.commit()

        # Database mapping ref links
        db_packages = {}
        
        engine = RiskScoringEngine(db)
        
        # 2. Add packages and scan their risks
        vuln_scores = []
        lic_risks = []
        maint_risks = []
        max_depth = 1

        for p_data in parsed_pkgs:
            # Create Package ORM record
            pkg = Package(
                application_id=sbom.application_id,
                sbom_file_id=sbom.id,
                name=p_data["name"],
                version=p_data["version"],
                purl=p_data.get("purl"),
                supplier=p_data.get("supplier"),
                license=p_data.get("license"),
                hashes=p_data.get("hashes"),
                external_refs=p_data.get("external_refs"),
                depth=p_data.get("depth", 1),
                relationship_type=p_data.get("relationship_type", "Direct")
            )
            db.add(pkg)
            db.flush() # obtain pkg.id
            
            db_packages[pkg.name] = pkg
            
            # Query risk indices
            scanned = engine.scan_package_details(pkg, app.business_criticality)
            vuln_scores.append(scanned["vulnerability_score"])
            lic_risks.append(scanned["license_risk"])
            maint_risks.append(scanned["maintenance_risk"])
            max_depth = max(max_depth, pkg.depth)

        # 3. Add Dependency links
        for parent_name, child_name in edges:
            parent_pkg = db_packages.get(parent_name)
            child_pkg = db_packages.get(child_name)
            
            if parent_pkg and child_pkg:
                dep_edge = Dependency(
                    application_id=sbom.application_id,
                    sbom_file_id=sbom.id,
                    parent_package_id=parent_pkg.id,
                    child_package_id=child_pkg.id,
                    dependency_type=child_pkg.relationship_type
                )
                db.add(dep_edge)

        # Calculate averages for composite scorer
        avg_vuln = sum(vuln_scores) / len(vuln_scores) if vuln_scores else 0.0
        avg_lic = sum(lic_risks) / len(lic_risks) if lic_risks else 0.0
        avg_maint = sum(maint_risks) / len(maint_risks) if maint_risks else 0.0

        # Calculate Composite Scorer
        composite_score, category, criticality_score = engine.calculate_composite_score(
            avg_vuln, avg_lic, avg_maint, max_depth, app.business_criticality
        )

        # 4. Train/Bootstrap and run AI Inference Classifier
        ai_result = ai_risk_engine.predict(
            vulnerability_score=avg_vuln,
            license_risk=avg_lic,
            maintenance_risk=avg_maint,
            dependency_depth=max_depth,
            business_criticality_score=criticality_score
        )

        risk_record = RiskScore(
            application_id=sbom.application_id,
            sbom_file_id=sbom.id,
            vulnerability_score=round(avg_vuln, 2),
            license_risk=round(avg_lic, 2),
            maintenance_risk=round(avg_maint, 2),
            depth_score=round(min(10.0 * max_depth, 100.0), 2),
            business_criticality_score=criticality_score,
            composite_score=composite_score,
            category=category,
            predicted_category=ai_result.get("category"),
            prediction_confidence=ai_result.get("confidence"),
            ai_explanation=ai_result.get("explanations")
        )
        db.add(risk_record)

        # 5. Populate prioritized recommendations
        # Collect top vulnerable package details
        for pkg_name, pkg in db_packages.items():
            # Vulnerability upgrade advice
            if pkg.vulnerabilities:
                max_v = max(pkg.vulnerabilities, key=lambda x: x.cvss)
                rec = Recommendation(
                    application_id=sbom.application_id,
                    sbom_file_id=sbom.id,
                    package_id=pkg.id,
                    action_type="Upgrade Package",
                    priority="Critical" if max_v.severity == "Critical" else "High" if max_v.severity == "High" else "Medium",
                    description=f"Upgrade version of package '{pkg.name}' from v{pkg.version} to fix vulnerability {max_v.cve}.",
                    current_value=pkg.version,
                    recommended_value=max_v.recommendation.split("version")[-1].strip().rstrip(".") if "version" in max_v.recommendation else "Latest Patched"
                )
                db.add(rec)
                
            # Copyleft licenses replacement advice
            if pkg.license_details and pkg.license_details[0].legal_risk_score >= 60.0:
                det = pkg.license_details[0]
                rec = Recommendation(
                    application_id=sbom.application_id,
                    sbom_file_id=sbom.id,
                    package_id=pkg.id,
                    action_type="Replace Restrictive License Package",
                    priority="High",
                    description=f"Package '{pkg.name}' uses license {pkg.license} flagging copyright exposures. Swap with a permissive alternative.",
                    current_value=pkg.license,
                    recommended_value="MIT / Apache-2.0 alternative"
                )
                db.add(rec)

            # Maintenance replacement advice
            if pkg.maintenance_risks and pkg.maintenance_risks[0].maintenance_score < 40.0:
                m = pkg.maintenance_risks[0]
                rec = Recommendation(
                    application_id=sbom.application_id,
                    sbom_file_id=sbom.id,
                    package_id=pkg.id,
                    action_type="Replace Abandoned Library",
                    priority="Medium",
                    description=f"Package '{pkg.name}' is unmaintained or deprecated (maintenance score: {m.maintenance_score}%). Swap with a maintained library.",
                    current_value=f"Score: {m.maintenance_score}",
                    recommended_value="Maintained community fork"
                )
                db.add(rec)

        # AuditLog entry
        log = AuditLog(
            user_id=None,
            action="SBOM_SCAN_FINISHED",
            details=f"Parsed SBOM file {sbom.filename}. Score: {composite_score} ({category}). Total packges: {len(parsed_pkgs)}"
        )
        db.add(log)

        # Trigger notification if composite score is Critical
        if category in ["Critical", "Very Critical"]:
            alert = Notification(
                user_id=None,
                title=f"Critical Risk Detected: {app.name}",
                message=f"Application {app.name} scanned with a risk index of {composite_score} ({category}). Legal or security vulnerabilities require attention.",
                severity="critical",
                link=f"/applications/{app.id}"
            )
            db.add(alert)
        elif avg_vuln > 50.0:
            alert = Notification(
                user_id=None,
                title=f"Security Alert: {app.name}",
                message=f"Scan revealed high density of unresolved CVE dependencies in application {app.name}.",
                severity="warning",
                link=f"/applications/{app.id}"
            )
            db.add(alert)

        sbom.status = "Completed"
        db.commit()
        return f"Successfully scanned SBOM File {sbom.filename}."
        
    except Exception as e:
        db.rollback()
        # Mark scanning as failed
        try:
            sbom = db.query(SBOMFile).filter(SBOMFile.id == sbom_file_id).first()
            if sbom:
                sbom.status = "Failed"
                sbom.error_message = str(e)
                db.commit()
        except:
            pass
        return f"Scanning failed for SBOM File {sbom_file_id}: {str(e)}"
    finally:
        db.close()

@celery.task
def scheduled_rescan_task():
    """
    Cron Task:
    1. Collects all completed active applications.
    2. Fetches the latest SBOM file.
    3. Re-runs the scanner simulation.
    4. Triggers notifications if any new CVE matches occur or scores rise.
    """
    from app.core.database import SessionLocal
    from app.models.models import Application, SBOMFile, Notification
    db = SessionLocal()
    try:
        apps = db.query(Application).all()
        scanned_count = 0
        for app in apps:
            latest_sbom = db.query(SBOMFile).filter(
                SBOMFile.application_id == app.id,
                SBOMFile.status == "Completed"
            ).order_by(SBOMFile.created_at.desc()).first()
            
            if latest_sbom:
                # Re-submit scan
                scan_sbom_task.delay(latest_sbom.id)
                scanned_count += 1
        return f"Rescanned {scanned_count} active software products."
    finally:
        db.close()
