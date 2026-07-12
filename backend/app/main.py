import urllib.parse
import hashlib
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
import os

from app.core.database import Base, engine, SessionLocal
from app.api.endpoints import auth, applications, sbom, graph_api, risk_api, reports_api, notifications
from app.models.models import User, Application, SBOMFile, Notification
from app.core.security import hash_password, UserRole
from app.tasks.celery_app import scan_sbom_task

app = FastAPI(
    title="Software Supply Chain Risk Scorer API",
    description="Enterprise SBOM Scorer & Security Dependency Graph Platform",
    version="1.0.0"
)

# CORS Policy configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], # In production, restrict to localhost:5173
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include endpoint maps
app.include_router(auth.router)
app.include_router(applications.router)
app.include_router(sbom.router)
app.include_router(graph_api.router)
app.include_router(risk_api.router)
app.include_router(reports_api.router)
app.include_router(notifications.router)

@app.on_event("startup")
def startup_db_setup():
    """Initializes tables and seeds default user credentials and projects."""
    Base.metadata.create_all(bind=engine)
    
    db = SessionLocal()
    try:
        # Seed users if none exist
        if db.query(User).count() == 0:
            print("Database empty. Seeding default user roles...")
            users_to_seed = [
                ("admin", "admin@enterprise.sec", "admin123", UserRole.ADMIN),
                ("analyst", "analyst@enterprise.sec", "analyst123", UserRole.ANALYST),
                ("developer", "developer@enterprise.sec", "developer123", UserRole.DEVELOPER),
                ("viewer", "viewer@enterprise.sec", "viewer123", UserRole.VIEWER)
            ]
            for username, email, pw, role in users_to_seed:
                db.add(User(
                    username=username,
                    email=email,
                    hashed_password=hash_password(pw),
                    role=role,
                    is_active=True
                ))
            db.commit()

        # Seed applications if none exist
        if db.query(Application).count() == 0:
            print("Seeding mock corporate applications and SBOM profiles...")
            owner = db.query(User).filter(User.role == UserRole.ADMIN).first()
            owner_id = owner.id if owner else None
            
            # Ecommerce portal
            ecom = Application(
                name="eCommerce Core Checkout Platform",
                business_criticality="High",
                department="Retail Payments",
                project="Consumer Web",
                owner_id=owner_id
            )
            # Portal API
            api_portal = Application(
                name="External Integrations Gateway APIs",
                business_criticality="Critical",
                department="B2B Partnerships",
                project="API Gateway",
                owner_id=owner_id
            )
            # HR internal system
            hr_app = Application(
                name="Employee Payroll Management Portal",
                business_criticality="Low",
                department="Human Resources",
                project="HR Admin",
                owner_id=owner_id
            )
            db.add_all([ecom, api_portal, hr_app])
            db.commit()
            db.refresh(ecom)
            db.refresh(api_portal)
            db.refresh(hr_app)

            # Seed pre-loaded CycloneDX SBOM files for ECom portal and API gateway
            # ecommerce SBOM - features Log4j (CVE vulnerability) and Lodash (expired & copyleft licensing risk)
            ecom_sbom_content = """{
  "bomFormat": "CycloneDX",
  "specVersion": "1.4",
  "serialNumber": "urn:uuid:3e671aba-723a-4927-a068-d069c9b5a034",
  "version": 1,
  "metadata": {
    "component": {
      "bom-ref": "ecommerce-core",
      "name": "eCommerce Core Checkout Platform",
      "version": "1.0.0",
      "purl": "pkg:maven/enterprise/ecommerce-core@1.0.0"
    }
  },
  "components": [
    {
      "bom-ref": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
      "name": "log4j-core",
      "version": "2.14.1",
      "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
      "publisher": "Apache Software Foundation",
      "licenses": [
        {
          "license": {
            "id": "Apache-2.0"
          }
        }
      ]
    },
    {
      "bom-ref": "pkg:npm/lodash@4.17.15",
      "name": "lodash",
      "version": "4.17.15",
      "purl": "pkg:npm/lodash@4.17.15",
      "licenses": [
        {
          "license": {
            "id": "MIT"
          }
        }
      ]
    },
    {
      "bom-ref": "pkg:npm/minimist@1.2.0",
      "name": "minimist",
      "version": "1.2.0",
      "purl": "pkg:npm/minimist@1.2.0",
      "licenses": [
        {
          "license": {
            "id": "MIT"
          }
        }
      ]
    },
    {
      "bom-ref": "pkg:npm/gpl-lib-core@1.0.0",
      "name": "gpl-lib-core",
      "version": "1.0.0",
      "purl": "pkg:npm/gpl-lib-core@1.0.0",
      "licenses": [
        {
          "license": {
            "id": "GPL-3.0"
          }
        }
      ]
    }
  ],
  "dependencies": [
    {
      "ref": "ecommerce-core",
      "dependsOn": [
        "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
        "pkg:npm/lodash@4.17.15"
      ]
    },
    {
      "ref": "pkg:npm/lodash@4.17.15",
      "dependsOn": [
        "pkg:npm/minimist@1.2.0",
        "pkg:npm/gpl-lib-core@1.0.0"
      ]
    }
  ]
}"""

            # API Gateway SBOM: spring-core vulnerability (spring4shell) + axios (SSRF warning)
            api_sbom_content = """{
  "bomFormat": "CycloneDX",
  "specVersion": "1.4",
  "version": 1,
  "metadata": {
    "component": {
      "bom-ref": "api-gateway",
      "name": "External Integrations Gateway APIs",
      "version": "2.4.0",
      "purl": "pkg:maven/enterprise/api-gateway@2.4.0"
    }
  },
  "components": [
    {
      "bom-ref": "pkg:maven/org.springframework/spring-core@5.3.15",
      "name": "spring-core",
      "version": "5.3.15",
      "purl": "pkg:maven/org.springframework/spring-core@5.3.15",
      "licenses": [
        {
          "license": {
            "id": "Apache-2.0"
          }
        }
      ]
    },
    {
      "bom-ref": "pkg:npm/axios@1.5.0",
      "name": "axios",
      "version": "1.5.0",
      "purl": "pkg:npm/axios@1.5.0",
      "licenses": [
        {
          "license": {
            "id": "MIT"
          }
        }
      ]
    },
    {
      "bom-ref": "pkg:npm/abandoned-logger@0.1.0",
      "name": "abandoned-logger",
      "version": "0.1.0",
      "purl": "pkg:npm/abandoned-logger@0.1.0",
      "licenses": [
        {
          "license": {
            "id": "MIT"
          }
        }
      ]
    }
  ],
  "dependencies": [
    {
      "ref": "api-gateway",
      "dependsOn": [
        "pkg:maven/org.springframework/spring-core@5.3.15",
        "pkg:npm/axios@1.5.0"
      ]
    },
    {
      "ref": "pkg:npm/axios@1.5.0",
      "dependsOn": [
        "pkg:npm/abandoned-logger@0.1.0"
      ]
    }
  ]
}"""

            # Save and Scan E-Commerce SBOM
            sbom_ecom = SBOMFile(
                application_id=ecom.id,
                filename="ecommerce_checkouts_cyclonedx.json",
                file_size=len(ecom_sbom_content),
                format="CycloneDX",
                file_hash=hashlib.sha256(ecom_sbom_content.encode("utf-8")).hexdigest(),
                raw_content=ecom_sbom_content,
                status="Pending"
            )
            # Save and Scan API Gateway SBOM
            sbom_api = SBOMFile(
                application_id=api_portal.id,
                filename="api_integrations_spdx.json",
                file_size=len(api_sbom_content),
                format="CycloneDX",
                file_hash=hashlib.sha256(api_sbom_content.encode("utf-8")).hexdigest(),
                raw_content=api_sbom_content,
                status="Pending"
            )

            db.add_all([sbom_ecom, sbom_api])
            db.commit()

            # Execute scans synchronously for seeded start
            # Celery will run task eagerly since we forced it for db setup thread/local fallbacks
            try:
                scan_sbom_task(sbom_ecom.id)
                scan_sbom_task(sbom_api.id)
            except Exception as e:
                print(f"Non-fatal error running seed scan tasks: {e}")
                
            db.add(Notification(
                user_id=None,
                title="System Initialized",
                message="Enterprise Software Supply Chain Risk Scorer online. Seed configurations successfully loaded.",
                severity="info"
            ))
            db.commit()
            
    except Exception as e:
        print(f"Error seeding database: {e}")
    finally:
        db.close()

@app.get("/")
def read_root():
    return {"status": "ok", "app": "Software Supply Chain Risk Scorer API"}
