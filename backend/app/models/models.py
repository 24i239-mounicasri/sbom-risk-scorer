import datetime
from sqlalchemy import Column, Integer, String, Boolean, Float, DateTime, ForeignKey, Text, JSON, Table
from sqlalchemy.orm import relationship

from app.core.database import Base

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(100), unique=True, index=True, nullable=False)
    email = Column(String(255), unique=True, index=True, nullable=False)
    hashed_password = Column(String(255), nullable=False)
    role = Column(String(50), default="Viewer", nullable=False)  # Admin, Security Analyst, Developer, Viewer
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.datetime.utcnow, onupdate=datetime.datetime.utcnow)

    # Relationships
    applications = relationship("Application", back_populates="owner")
    audit_logs = relationship("AuditLog", back_populates="user")
    notifications = relationship("Notification", back_populates="user")


class Application(Base):
    __tablename__ = "applications"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(255), unique=True, index=True, nullable=False)
    business_criticality = Column(String(50), default="Medium", nullable=False)  # Low, Medium, High, Critical
    department = Column(String(255), nullable=True)
    project = Column(String(255), nullable=True)
    owner_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.datetime.utcnow, onupdate=datetime.datetime.utcnow)

    # Relationships
    owner = relationship("User", back_populates="applications")
    sbom_files = relationship("SBOMFile", back_populates="application", cascade="all, delete-orphan")
    packages = relationship("Package", back_populates="application", cascade="all, delete-orphan")
    dependencies = relationship("Dependency", back_populates="application", cascade="all, delete-orphan")
    risk_scores = relationship("RiskScore", back_populates="application", cascade="all, delete-orphan")
    recommendations = relationship("Recommendation", back_populates="application", cascade="all, delete-orphan")


class SBOMFile(Base):
    __tablename__ = "sbom_files"

    id = Column(Integer, primary_key=True, index=True)
    application_id = Column(Integer, ForeignKey("applications.id"), nullable=False)
    filename = Column(String(255), nullable=False)
    file_size = Column(Integer, nullable=False)  # in bytes
    format = Column(String(50), nullable=False)  # CycloneDX, SPDX, CSV
    file_hash = Column(String(255), nullable=False)
    raw_content = Column(Text, nullable=True)
    status = Column(String(50), default="Pending", nullable=False)  # Pending, Scanning, Completed, Failed
    error_message = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

    # Relationships
    application = relationship("Application", back_populates="sbom_files")
    packages = relationship("Package", back_populates="sbom_file", cascade="all, delete-orphan")
    dependencies = relationship("Dependency", back_populates="sbom_file", cascade="all, delete-orphan")
    risk_scores = relationship("RiskScore", back_populates="sbom_file", cascade="all, delete-orphan")
    recommendations = relationship("Recommendation", back_populates="sbom_file", cascade="all, delete-orphan")


class Package(Base):
    __tablename__ = "packages"

    id = Column(Integer, primary_key=True, index=True)
    application_id = Column(Integer, ForeignKey("applications.id"), nullable=False)
    sbom_file_id = Column(Integer, ForeignKey("sbom_files.id"), nullable=False)
    name = Column(String(255), index=True, nullable=False)
    version = Column(String(100), nullable=False)
    purl = Column(String(500), nullable=True)
    supplier = Column(String(255), nullable=True)
    license = Column(String(100), default="Unknown", nullable=False)
    hashes = Column(JSON, nullable=True)  # MD5, SHA-1, SHA-256 dict
    external_refs = Column(JSON, nullable=True)
    depth = Column(Integer, default=0, nullable=False)
    relationship_type = Column(String(50), default="Direct", nullable=False)  # Direct, Transitive
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

    # Relationships
    application = relationship("Application", back_populates="packages")
    sbom_file = relationship("SBOMFile", back_populates="packages")
    vulnerabilities = relationship("Vulnerability", back_populates="package", cascade="all, delete-orphan")
    license_details = relationship("LicenseDetail", back_populates="package", cascade="all, delete-orphan")
    maintenance_risks = relationship("MaintenanceRisk", back_populates="package", cascade="all, delete-orphan")
    recommendations = relationship("Recommendation", back_populates="package", cascade="all, delete-orphan")


class Dependency(Base):
    __tablename__ = "dependencies"

    id = Column(Integer, primary_key=True, index=True)
    application_id = Column(Integer, ForeignKey("applications.id"), nullable=False)
    sbom_file_id = Column(Integer, ForeignKey("sbom_files.id"), nullable=False)
    parent_package_id = Column(Integer, ForeignKey("packages.id"), nullable=False)
    child_package_id = Column(Integer, ForeignKey("packages.id"), nullable=False)
    dependency_type = Column(String(50), default="Direct", nullable=False)  # Direct, Transitive

    # Relationships
    application = relationship("Application", back_populates="dependencies")
    sbom_file = relationship("SBOMFile", back_populates="dependencies")
    parent_package = relationship("Package", foreign_keys=[parent_package_id])
    child_package = relationship("Package", foreign_keys=[child_package_id])


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id = Column(Integer, primary_key=True, index=True)
    package_id = Column(Integer, ForeignKey("packages.id"), nullable=False)
    cve = Column(String(50), index=True, nullable=False)
    cvss = Column(Float, nullable=False)
    severity = Column(String(50), nullable=False)  # Critical, High, Medium, Low
    exploit_exists = Column(Boolean, default=False, nullable=False)
    patch_exists = Column(Boolean, default=False, nullable=False)
    risk_level = Column(String(50), nullable=False)  # Critical, High, Medium, Low
    description = Column(Text, nullable=True)
    recommendation = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

    # Relationships
    package = relationship("Package", back_populates="vulnerabilities")


class LicenseDetail(Base):
    __tablename__ = "license_details"

    id = Column(Integer, primary_key=True, index=True)
    package_id = Column(Integer, ForeignKey("packages.id"), nullable=False)
    spdx_id = Column(String(100), nullable=False)
    raw_license = Column(String(255), nullable=False)
    license_type = Column(String(100), nullable=False)  # Permissive, Weak Copyleft, Strong Copyleft, Proprietary, Unknown
    legal_risk_score = Column(Float, default=0.0, nullable=False)  # 0 to 100
    compatibility_status = Column(String(50), nullable=False)  # Compatible, Conflicting, Warning
    conflict_description = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

    # Relationships
    package = relationship("Package", back_populates="license_details")


class MaintenanceRisk(Base):
    __tablename__ = "maintenance_risks"

    id = Column(Integer, primary_key=True, index=True)
    package_id = Column(Integer, ForeignKey("packages.id"), nullable=False)
    no_updates_2y = Column(Boolean, default=False, nullable=False)
    no_maintainer = Column(Boolean, default=False, nullable=False)
    deprecated = Column(Boolean, default=False, nullable=False)
    archived = Column(Boolean, default=False, nullable=False)
    bus_factor = Column(Integer, default=1, nullable=False)
    downloads = Column(Integer, default=0, nullable=False)
    stars = Column(Integer, default=0, nullable=False)
    forks = Column(Integer, default=0, nullable=False)
    open_issues = Column(Integer, default=0, nullable=False)
    maintenance_score = Column(Float, default=100.0, nullable=False)  # 0 to 100
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

    # Relationships
    package = relationship("Package", back_populates="maintenance_risks")


class RiskScore(Base):
    __tablename__ = "risk_scores"

    id = Column(Integer, primary_key=True, index=True)
    application_id = Column(Integer, ForeignKey("applications.id"), nullable=False)
    sbom_file_id = Column(Integer, ForeignKey("sbom_files.id"), nullable=False)
    vulnerability_score = Column(Float, nullable=False)  # 0 to 100
    license_risk = Column(Float, nullable=False)  # 0 to 100
    maintenance_risk = Column(Float, nullable=False)  # 0 to 100
    depth_score = Column(Float, nullable=False)  # 0 to 100
    business_criticality_score = Column(Float, nullable=False)  # 0 to 100
    composite_score = Column(Float, nullable=False)  # 0 to 100
    category = Column(String(50), nullable=False)  # Safe, Moderate, High, Critical, Very Critical
    predicted_category = Column(String(50), nullable=True)  # AI Prediction
    prediction_confidence = Column(Float, nullable=True)
    ai_explanation = Column(JSON, nullable=True)  # Features & contributions (SHAP data)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

    # Relationships
    application = relationship("Application", back_populates="risk_scores")
    sbom_file = relationship("SBOMFile", back_populates="risk_scores")


class Recommendation(Base):
    __tablename__ = "recommendations"

    id = Column(Integer, primary_key=True, index=True)
    application_id = Column(Integer, ForeignKey("applications.id"), nullable=False)
    sbom_file_id = Column(Integer, ForeignKey("sbom_files.id"), nullable=False)
    package_id = Column(Integer, ForeignKey("packages.id"), nullable=True)  # Can be empty for general suggestions
    action_type = Column(String(100), nullable=False)  # Update version, Swap duplicate, Replace GPL license, etc.
    priority = Column(String(50), nullable=False)  # Critical, High, Medium, Low
    description = Column(Text, nullable=False)
    current_value = Column(String(255), nullable=True)
    recommended_value = Column(String(255), nullable=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

    # Relationships
    application = relationship("Application", back_populates="recommendations")
    sbom_file = relationship("SBOMFile", back_populates="recommendations")
    package = relationship("Package", back_populates="recommendations")


class Notification(Base):
    __tablename__ = "notifications"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)  # Nullable: broadcast to all users
    title = Column(String(255), nullable=False)
    message = Column(Text, nullable=False)
    severity = Column(String(50), default="info", nullable=False)  # info, warning, error, critical
    read = Column(Boolean, default=False, nullable=False)
    link = Column(String(255), nullable=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

    # Relationships
    user = relationship("User", back_populates="notifications")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    action = Column(String(255), nullable=False)  # "SBOM_UPLOAD", "USER_LOGIN", "USER_SIGNUP", etc.
    ip_address = Column(String(100), nullable=True)
    details = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

    # Relationships
    user = relationship("User", back_populates="audit_logs")
