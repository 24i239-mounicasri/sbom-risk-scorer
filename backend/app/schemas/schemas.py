from pydantic import BaseModel, EmailStr, Field
from typing import Optional, List, Dict, Any
from datetime import datetime

# --- Authentication & User ---
class UserBase(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    email: EmailStr
    role: str = "Viewer"

class UserCreate(UserBase):
    password: str = Field(..., min_length=6)

class UserResponse(UserBase):
    id: int
    is_active: bool
    created_at: datetime

    class Config:
        from_attributes = True

class UserLogin(BaseModel):
    username: str
    password: str

class Token(BaseModel):
    access_token: str
    token_type: str
    user: UserResponse

class TokenData(BaseModel):
    username: Optional[str] = None
    role: Optional[str] = None


# --- Application ---
class ApplicationBase(BaseModel):
    name: str = Field(..., min_length=2, max_length=100)
    business_criticality: str = "Medium" # Low, Medium, High, Critical
    department: Optional[str] = None
    project: Optional[str] = None

class ApplicationCreate(ApplicationBase):
    pass

class ApplicationResponse(ApplicationBase):
    id: int
    owner_id: Optional[int] = None
    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True


# --- Vulnerability ---
class VulnerabilityResponse(BaseModel):
    id: int
    package_id: int
    cve: str
    cvss: float
    severity: str
    exploit_exists: bool
    patch_exists: bool
    risk_level: str
    description: Optional[str] = None
    recommendation: Optional[str] = None
    created_at: datetime

    class Config:
        from_attributes = True


# --- License Detail ---
class LicenseDetailResponse(BaseModel):
    id: int
    package_id: int
    spdx_id: str
    raw_license: str
    license_type: str
    legal_risk_score: float
    compatibility_status: str
    conflict_description: Optional[str] = None

    class Config:
        from_attributes = True


# --- Maintenance Risk ---
class MaintenanceResponse(BaseModel):
    id: int
    package_id: int
    no_updates_2y: bool
    no_maintainer: bool
    deprecated: bool
    archived: bool
    bus_factor: int
    downloads: int
    stars: int
    forks: int
    open_issues: int
    maintenance_score: float

    class Config:
        from_attributes = True


# --- Package ---
class PackageResponse(BaseModel):
    id: int
    application_id: int
    sbom_file_id: int
    name: str
    version: str
    purl: Optional[str] = None
    supplier: Optional[str] = None
    license: str
    hashes: Optional[Dict[str, str]] = None
    external_refs: Optional[List[Dict[str, Any]]] = None
    depth: int
    relationship_type: str
    vulnerabilities: List[VulnerabilityResponse] = []
    license_details: List[LicenseDetailResponse] = []
    maintenance_risks: List[MaintenanceResponse] = []

    class Config:
        from_attributes = True


# --- Risk Score & Explanations ---
class RiskScoreResponse(BaseModel):
    id: int
    application_id: int
    sbom_file_id: int
    vulnerability_score: float
    license_risk: float
    maintenance_risk: float
    depth_score: float
    business_criticality_score: float
    composite_score: float
    category: str
    predicted_category: Optional[str] = None
    prediction_confidence: Optional[float] = None
    ai_explanation: Optional[Dict[str, Any]] = None
    created_at: datetime

    class Config:
        from_attributes = True

# --- Recommendation ---
class RecommendationResponse(BaseModel):
    id: int
    application_id: int
    sbom_file_id: int
    package_id: Optional[int] = None
    action_type: str
    priority: str  # Critical, High, Medium, Low
    description: str
    current_value: Optional[str] = None
    recommended_value: Optional[str] = None
    package_name: Optional[str] = None
    package_version: Optional[str] = None

    class Config:
        from_attributes = True


# --- SBOM File ---
class SBOMFileResponse(BaseModel):
    id: int
    application_id: int
    filename: str
    file_size: int
    format: str
    file_hash: str
    status: str
    error_message: Optional[str] = None
    created_at: datetime
    risk_scores: List[RiskScoreResponse] = []

    class Config:
        from_attributes = True


# --- Notifications ---
class NotificationResponse(BaseModel):
    id: int
    user_id: Optional[int] = None
    title: str
    message: str
    severity: str
    read: bool
    link: Optional[str] = None
    created_at: datetime

    class Config:
        from_attributes = True


# --- Audit Logs ---
class AuditLogResponse(BaseModel):
    id: int
    user_id: Optional[int] = None
    action: str
    ip_address: Optional[str] = None
    details: Optional[str] = None
    created_at: datetime

    class Config:
        from_attributes = True


# --- What-If Simulation Request & Response ---
class WhatIfRequest(BaseModel):
    application_id: int
    package_id: int
    target_version: str

class WhatIfResponse(BaseModel):
    original_risk_score: float
    original_category: str
    simulated_risk_score: float
    simulated_category: str
    vulnerabilities_removed_count: int
    vulnerabilities_added_count: int
    license_replaced_with: str
    license_risk_change: float
    maintenance_score_change: float
    remediation_applied_successfully: bool
    remediation_details: str


# --- SBOM Comparison Request & Response ---
class SBOMCompareRequest(BaseModel):
    sbom_a_id: int
    sbom_b_id: int

class DependencyDiffItem(BaseModel):
    name: str
    version_a: Optional[str] = None
    version_b: Optional[str] = None
    change_type: str  # added, removed, upgraded, downgraded
    risk_influence: str  # positive, negative, neutral

class SBOMCompareResponse(BaseModel):
    application_name: str
    filename_a: str
    filename_b: str
    added_count: int
    removed_count: int
    modified_count: int
    risk_score_a: float
    risk_score_b: float
    diff: List[DependencyDiffItem]


# --- Compliance Policy Item ---
class CompliancePolicyItem(BaseModel):
    id: str  # e.g., NIST-800-218-1, OWASP-A06
    name: str
    framework: str # NIST, OWASP, EO14028, OpenSSF
    description: str
    status: str # Pass, Fail, Warning
    details: str
    score: float # 0 to 100

class ComplianceSummaryResponse(BaseModel):
    compliance_score: float  # 0 to 100 percentage
    policies: List[CompliancePolicyItem]
