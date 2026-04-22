"""SQLAlchemy async models for the ASM platform."""
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    Boolean, Column, ForeignKey, Index, Integer, String, Text,
    TIMESTAMP, UniqueConstraint, event,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, relationship


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


TS = TIMESTAMP(timezone=True)


class Base(DeclarativeBase):
    __allow_unmapped__ = True


class Organization(Base):
    __tablename__ = "organizations"
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name = Column(String(255), nullable=False, unique=True)
    created_at = Column(TS, nullable=False, default=_utcnow)
    assets = relationship("Asset", back_populates="organization")
    scan_runs = relationship("ScanRun", back_populates="organization")
    findings = relationship("Finding", back_populates="organization")


class Asset(Base):
    __tablename__ = "assets"
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id = Column(UUID(as_uuid=True), ForeignKey("organizations.id"), nullable=False)
    type = Column(String(50), nullable=False)
    value = Column(Text, nullable=False)
    tags = Column(JSONB, nullable=False, default=dict)
    asset_metadata = Column('metadata', JSONB, nullable=True)
    created_at = Column(TS, nullable=False, default=_utcnow)
    updated_at = Column(TS, nullable=False, default=_utcnow, onupdate=_utcnow)
    organization = relationship("Organization", back_populates="assets")
    scan_targets = relationship("ScanTarget", back_populates="asset")
    findings = relationship("Finding", back_populates="asset")
    __table_args__ = (
        UniqueConstraint("org_id", "type", "value", name="uq_asset_org_type_value"),
        Index("ix_assets_org_id", "org_id"),
        Index("ix_assets_value", "value"),
    )


class ScanRun(Base):
    __tablename__ = "scan_runs"
    VALID_STATUSES = {"pending", "running", "completed", "failed", "cancelled"}
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id = Column(UUID(as_uuid=True), ForeignKey("organizations.id"), nullable=False)
    status = Column(String(20), nullable=False, default="pending")
    mode = Column(String(10), nullable=False, default="full")
    config = Column(JSONB, nullable=False, default=dict)
    started_at = Column(TS)
    finished_at = Column(TS)
    created_at = Column(TS, nullable=False, default=_utcnow)
    organization = relationship("Organization", back_populates="scan_runs")
    scan_targets = relationship("ScanTarget", back_populates="scan_run")
    tool_executions = relationship("ToolExecution", back_populates="scan_run")
    findings = relationship("Finding", back_populates="scan_run")
    __table_args__ = (
        Index("ix_scan_runs_org_id", "org_id"),
    )


@event.listens_for(ScanRun.status, "set")
def _validate_scan_run_status(target: ScanRun, value: str, oldvalue: Any, initiator: Any) -> str:
    if value not in ScanRun.VALID_STATUSES:
        raise ValueError(f"Invalid ScanRun status: {value!r}")
    return value


class ScanTarget(Base):
    __tablename__ = "scan_targets"
    scan_run_id = Column(UUID(as_uuid=True), ForeignKey("scan_runs.id"), primary_key=True)
    asset_id = Column(UUID(as_uuid=True), ForeignKey("assets.id"), primary_key=True)
    origin = Column(String(20), nullable=False, default="seed")
    scan_run = relationship("ScanRun", back_populates="scan_targets")
    asset = relationship("Asset", back_populates="scan_targets")


class ToolExecution(Base):
    __tablename__ = "tool_executions"
    VALID_STATUSES = {"pending", "running", "completed", "errored", "skipped"}
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    scan_run_id = Column(UUID(as_uuid=True), ForeignKey("scan_runs.id"), nullable=False)
    tool_name = Column(String(100), nullable=False)
    stage = Column(String(50), nullable=False)
    tier = Column(Integer, nullable=False, default=1)
    chunk_index = Column(Integer, nullable=False, default=0)
    chunk_total = Column(Integer, nullable=False, default=1)
    status = Column(String(20), nullable=False, default="pending")
    raw_output = Column(JSONB)
    error_msg = Column(Text)
    started_at = Column(TS)
    finished_at = Column(TS)
    scan_run = relationship("ScanRun", back_populates="tool_executions")
    __table_args__ = (
        Index("idx_tool_executions_scan_run", "scan_run_id"),
        Index("idx_tool_executions_tool_stage", "tool_name", "stage"),
    )


class Finding(Base):
    __tablename__ = "findings"
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id = Column(UUID(as_uuid=True), ForeignKey("organizations.id"), nullable=False)
    asset_id = Column(UUID(as_uuid=True), ForeignKey("assets.id"), nullable=False)
    scan_run_id = Column(UUID(as_uuid=True), ForeignKey("scan_runs.id"), nullable=False)
    tool_name = Column(String(100), nullable=False)
    finding_type = Column(String(100), nullable=False)
    severity = Column(String(20))
    title = Column(Text, nullable=False)
    detail = Column(JSONB, nullable=False, default=dict)
    ocsf = Column(JSONB)
    fingerprint = Column(Text, nullable=False)
    source_count = Column(Integer, nullable=False, default=1)
    confidence = Column(String(10), nullable=False, default="low")
    sources = Column(JSONB, nullable=False, default=list)
    status = Column(String(20), nullable=False, default='open')
    resolved_at = Column(TS, nullable=True)
    first_seen = Column(TS, nullable=False, default=_utcnow)
    last_seen = Column(TS, nullable=False, default=_utcnow)
    organization = relationship("Organization", back_populates="findings")
    asset = relationship("Asset", back_populates="findings")
    scan_run = relationship("ScanRun", back_populates="findings")
    __table_args__ = (
        UniqueConstraint("asset_id", "fingerprint", name="uq_findings_asset_fingerprint"),
        Index("idx_findings_ocsf", "ocsf", postgresql_using="gin"),
        Index("idx_findings_scan_run", "scan_run_id"),
        Index("idx_findings_asset", "asset_id"),
        Index("ix_findings_org_id", "org_id"),
        Index("ix_findings_severity", "severity"),
        Index("ix_findings_status", "status"),
    )


class ToolRegistry(Base):
    __tablename__ = "tool_registry"
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name = Column(String(100), nullable=False, unique=True)
    stage = Column(String(50), nullable=False)
    version = Column(Text)
    enabled = Column(Boolean, nullable=False, default=True)
    config = Column(JSONB, nullable=False, default=dict)
