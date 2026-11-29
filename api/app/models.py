from pydantic import BaseModel, ConfigDict, Field
from enum import Enum
from typing import List, Optional
from datetime import datetime

class ScanStatus(str, Enum):
    PENDING = "pending"
    SCANNING = "scanning"
    COMPLETED = "completed"
    FAILED = "failed"

class ScanResponse(BaseModel):
    scan_id: str
    status: ScanStatus

class FileResult(BaseModel):
    filename: str
    is_malicious: bool
    threat_name: Optional[str]
    scan_time: datetime

class ScanResult(BaseModel):
    scan_id: str
    status: ScanStatus
    results: List[FileResult]
    started_at: datetime
    completed_at: Optional[datetime]
    total_files: int
    infected_files: int
    error: Optional[str] = None

class MultipartInit(BaseModel):
    filename: str
    file_size: int
    content_type: str = "application/zip"

class MultipartUploadURL(BaseModel):
    upload_id: str
    part_number: int
    url: str

class UploadComplete(BaseModel):
    upload_id: str
    scan_id: str
    status: str = "queued"


class PartInfo(BaseModel):
    """One uploaded part, as sent by the client (extra fields such as ETag are fine)."""
    model_config = ConfigDict(extra="allow")
    PartNumber: int = Field(ge=1, le=10000)
