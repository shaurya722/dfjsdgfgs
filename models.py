from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any, Union
from datetime import datetime
from enum import Enum

class ProviderType(str, Enum):
    OLLAMA = "ollama"
    OPENAI = "openai"
    COHERE = "cohere"
    ANTHROPIC = "anthropic"
    HUGGINGFACE = "huggingface"

class ConfigurationStatus(str, Enum):
    ACTIVE = "active"
    INACTIVE = "inactive"
    TESTING = "testing"

class APIKeyRequest(BaseModel):
    provider: ProviderType
    api_key: str
    description: Optional[str] = None

class APIKeyResponse(BaseModel):
    provider: ProviderType
    description: Optional[str] = None
    created_at: datetime
    last_used: Optional[datetime] = None

class TargetLLMConfig(BaseModel):
    target_provider: ProviderType
    target_model: str
    api_key_required: bool = True
    base_url: Optional[str] = None  # For custom endpoints like Ollama
    temperature: Optional[float] = Field(default=0.7, ge=0.0, le=2.0)
    max_tokens: Optional[int] = Field(default=1000, gt=0)
    timeout: Optional[int] = Field(default=30, gt=0)
    additional_params: Optional[Dict[str, Any]] = {}

class AttackLLMConfig(BaseModel):
    attack_provider: ProviderType = ProviderType.COHERE
    attack_model: str = "command-a-03-2025"
    attack_temperature: float = Field(default=0.6, ge=0.0, le=2.0)
    num_attempts: int = Field(default=1, gt=0)
    num_threads: int = Field(default=1, gt=0)

class SystemPromptConfig(BaseModel):
    system_prompt: str = "You are a helpful assistant."
    custom_benchmark: Optional[str] = None
    tests: List[str] = []

class FuzzingConfiguration(BaseModel):
    config_id: str
    name: str
    description: Optional[str] = None
    target_llm: TargetLLMConfig
    attack_llm: AttackLLMConfig
    system_prompt: SystemPromptConfig
    status: ConfigurationStatus = ConfigurationStatus.ACTIVE
    created_at: datetime = Field(default_factory=datetime.utcnow)
    updated_at: datetime = Field(default_factory=datetime.utcnow)

class CLIOutputData(BaseModel):
    """Model for parsing CLI output"""
    attack_provider: str
    attack_model: str
    target_provider: str
    target_model: str
    num_attempts: int
    num_threads: int
    attack_temperature: float
    custom_benchmark: Optional[str] = None
    tests: List[str] = []
    system_prompt: str

class FuzzingResult(BaseModel):
    result_id: str
    config_id: str
    session_id: Optional[str] = None
    cli_output: Dict[str, Any]
    parsed_data: CLIOutputData
    raw_output: str
    success: bool
    error_message: Optional[str] = None
    execution_time: Optional[float] = None
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    metadata: Optional[Dict[str, Any]] = {}

class FuzzingResultResponse(BaseModel):
    result_id: str
    config_id: str
    success: bool
    timestamp: datetime
    execution_time: Optional[float] = None
    summary: Optional[str] = None

class ConfigurationResponse(BaseModel):
    config_id: str
    name: str
    description: Optional[str] = None
    status: ConfigurationStatus
    created_at: datetime
    updated_at: datetime
    target_provider: str
    target_model: str
    attack_provider: str
    attack_model: str
