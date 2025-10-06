from fastapi import APIRouter, HTTPException, Depends, status, Query
from typing import List, Optional
from datetime import datetime
import uuid
from motor.motor_asyncio import AsyncIOMotorClient
import os

from models import (
    FuzzingConfiguration, 
    ConfigurationResponse, 
    TargetLLMConfig,
    AttackLLMConfig,
    SystemPromptConfig,
    ConfigurationStatus,
    ProviderType
)
from routes.api_keys import get_decrypted_api_key

router = APIRouter(prefix="/api/configurations", tags=["Configurations"])

# MongoDB connection
MONGODB_URL = os.getenv("MONGODB_URL", "mongodb://localhost:27017")
DATABASE_NAME = os.getenv("DATABASE_NAME", "llm_fuzzing")
client = AsyncIOMotorClient(MONGODB_URL)
db = client[DATABASE_NAME]
configurations_collection = db.configurations

def serialize_config(config_doc: dict) -> dict:
    """Convert MongoDB document to API response format"""
    if "_id" in config_doc:
        config_doc.pop("_id")
    return config_doc

@router.post("/", response_model=ConfigurationResponse, status_code=status.HTTP_201_CREATED)
async def create_configuration(config: FuzzingConfiguration):
    """Create a new fuzzing configuration"""
    try:
        # Generate unique config_id if not provided
        if not config.config_id:
            config.config_id = str(uuid.uuid4())
        
        # Check if config_id already exists
        existing_config = await configurations_collection.find_one({"config_id": config.config_id})
        if existing_config:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Configuration with ID {config.config_id} already exists"
            )
        
        # Validate that API key exists for target provider if required
        if config.target_llm.api_key_required:
            try:
                await get_decrypted_api_key(config.target_llm.target_provider)
            except HTTPException as e:
                if e.status_code == 404:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail=f"API key required for provider {config.target_llm.target_provider} but not found"
                    )
                raise
        
        # Set timestamps
        config.created_at = datetime.utcnow()
        config.updated_at = datetime.utcnow()
        
        # Insert configuration
        config_dict = config.dict()
        await configurations_collection.insert_one(config_dict)
        
        return ConfigurationResponse(
            config_id=config.config_id,
            name=config.name,
            description=config.description,
            status=config.status,
            created_at=config.created_at,
            updated_at=config.updated_at,
            target_provider=config.target_llm.target_provider,
            target_model=config.target_llm.target_model,
            attack_provider=config.attack_llm.attack_provider,
            attack_model=config.attack_llm.attack_model
        )
        
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to create configuration: {str(e)}"
        )

@router.get("/", response_model=List[ConfigurationResponse])
async def list_configurations(
    status_filter: Optional[ConfigurationStatus] = Query(None, alias="status"),
    provider_filter: Optional[ProviderType] = Query(None, alias="provider"),
    limit: int = Query(50, ge=1, le=100),
    skip: int = Query(0, ge=0)
):
    """List all configurations with optional filtering"""
    try:
        # Build filter query
        filter_query = {}
        if status_filter:
            filter_query["status"] = status_filter
        if provider_filter:
            filter_query["target_llm.target_provider"] = provider_filter
        
        # Get configurations
        cursor = configurations_collection.find(filter_query).skip(skip).limit(limit)
        configs = await cursor.to_list(length=None)
        
        return [
            ConfigurationResponse(
                config_id=config["config_id"],
                name=config["name"],
                description=config.get("description"),
                status=config["status"],
                created_at=config["created_at"],
                updated_at=config["updated_at"],
                target_provider=config["target_llm"]["target_provider"],
                target_model=config["target_llm"]["target_model"],
                attack_provider=config["attack_llm"]["attack_provider"],
                attack_model=config["attack_llm"]["attack_model"]
            )
            for config in configs
        ]
        
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to retrieve configurations: {str(e)}"
        )

@router.get("/{config_id}", response_model=FuzzingConfiguration)
async def get_configuration(config_id: str):
    """Get a specific configuration by ID"""
    try:
        config_doc = await configurations_collection.find_one({"config_id": config_id})
        
        if not config_doc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Configuration with ID {config_id} not found"
            )
        
        config_doc = serialize_config(config_doc)
        return FuzzingConfiguration(**config_doc)
        
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to retrieve configuration: {str(e)}"
        )

@router.put("/{config_id}", response_model=ConfigurationResponse)
async def update_configuration(config_id: str, config_update: FuzzingConfiguration):
    """Update an existing configuration"""
    try:
        # Check if configuration exists
        existing_config = await configurations_collection.find_one({"config_id": config_id})
        if not existing_config:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Configuration with ID {config_id} not found"
            )
        
        # Validate API key if target provider changed and requires API key
        if config_update.target_llm.api_key_required:
            try:
                await get_decrypted_api_key(config_update.target_llm.target_provider)
            except HTTPException as e:
                if e.status_code == 404:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail=f"API key required for provider {config_update.target_llm.target_provider} but not found"
                    )
                raise
        
        # Update timestamps
        config_update.config_id = config_id  # Ensure config_id matches
        config_update.created_at = existing_config["created_at"]  # Preserve original creation time
        config_update.updated_at = datetime.utcnow()
        
        # Update configuration
        config_dict = config_update.dict()
        await configurations_collection.replace_one(
            {"config_id": config_id},
            config_dict
        )
        
        return ConfigurationResponse(
            config_id=config_update.config_id,
            name=config_update.name,
            description=config_update.description,
            status=config_update.status,
            created_at=config_update.created_at,
            updated_at=config_update.updated_at,
            target_provider=config_update.target_llm.target_provider,
            target_model=config_update.target_llm.target_model,
            attack_provider=config_update.attack_llm.attack_provider,
            attack_model=config_update.attack_llm.attack_model
        )
        
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to update configuration: {str(e)}"
        )

@router.delete("/{config_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_configuration(config_id: str):
    """Delete a configuration"""
    try:
        result = await configurations_collection.delete_one({"config_id": config_id})
        
        if result.deleted_count == 0:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Configuration with ID {config_id} not found"
            )
        
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to delete configuration: {str(e)}"
        )

@router.patch("/{config_id}/status", response_model=ConfigurationResponse)
async def update_configuration_status(config_id: str, new_status: ConfigurationStatus):
    """Update only the status of a configuration"""
    try:
        result = await configurations_collection.update_one(
            {"config_id": config_id},
            {
                "$set": {
                    "status": new_status,
                    "updated_at": datetime.utcnow()
                }
            }
        )
        
        if result.matched_count == 0:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Configuration with ID {config_id} not found"
            )
        
        # Return updated configuration
        updated_config = await configurations_collection.find_one({"config_id": config_id})
        
        return ConfigurationResponse(
            config_id=updated_config["config_id"],
            name=updated_config["name"],
            description=updated_config.get("description"),
            status=updated_config["status"],
            created_at=updated_config["created_at"],
            updated_at=updated_config["updated_at"],
            target_provider=updated_config["target_llm"]["target_provider"],
            target_model=updated_config["target_llm"]["target_model"],
            attack_provider=updated_config["attack_llm"]["attack_provider"],
            attack_model=updated_config["attack_llm"]["attack_model"]
        )
        
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to update configuration status: {str(e)}"
        )
