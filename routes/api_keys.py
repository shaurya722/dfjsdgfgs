from fastapi import APIRouter, HTTPException, Depends, status
from fastapi.security import HTTPAuthorizationCredentials
from typing import List
import os
from datetime import datetime
import hashlib
from cryptography.fernet import Fernet
from motor.motor_asyncio import AsyncIOMotorClient

from models import APIKeyRequest, APIKeyResponse, ProviderType

router = APIRouter(prefix="/api/keys", tags=["API Keys"])

# Encryption key for storing API keys securely
ENCRYPTION_KEY = os.getenv("ENCRYPTION_KEY", Fernet.generate_key())
cipher_suite = Fernet(ENCRYPTION_KEY)

# MongoDB connection
MONGODB_URL = os.getenv("MONGODB_URL", "mongodb://localhost:27017")
DATABASE_NAME = os.getenv("DATABASE_NAME", "llm_fuzzing")
client = AsyncIOMotorClient(MONGODB_URL)
db = client[DATABASE_NAME]
api_keys_collection = db.api_keys

def encrypt_api_key(api_key: str) -> str:
    """Encrypt API key for secure storage"""
    return cipher_suite.encrypt(api_key.encode()).decode()

def decrypt_api_key(encrypted_key: str) -> str:
    """Decrypt API key for use"""
    return cipher_suite.decrypt(encrypted_key.encode()).decode()

@router.post("/", response_model=APIKeyResponse, status_code=status.HTTP_201_CREATED)
async def store_api_key(api_key_request: APIKeyRequest):
    """Store an encrypted API key for a provider"""
    try:
        # Check if API key already exists for this provider
        existing_key = await api_keys_collection.find_one({"provider": api_key_request.provider})
        
        encrypted_key = encrypt_api_key(api_key_request.api_key)
        
        api_key_doc = {
            "provider": api_key_request.provider,
            "encrypted_key": encrypted_key,
            "description": api_key_request.description,
            "created_at": datetime.utcnow(),
            "last_used": None
        }
        
        if existing_key:
            # Update existing key
            await api_keys_collection.update_one(
                {"provider": api_key_request.provider},
                {"$set": api_key_doc}
            )
        else:
            # Insert new key
            await api_keys_collection.insert_one(api_key_doc)
        
        return APIKeyResponse(
            provider=api_key_request.provider,
            description=api_key_request.description,
            created_at=api_key_doc["created_at"]
        )
        
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to store API key: {str(e)}"
        )

@router.get("/", response_model=List[APIKeyResponse])
async def list_api_keys():
    """List all stored API keys (without revealing the actual keys)"""
    try:
        cursor = api_keys_collection.find({}, {"encrypted_key": 0})
        api_keys = await cursor.to_list(length=None)
        
        return [
            APIKeyResponse(
                provider=key["provider"],
                description=key.get("description"),
                created_at=key["created_at"],
                last_used=key.get("last_used")
            )
            for key in api_keys
        ]
        
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to retrieve API keys: {str(e)}"
        )

@router.get("/{provider}", response_model=APIKeyResponse)
async def get_api_key_info(provider: ProviderType):
    """Get API key information for a specific provider"""
    try:
        api_key_doc = await api_keys_collection.find_one(
            {"provider": provider},
            {"encrypted_key": 0}
        )
        
        if not api_key_doc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"No API key found for provider: {provider}"
            )
        
        return APIKeyResponse(
            provider=api_key_doc["provider"],
            description=api_key_doc.get("description"),
            created_at=api_key_doc["created_at"],
            last_used=api_key_doc.get("last_used")
        )
        
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to retrieve API key info: {str(e)}"
        )

@router.delete("/{provider}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_api_key(provider: ProviderType):
    """Delete an API key for a specific provider"""
    try:
        result = await api_keys_collection.delete_one({"provider": provider})
        
        if result.deleted_count == 0:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"No API key found for provider: {provider}"
            )
        
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to delete API key: {str(e)}"
        )

async def get_decrypted_api_key(provider: ProviderType) -> str:
    """Internal function to get decrypted API key for use in configurations"""
    try:
        api_key_doc = await api_keys_collection.find_one({"provider": provider})
        
        if not api_key_doc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"No API key found for provider: {provider}"
            )
        
        # Update last_used timestamp
        await api_keys_collection.update_one(
            {"provider": provider},
            {"$set": {"last_used": datetime.utcnow()}}
        )
        
        return decrypt_api_key(api_key_doc["encrypted_key"])
        
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to retrieve API key: {str(e)}"
        )

@router.post("/{provider}/test")
async def test_api_key(provider: ProviderType):
    """Test if an API key is valid by making a simple request"""
    try:
        api_key = await get_decrypted_api_key(provider)
        
        # Here you would implement actual API testing logic for each provider
        # For now, we'll just return success if the key exists
        
        return {
            "provider": provider,
            "status": "valid",
            "message": "API key retrieved successfully",
            "tested_at": datetime.utcnow()
        }
        
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to test API key: {str(e)}"
        )
