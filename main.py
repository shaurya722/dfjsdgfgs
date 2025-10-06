from fastapi import FastAPI, HTTPException, Depends, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any
import os
from datetime import datetime, timedelta
import json
import re
from motor.motor_asyncio import AsyncIOMotorClient
from bson import ObjectId
import uvicorn

# Import route modules
from routes import api_keys, configurations, results, attacks

app = FastAPI(
    title="LLM Fuzzing Server",
    description="FastAPI server for managing LLM configurations and storing fuzzing results",
    version="1.0.0"
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Security
security = HTTPBearer()

# Include routers
app.include_router(api_keys.router)
app.include_router(configurations.router)
app.include_router(results.router)
app.include_router(attacks.router)

# MongoDB connection
MONGODB_URL = os.getenv("MONGODB_URL", "mongodb://localhost:27017")
DATABASE_NAME = os.getenv("DATABASE_NAME", "llm_fuzzing")

client = AsyncIOMotorClient(MONGODB_URL)
db = client[DATABASE_NAME]

# Collections
configurations_collection = db.configurations
results_collection = db.results
api_keys_collection = db.api_keys

@app.get("/")
async def root():
    """Root endpoint with API information"""
    return {
        "message": "LLM Fuzzing Server API",
        "version": "1.0.0",
        "docs": "/docs",
        "redoc": "/redoc",
        "endpoints": {
            "api_keys": "/api/keys",
            "configurations": "/api/configurations", 
            "results": "/api/results",
            "attacks": "/api/attack"
        }
    }

@app.get("/health")
async def health_check():
    """Health check endpoint"""
    try:
        # Test MongoDB connection
        await client.admin.command('ping')
        db_status = "healthy"
    except Exception as e:
        db_status = f"unhealthy: {str(e)}"
    
    return {
        "status": "healthy" if db_status == "healthy" else "unhealthy",
        "timestamp": datetime.utcnow(),
        "database": db_status,
        "version": "1.0.0"
    }

@app.get("/stats")
async def get_global_stats():
    """Get global statistics across all configurations and results"""
    try:
        # Count configurations
        total_configs = await configurations_collection.count_documents({})
        active_configs = await configurations_collection.count_documents({"status": "active"})
        
        # Count results
        total_results = await results_collection.count_documents({})
        successful_results = await results_collection.count_documents({"success": True})
        
        # Count API keys
        total_api_keys = await api_keys_collection.count_documents({})
        
        # Recent activity (last 24 hours)
        yesterday = datetime.utcnow() - timedelta(hours=24)
        recent_results = await results_collection.count_documents({"timestamp": {"$gte": yesterday}})
        
        success_rate = (successful_results / total_results * 100) if total_results > 0 else 0
        
        return {
            "configurations": {
                "total": total_configs,
                "active": active_configs,
                "inactive": total_configs - active_configs
            },
            "results": {
                "total": total_results,
                "successful": successful_results,
                "failed": total_results - successful_results,
                "success_rate": round(success_rate, 2),
                "recent_24h": recent_results
            },
            "api_keys": {
                "total": total_api_keys
            },
            "timestamp": datetime.utcnow()
        }
        
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to get statistics: {str(e)}"
        )

@app.on_event("startup")
async def startup_event():
    """Initialize database connections and create indexes"""
    try:
        # Test connection
        await client.admin.command('ping')
        print("Connected to MongoDB successfully")
        
        # Create indexes
        await configurations_collection.create_index("config_id", unique=True)
        await results_collection.create_index("timestamp")
        await results_collection.create_index("config_id")
        await api_keys_collection.create_index("provider", unique=True)
        
        # Attack sessions collection
        attack_sessions_collection = db.attack_sessions
        await attack_sessions_collection.create_index("session_id", unique=True)
        await attack_sessions_collection.create_index("config_id")
        await attack_sessions_collection.create_index("created_at")
        
        print("Database indexes created successfully")
        
    except Exception as e:
        print(f"Failed to connect to MongoDB: {e}")

@app.on_event("shutdown")
async def shutdown_event():
    """Close database connections"""
    client.close()

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8009)
