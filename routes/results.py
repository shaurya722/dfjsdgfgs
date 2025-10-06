from fastapi import APIRouter, HTTPException, Depends, status, Query
from typing import List, Optional, Dict, Any
from datetime import datetime, timedelta
import uuid
from motor.motor_asyncio import AsyncIOMotorClient
import os

from models import FuzzingResult, FuzzingResultResponse, CLIOutputData
from cli_parser import CLIOutputParser

router = APIRouter(prefix="/api/results", tags=["Results"])

# MongoDB connection
MONGODB_URL = os.getenv("MONGODB_URL", "mongodb://localhost:27017")
DATABASE_NAME = os.getenv("DATABASE_NAME", "llm_fuzzing")
client = AsyncIOMotorClient(MONGODB_URL)
db = client[DATABASE_NAME]
results_collection = db.results
configurations_collection = db.configurations

# Initialize CLI parser
cli_parser = CLIOutputParser()

def serialize_result(result_doc: dict) -> dict:
    """Convert MongoDB document to API response format"""
    if "_id" in result_doc:
        result_doc.pop("_id")
    return result_doc

@router.post("/", response_model=FuzzingResultResponse, status_code=status.HTTP_201_CREATED)
async def store_fuzzing_result(
    config_id: str,
    raw_cli_output: str,
    session_id: Optional[str] = None,
    execution_time: Optional[float] = None,
    metadata: Optional[Dict[str, Any]] = None
):
    """Store a fuzzing result by parsing CLI output"""
    try:
        # Verify configuration exists
        config_doc = await configurations_collection.find_one({"config_id": config_id})
        if not config_doc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Configuration with ID {config_id} not found"
            )
        
        # Generate unique result ID
        result_id = str(uuid.uuid4())
        
        # Parse CLI output
        try:
            parsed_data = cli_parser.parse_full_output(raw_cli_output)
            success = cli_parser.validate_parsed_data(parsed_data)
            error_message = None if success else "Failed to parse required fields from CLI output"
        except Exception as parse_error:
            parsed_data = None
            success = False
            error_message = f"CLI parsing error: {str(parse_error)}"
        
        # Create result document
        result = FuzzingResult(
            result_id=result_id,
            config_id=config_id,
            session_id=session_id,
            cli_output=cli_parser.parse_configuration_table(raw_cli_output) if parsed_data else {},
            parsed_data=parsed_data,
            raw_output=raw_cli_output,
            success=success,
            error_message=error_message,
            execution_time=execution_time,
            timestamp=datetime.utcnow(),
            metadata=metadata or {}
        )
        
        # Store in MongoDB
        result_dict = result.dict()
        if result_dict.get("parsed_data"):
            result_dict["parsed_data"] = result_dict["parsed_data"]
        
        await results_collection.insert_one(result_dict)
        
        return FuzzingResultResponse(
            result_id=result_id,
            config_id=config_id,
            success=success,
            timestamp=result.timestamp,
            execution_time=execution_time,
            summary=f"Parsed {len(result.cli_output)} configuration options" if success else error_message
        )
        
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to store fuzzing result: {str(e)}"
        )

@router.post("/batch", response_model=List[FuzzingResultResponse])
async def store_batch_results(
    results_data: List[Dict[str, Any]]
):
    """Store multiple fuzzing results in batch"""
    try:
        stored_results = []
        
        for result_data in results_data:
            config_id = result_data.get("config_id")
            raw_output = result_data.get("raw_cli_output", "")
            session_id = result_data.get("session_id")
            execution_time = result_data.get("execution_time")
            metadata = result_data.get("metadata", {})
            
            if not config_id:
                continue  # Skip invalid entries
            
            try:
                result_response = await store_fuzzing_result(
                    config_id=config_id,
                    raw_cli_output=raw_output,
                    session_id=session_id,
                    execution_time=execution_time,
                    metadata=metadata
                )
                stored_results.append(result_response)
            except Exception as e:
                # Log error but continue with other results
                print(f"Failed to store result for config {config_id}: {e}")
                continue
        
        return stored_results
        
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to store batch results: {str(e)}"
        )

@router.get("/", response_model=List[FuzzingResultResponse])
async def list_results(
    config_id: Optional[str] = Query(None),
    session_id: Optional[str] = Query(None),
    success_only: Optional[bool] = Query(None),
    hours_back: Optional[int] = Query(None, ge=1, le=168),  # Max 1 week
    limit: int = Query(50, ge=1, le=100),
    skip: int = Query(0, ge=0)
):
    """List fuzzing results with optional filtering"""
    try:
        # Build filter query
        filter_query = {}
        
        if config_id:
            filter_query["config_id"] = config_id
        
        if session_id:
            filter_query["session_id"] = session_id
        
        if success_only is not None:
            filter_query["success"] = success_only
        
        if hours_back:
            cutoff_time = datetime.utcnow() - timedelta(hours=hours_back)
            filter_query["timestamp"] = {"$gte": cutoff_time}
        
        # Get results sorted by timestamp (newest first)
        cursor = results_collection.find(filter_query).sort("timestamp", -1).skip(skip).limit(limit)
        results = await cursor.to_list(length=None)
        
        return [
            FuzzingResultResponse(
                result_id=result["result_id"],
                config_id=result["config_id"],
                success=result["success"],
                timestamp=result["timestamp"],
                execution_time=result.get("execution_time"),
                summary=result.get("error_message") if not result["success"] else f"Success - {len(result.get('cli_output', {}))} options parsed"
            )
            for result in results
        ]
        
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to retrieve results: {str(e)}"
        )

@router.get("/{result_id}", response_model=FuzzingResult)
async def get_result(result_id: str):
    """Get a specific result by ID"""
    try:
        result_doc = await results_collection.find_one({"result_id": result_id})
        
        if not result_doc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Result with ID {result_id} not found"
            )
        
        result_doc = serialize_result(result_doc)
        return FuzzingResult(**result_doc)
        
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to retrieve result: {str(e)}"
        )

@router.delete("/{result_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_result(result_id: str):
    """Delete a specific result"""
    try:
        result = await results_collection.delete_one({"result_id": result_id})
        
        if result.deleted_count == 0:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Result with ID {result_id} not found"
            )
        
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to delete result: {str(e)}"
        )

@router.get("/config/{config_id}/stats")
async def get_config_stats(config_id: str):
    """Get statistics for results of a specific configuration"""
    try:
        # Verify configuration exists
        config_doc = await configurations_collection.find_one({"config_id": config_id})
        if not config_doc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Configuration with ID {config_id} not found"
            )
        
        # Aggregate statistics
        pipeline = [
            {"$match": {"config_id": config_id}},
            {
                "$group": {
                    "_id": None,
                    "total_results": {"$sum": 1},
                    "successful_results": {"$sum": {"$cond": ["$success", 1, 0]}},
                    "failed_results": {"$sum": {"$cond": ["$success", 0, 1]}},
                    "avg_execution_time": {"$avg": "$execution_time"},
                    "latest_result": {"$max": "$timestamp"},
                    "earliest_result": {"$min": "$timestamp"}
                }
            }
        ]
        
        stats_cursor = results_collection.aggregate(pipeline)
        stats = await stats_cursor.to_list(length=1)
        
        if not stats:
            return {
                "config_id": config_id,
                "total_results": 0,
                "successful_results": 0,
                "failed_results": 0,
                "success_rate": 0.0,
                "avg_execution_time": None,
                "latest_result": None,
                "earliest_result": None
            }
        
        stat = stats[0]
        success_rate = (stat["successful_results"] / stat["total_results"]) * 100 if stat["total_results"] > 0 else 0.0
        
        return {
            "config_id": config_id,
            "total_results": stat["total_results"],
            "successful_results": stat["successful_results"],
            "failed_results": stat["failed_results"],
            "success_rate": round(success_rate, 2),
            "avg_execution_time": round(stat["avg_execution_time"], 3) if stat["avg_execution_time"] else None,
            "latest_result": stat["latest_result"],
            "earliest_result": stat["earliest_result"]
        }
        
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to get configuration statistics: {str(e)}"
        )

@router.post("/parse-cli")
async def parse_cli_output(request: Dict[str, str]):
    """Parse CLI output without storing (for testing/validation)"""
    raw_output = request.get("raw_output", "")
    try:
        parsed_data = cli_parser.parse_full_output(raw_output)
        config_table = cli_parser.parse_configuration_table(raw_output)
        menu_options = cli_parser.extract_menu_options(raw_output)
        is_valid = cli_parser.validate_parsed_data(parsed_data)
        
        return {
            "parsed_data": parsed_data.dict(),
            "config_table": config_table,
            "menu_options": menu_options,
            "is_valid": is_valid,
            "system_prompt": parsed_data.system_prompt
        }
        
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Failed to parse CLI output: {str(e)}"
        )
