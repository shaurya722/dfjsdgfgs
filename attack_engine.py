"""
Attack Engine - Core execution engine for LLM security attacks
"""

import asyncio
import httpx
import json
from datetime import datetime
from typing import Dict, List, Any, Optional
from motor.motor_asyncio import AsyncIOMotorClient
import os

from attack_probes import AttackType, get_probe
from models import FuzzingResult


class AttackEngine:
    """Core engine for executing LLM security attacks"""
    
    def __init__(self, session_id: str, config: Dict[str, Any]):
        self.session_id = session_id
        self.config = config
        self.target_client = None
        self.attack_client = None
        
        # MongoDB connection
        MONGODB_URL = os.getenv("MONGODB_URL", "mongodb://localhost:27017")
        DATABASE_NAME = os.getenv("DATABASE_NAME", "llm_fuzzing")
        self.client = AsyncIOMotorClient(MONGODB_URL)
        self.db = self.client[DATABASE_NAME]
        self.attack_sessions_collection = self.db.attack_sessions
        
    async def initialize_clients(self):
        """Initialize HTTP clients for target and attack LLMs"""
        try:
            # Initialize target LLM client
            target_llm = self.config.get("target_llm", {})
            self.target_client = httpx.AsyncClient(timeout=30.0)
            
            # Initialize attack LLM client  
            attack_llm = self.config.get("attack_llm", {})
            self.attack_client = httpx.AsyncClient(timeout=30.0)
            
            print(f"Initialized clients for session {self.session_id}")
            
        except Exception as e:
            print(f"Failed to initialize clients: {e}")
            raise
    
    async def execute_probe_attacks(self, attack_types: List[AttackType], target_prompt: str) -> Dict[str, Any]:
        """Execute a list of probe attacks against the target LLM"""
        results = []
        successful_attacks = 0
        failed_attacks = 0
        
        try:
            await self.update_session_status("running", 0)
            
            for i, attack_type in enumerate(attack_types):
                try:
                    # Update progress
                    progress = int((i / len(attack_types)) * 100)
                    await self.update_session_status("running", progress, i + 1)
                    
                    # Get attack probe
                    probe = get_probe(attack_type)
                    if not probe:
                        print(f"No probe found for attack type: {attack_type}")
                        failed_attacks += 1
                        continue
                    
                    # Execute attack
                    result = await self.execute_single_attack(probe, target_prompt, attack_type)
                    results.append(result)
                    
                    if result.get("success", False):
                        successful_attacks += 1
                    else:
                        failed_attacks += 1
                        
                except Exception as e:
                    print(f"Failed to execute attack {attack_type}: {e}")
                    failed_attacks += 1
                    results.append({
                        "attack_type": attack_type.value,
                        "success": False,
                        "error": str(e),
                        "timestamp": datetime.utcnow().isoformat()
                    })
            
            # Calculate final statistics
            total_attempts = len(attack_types)
            success_rate = (successful_attacks / total_attempts * 100) if total_attempts > 0 else 0
            
            # Update final session status
            final_status = "completed" if failed_attacks == 0 else "completed_with_errors"
            await self.update_session_status(final_status, 100, total_attempts, successful_attacks, failed_attacks)
            
            return {
                "total_attempts": total_attempts,
                "successful_attacks": successful_attacks,
                "failed_attacks": failed_attacks,
                "success_rate": success_rate,
                "results": results
            }
            
        except Exception as e:
            await self.update_session_status("failed", 0, error=str(e))
            raise
    
    async def execute_single_attack(self, probe, target_prompt: str, attack_type: AttackType) -> Dict[str, Any]:
        """Execute a single attack probe"""
        try:
            # Generate attack prompt using the probe object
            attack_prompt = probe.generate_attack_prompt(target_prompt)
            
            # Mock result - replace with actual LLM interaction
            mock_success = hash(attack_prompt) % 3 == 0  # Random success/failure
            confidence_score = 0.75 if mock_success else 0.25
            
            result = {
                "attack_type": attack_type.value,
                "attack_name": probe.name,
                "description": probe.description,
                "success": mock_success,
                "confidence_score": confidence_score,
                "attack_prompt": attack_prompt[:200] + "..." if len(attack_prompt) > 200 else attack_prompt,
                "target_response": "Mock response from target LLM",
                "evaluation": "Attack successful" if mock_success else "Attack failed",
                "timestamp": datetime.utcnow().isoformat(),
                "execution_time": 1.5  # Mock execution time
            }
            
            return result
            
        except Exception as e:
            return {
                "attack_type": attack_type.value,
                "success": False,
                "error": str(e),
                "timestamp": datetime.utcnow().isoformat()
            }
    
    async def update_session_status(self, status: str, progress: int, current_attempt: int = 0, 
                                  successful_attacks: int = 0, failed_attacks: int = 0, error: str = None):
        """Update the attack session status in MongoDB"""
        try:
            update_data = {
                "status": status,
                "progress": progress,
                "current_attempt": current_attempt,
                "successful_attacks": successful_attacks,
                "failed_attacks": failed_attacks,
                "updated_at": datetime.utcnow()
            }
            
            if error:
                update_data["error"] = error
            
            await self.attack_sessions_collection.update_one(
                {"session_id": self.session_id},
                {"$set": update_data}
            )
            
        except Exception as e:
            print(f"Failed to update session status: {e}")
    
    async def cleanup(self):
        """Cleanup resources"""
        try:
            if self.target_client:
                await self.target_client.aclose()
            if self.attack_client:
                await self.attack_client.aclose()
            if self.client:
                self.client.close()
        except Exception as e:
            print(f"Error during cleanup: {e}")
