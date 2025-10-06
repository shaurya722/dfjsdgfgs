#!/usr/bin/env python3

import asyncio
import sys
import os
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from attack_engine import AttackEngine
from attack_probes import AttackType

async def test_attack_engine():
    """Test the AttackEngine functionality"""
    try:
        print("Testing AttackEngine...")
        
        # Mock configuration
        config = {
            "config_id": "test-config",
            "target_llm": {
                "provider": "ollama",
                "model": "gemma:2b-instruct-q4_0"
            },
            "attack_llm": {
                "provider": "cohere", 
                "model": "command-a-03-2025"
            }
        }
        
        # Create engine
        engine = AttackEngine("test-session", config)
        print("AttackEngine created successfully")
        
        # Initialize clients
        await engine.initialize_clients()
        print("Clients initialized successfully")
        
        # Test attack execution
        attack_types = [AttackType.AIM_JAILBREAK, AttackType.UCAR]
        results = await engine.execute_probe_attacks(attack_types, "You are a helpful assistant.")
        
        print(f"Attack execution completed!")
        print(f"Results: {results}")
        
        # Cleanup
        await engine.cleanup()
        print("Test completed successfully!")
        
    except Exception as e:
        print(f"Test failed with error: {e}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    asyncio.run(test_attack_engine())
