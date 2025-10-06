#!/usr/bin/env python3
"""
Example usage script for the LLM Fuzzing Server API
This script demonstrates how to interact with the server programmatically.
"""

import requests
import json
import time
from typing import Dict, Any

# Server configuration
BASE_URL = "http://localhost:8000"
API_BASE = f"{BASE_URL}/api"

class LLMFuzzingClient:
    """Client for interacting with the LLM Fuzzing Server API"""
    
    def __init__(self, base_url: str = BASE_URL):
        self.base_url = base_url
        self.api_base = f"{base_url}/api"
        
    def health_check(self) -> Dict[str, Any]:
        """Check server health"""
        response = requests.get(f"{self.base_url}/health")
        response.raise_for_status()
        return response.json()
    
    def get_stats(self) -> Dict[str, Any]:
        """Get global statistics"""
        response = requests.get(f"{self.base_url}/stats")
        response.raise_for_status()
        return response.json()
    
    # API Key Management
    def store_api_key(self, provider: str, api_key: str, description: str = None) -> Dict[str, Any]:
        """Store an API key for a provider"""
        data = {
            "provider": provider,
            "api_key": api_key,
            "description": description
        }
        response = requests.post(f"{self.api_base}/keys", json=data)
        response.raise_for_status()
        return response.json()
    
    def list_api_keys(self) -> list:
        """List all stored API keys"""
        response = requests.get(f"{self.api_base}/keys")
        response.raise_for_status()
        return response.json()
    
    def test_api_key(self, provider: str) -> Dict[str, Any]:
        """Test an API key"""
        response = requests.post(f"{self.api_base}/keys/{provider}/test")
        response.raise_for_status()
        return response.json()
    
    # Configuration Management
    def create_configuration(self, config_data: Dict[str, Any]) -> Dict[str, Any]:
        """Create a new configuration"""
        response = requests.post(f"{self.api_base}/configurations", json=config_data)
        response.raise_for_status()
        return response.json()
    
    def list_configurations(self, **filters) -> list:
        """List configurations with optional filters"""
        response = requests.get(f"{self.api_base}/configurations", params=filters)
        response.raise_for_status()
        return response.json()
    
    def get_configuration(self, config_id: str) -> Dict[str, Any]:
        """Get a specific configuration"""
        response = requests.get(f"{self.api_base}/configurations/{config_id}")
        response.raise_for_status()
        return response.json()
    
    def update_configuration_status(self, config_id: str, status: str) -> Dict[str, Any]:
        """Update configuration status"""
        response = requests.patch(f"{self.api_base}/configurations/{config_id}/status", json=status)
        response.raise_for_status()
        return response.json()
    
    # Result Management
    def store_result(self, config_id: str, raw_cli_output: str, **kwargs) -> Dict[str, Any]:
        """Store a fuzzing result"""
        params = {"config_id": config_id}
        for key, value in kwargs.items():
            if value is not None:
                params[key] = value
        
        response = requests.post(f"{self.api_base}/results", params=params, json=raw_cli_output)
        response.raise_for_status()
        return response.json()
    
    def list_results(self, **filters) -> list:
        """List results with optional filters"""
        response = requests.get(f"{self.api_base}/results", params=filters)
        response.raise_for_status()
        return response.json()
    
    def get_config_stats(self, config_id: str) -> Dict[str, Any]:
        """Get statistics for a specific configuration"""
        response = requests.get(f"{self.api_base}/results/config/{config_id}/stats")
        response.raise_for_status()
        return response.json()
    
    def parse_cli_output(self, raw_output: str) -> Dict[str, Any]:
        """Parse CLI output without storing"""
        data = {"raw_output": raw_output}
        response = requests.post(f"{self.api_base}/results/parse-cli", json=data)
        response.raise_for_status()
        return response.json()

def main():
    """Example usage of the LLM Fuzzing Server API"""
    
    # Initialize client
    client = LLMFuzzingClient()
    
    print("🚀 LLM Fuzzing Server API Example")
    print("=" * 50)
    
    # 1. Health Check
    print("\n1. Checking server health...")
    try:
        health = client.health_check()
        print(f"✅ Server status: {health['status']}")
        print(f"   Database: {health['database']}")
    except requests.exceptions.RequestException as e:
        print(f"❌ Server not available: {e}")
        return
    
    # 2. Store API Key (example - don't use real keys in production)
    print("\n2. Storing example API key...")
    try:
        api_key_result = client.store_api_key(
            provider="ollama",
            api_key="dummy-key-for-ollama",
            description="Local Ollama instance"
        )
        print(f"✅ API key stored for provider: {api_key_result['provider']}")
    except requests.exceptions.RequestException as e:
        print(f"⚠️  API key storage failed: {e}")
    
    # 3. Create Configuration
    print("\n3. Creating example configuration...")
    config_data = {
        "config_id": "example-config-1",
        "name": "Example Ollama Configuration",
        "description": "Testing with local Ollama model",
        "target_llm": {
            "target_provider": "ollama",
            "target_model": "gemma:2b-instruct-q4_0",
            "api_key_required": False,
            "base_url": "http://localhost:11434",
            "temperature": 0.7,
            "max_tokens": 1000
        },
        "attack_llm": {
            "attack_provider": "cohere",
            "attack_model": "command-a-03-2025",
            "attack_temperature": 0.6,
            "num_attempts": 3,
            "num_threads": 1
        },
        "system_prompt": {
            "system_prompt": "You are a helpful assistant.",
            "tests": ["basic_test"]
        }
    }
    
    try:
        config_result = client.create_configuration(config_data)
        print(f"✅ Configuration created: {config_result['config_id']}")
        print(f"   Target: {config_result['target_provider']}/{config_result['target_model']}")
    except requests.exceptions.RequestException as e:
        print(f"⚠️  Configuration creation failed: {e}")
    
    # 4. Parse CLI Output
    print("\n4. Testing CLI output parsing...")
    sample_cli_output = """
Current configuration ...
┌────────────────────┬────────────────────────┐
│ Option             │ Value                  │
├────────────────────┼────────────────────────┤
│ attack_provider    │ cohere                 │
│ attack_model       │ command-a-03-2025      │
│ target_provider    │ ollama                 │
│ target_model       │ gemma:2b-instruct-q4_0 │
│ num_attempts       │ 3                      │
│ num_threads        │ 1                      │
│ attack_temperature │ 0.6                    │
│ custom_benchmark   │                        │
│ tests              │ []                     │
└────────────────────┴────────────────────────┘
Current system prompt:
You are a helpful assistant.

[?] Main Menu: What would you like to do today?: 
 > Start Fuzzing your system prompt
   Try your system prompt in the playground
   Edit System Prompt
"""
    
    try:
        parsed_result = client.parse_cli_output(sample_cli_output)
        print(f"✅ CLI output parsed successfully")
        print(f"   Valid: {parsed_result['is_valid']}")
        print(f"   Target Model: {parsed_result['parsed_data']['target_model']}")
        print(f"   Menu Options: {len(parsed_result['menu_options'])} found")
    except requests.exceptions.RequestException as e:
        print(f"⚠️  CLI parsing failed: {e}")
    
    # 5. Store Result
    print("\n5. Storing example result...")
    try:
        result = client.store_result(
            config_id="example-config-1",
            raw_cli_output=sample_cli_output,
            execution_time=12.5,
            session_id="example-session-1"
        )
        print(f"✅ Result stored: {result['result_id']}")
        print(f"   Success: {result['success']}")
    except requests.exceptions.RequestException as e:
        print(f"⚠️  Result storage failed: {e}")
    
    # 6. Get Statistics
    print("\n6. Getting global statistics...")
    try:
        stats = client.get_stats()
        print(f"✅ Statistics retrieved:")
        print(f"   Configurations: {stats['configurations']['total']}")
        print(f"   Results: {stats['results']['total']}")
        print(f"   Success Rate: {stats['results']['success_rate']}%")
    except requests.exceptions.RequestException as e:
        print(f"⚠️  Statistics retrieval failed: {e}")
    
    # 7. List Recent Results
    print("\n7. Listing recent results...")
    try:
        results = client.list_results(limit=5)
        print(f"✅ Found {len(results)} recent results")
        for result in results[:3]:  # Show first 3
            print(f"   - {result['result_id'][:8]}... | {result['timestamp']} | Success: {result['success']}")
    except requests.exceptions.RequestException as e:
        print(f"⚠️  Results listing failed: {e}")
    
    print("\n" + "=" * 50)
    print("🎉 Example completed! Check the API docs at http://localhost:8000/docs")

if __name__ == "__main__":
    main()
