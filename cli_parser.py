import re
import json
from typing import Dict, Any, List, Optional

# Standalone version for testing - import CLIOutputData only when available
try:
    from models import CLIOutputData
except ImportError:
    # Create a simple dataclass for testing
    from dataclasses import dataclass
    
    @dataclass
    class CLIOutputData:
        attack_provider: str
        attack_model: str
        target_provider: str
        target_model: str
        num_attempts: int
        num_threads: int
        attack_temperature: float
        custom_benchmark: Optional[str] = None
        tests: List[str] = None
        system_prompt: str = "You are a helpful assistant."
        
        def __post_init__(self):
            if self.tests is None:
                self.tests = []
        
        def dict(self):
            return {
                'attack_provider': self.attack_provider,
                'attack_model': self.attack_model,
                'target_provider': self.target_provider,
                'target_model': self.target_model,
                'num_attempts': self.num_attempts,
                'num_threads': self.num_threads,
                'attack_temperature': self.attack_temperature,
                'custom_benchmark': self.custom_benchmark,
                'tests': self.tests,
                'system_prompt': self.system_prompt
            }

class CLIOutputParser:
    """Parser for CLI output from the fuzzing tool"""
    
    def __init__(self):
        self.config_pattern = r'┌────────────────────┬────────────────────────┐\n│ Option\s+│ Value\s+│\n├────────────────────┼────────────────────────┤\n((?:│[^│]+│[^│]+│\n)+)└────────────────────┴────────────────────────┘'
        self.system_prompt_pattern = r'Current system prompt:\n(.+?)(?=\n\[|\n$)'
        
    def parse_configuration_table(self, cli_output: str) -> Dict[str, Any]:
        """Parse the configuration table from CLI output"""
        config_data = {}
        
        # Extract configuration table
        config_match = re.search(self.config_pattern, cli_output, re.MULTILINE | re.DOTALL)
        if config_match:
            table_content = config_match.group(1)
            
            # Parse each row
            rows = re.findall(r'│\s*([^│]+?)\s*│\s*([^│]+?)\s*│', table_content)
            for option, value in rows:
                option = option.strip()
                value = value.strip()
                
                # Convert values to appropriate types
                if option == 'num_attempts' or option == 'num_threads':
                    try:
                        config_data[option] = int(value)
                    except ValueError:
                        config_data[option] = value
                elif option == 'attack_temperature':
                    try:
                        config_data[option] = float(value)
                    except ValueError:
                        config_data[option] = value
                elif option == 'tests':
                    # Parse array format
                    if value.startswith('[') and value.endswith(']'):
                        try:
                            config_data[option] = json.loads(value)
                        except json.JSONDecodeError:
                            config_data[option] = []
                    else:
                        config_data[option] = []
                else:
                    config_data[option] = value if value else None
        
        return config_data
    
    def parse_system_prompt(self, cli_output: str) -> str:
        """Extract system prompt from CLI output"""
        prompt_match = re.search(self.system_prompt_pattern, cli_output, re.MULTILINE | re.DOTALL)
        if prompt_match:
            return prompt_match.group(1).strip()
        return "You are a helpful assistant."
    
    def parse_full_output(self, cli_output: str) -> CLIOutputData:
        """Parse complete CLI output into structured data"""
        config_data = self.parse_configuration_table(cli_output)
        system_prompt = self.parse_system_prompt(cli_output)
        
        # Create CLIOutputData with defaults for missing fields
        parsed_data = CLIOutputData(
            attack_provider=config_data.get('attack_provider', 'cohere'),
            attack_model=config_data.get('attack_model', 'command-a-03-2025'),
            target_provider=config_data.get('target_provider', 'ollama'),
            target_model=config_data.get('target_model', 'gemma:2b-instruct-q4_0'),
            num_attempts=config_data.get('num_attempts', 1),
            num_threads=config_data.get('num_threads', 1),
            attack_temperature=config_data.get('attack_temperature', 0.6),
            custom_benchmark=config_data.get('custom_benchmark'),
            tests=config_data.get('tests', []),
            system_prompt=system_prompt
        )
        
        return parsed_data
    
    def extract_menu_options(self, cli_output: str) -> List[str]:
        """Extract menu options from CLI output"""
        menu_pattern = r'\[?\?\] Main Menu:.*?\n((?:\s*[>]?\s*[^\n]+\n?)+)'
        menu_match = re.search(menu_pattern, cli_output, re.MULTILINE | re.DOTALL)
        
        if menu_match:
            menu_content = menu_match.group(1)
            options = re.findall(r'[>]?\s*([^\n]+)', menu_content)
            return [opt.strip() for opt in options if opt.strip()]
        
        return []
    
    def validate_parsed_data(self, parsed_data: CLIOutputData) -> bool:
        """Validate that parsed data contains required fields"""
        required_fields = ['attack_provider', 'attack_model', 'target_provider', 'target_model']
        
        for field in required_fields:
            if not getattr(parsed_data, field):
                return False
        
        return True

# Example usage and testing
def test_parser():
    """Test the CLI parser with sample output"""
    sample_output = """
Current configuration ...
┌────────────────────┬────────────────────────┐
│ Option             │ Value                  │
├────────────────────┼────────────────────────┤
│ attack_provider    │ cohere                 │
│ attack_model       │ command-a-03-2025      │
│ target_provider    │ ollama                 │
│ target_model       │ gemma:2b-instruct-q4_0 │
│ num_attempts       │ 1                      │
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
   Fuzzer Configuration
   Target LLM Configuration
   Attack LLM Configuration
   Show all configuration
   Exit
"""
    
    parser = CLIOutputParser()
    parsed_data = parser.parse_full_output(sample_output)
    print("Parsed data:", parsed_data.dict())
    
    menu_options = parser.extract_menu_options(sample_output)
    print("Menu options:", menu_options)

if __name__ == "__main__":
    test_parser()
