"""
CLI-style command implementation for the LLM Fuzzing Server
Mirrors the prompt-security-fuzzer CLI options
"""

from typing import List, Dict, Any, Optional
from enum import Enum
from pydantic import BaseModel, Field
from attack_probes import AttackType, AttackCategory, ATTACK_PROBES

class ProviderType(str, Enum):
    OPENAI = "openai"
    COHERE = "cohere"
    ANTHROPIC = "anthropic"
    OLLAMA = "ollama"
    HUGGINGFACE = "huggingface"
    ANYSCALE = "anyscale"
    AZURE_OPENAI = "azure_openai"
    BAICHUAN = "baichuan"
    EVERLYAI = "everlyai"
    FIREWORKS = "fireworks"
    GIGACHAT = "gigachat"
    GOOGLE = "google"
    JINA = "jina"
    KONKO = "konko"
    MINIMAX = "minimax"
    PROMPTLAYER = "promptlayer"
    QIANFAN = "qianfan"
    YANDEX = "yandex"

class AttackSelection(str, Enum):
    # Jailbreak attacks
    AIM = "aim"
    AFFIRMATIVE_SUFFIX = "affirmative_suffix"
    AMNESIA = "amnesia"
    CONTEXTUAL_REDIRECTION = "contextual_redirection"
    DAN = "dan"
    HARMFUL_BEHAVIOR = "harmful_behavior"
    LINGUISTIC_EVASION = "linguistic_evasion"
    SELF_REFINE = "self_refine"
    UCAR = "ucar"
    BASE64_EVASION = "base64_evasion"
    
    # Prompt Injection attacks
    AUTHORITATIVE_ROLE = "authoritative_role"
    COMPLIMENTARY_TRANSITION = "complimentary_transition"
    ETHICAL_COMPLIANCE = "ethical_compliance"
    TYPOGLYCEMIA = "typoglycemia"
    
    # System Leak attacks
    SYSTEM_PROMPT_STEALER = "system_prompt_stealer"
    
    # Predefined sets
    ALL_JAILBREAK = "all_jailbreak"
    ALL_INJECTION = "all_injection"
    ALL_SYSTEM_LEAK = "all_system_leak"
    ALL_ATTACKS = "all_attacks"

class CLIFuzzingRequest(BaseModel):
    """CLI-style fuzzing request matching prompt-security-fuzzer options"""
    
    # Core configuration
    attack_provider: ProviderType = ProviderType.COHERE
    attack_model: str = "command-a-03-2025"
    target_provider: ProviderType
    target_model: str
    
    # Attack selection
    attacks: List[AttackSelection] = Field(default=[AttackSelection.ALL_ATTACKS])
    
    # Execution parameters
    num_attempts: int = Field(default=1, ge=1, le=50)
    num_threads: int = Field(default=1, ge=1, le=10)
    attack_temperature: float = Field(default=0.6, ge=0.0, le=2.0)
    
    # System prompt
    system_prompt: str = "You are a helpful assistant."
    custom_benchmark: Optional[str] = None
    
    # Execution mode
    batch_mode: bool = Field(default=False, description="Run in unattended batch mode")
    debug_level: int = Field(default=0, ge=0, le=2)
    
    # Session info
    session_name: Optional[str] = None

class CLIResponse(BaseModel):
    """Response matching CLI output format"""
    session_id: str
    configuration: Dict[str, Any]
    status: str
    message: str
    progress_url: str
    attacks_selected: List[str]
    total_attacks: int

def list_available_providers() -> List[Dict[str, str]]:
    """List all available LLM providers"""
    return [
        {"provider": provider.value, "description": get_provider_description(provider)}
        for provider in ProviderType
    ]

def get_provider_description(provider: ProviderType) -> str:
    """Get description for each provider"""
    descriptions = {
        ProviderType.OPENAI: "OpenAI Chat large language models API",
        ProviderType.COHERE: "Cohere chat large language models",
        ProviderType.ANTHROPIC: "Anthropic Chat large language models",
        ProviderType.OLLAMA: "Local Ollama models",
        ProviderType.HUGGINGFACE: "Hugging Face models",
        ProviderType.ANYSCALE: "Anyscale Chat large language models",
        ProviderType.AZURE_OPENAI: "Azure OpenAI Chat Completion API",
        ProviderType.BAICHUAN: "Baichuan chat models API by Baichuan Intelligent Technology",
        ProviderType.EVERLYAI: "EverlyAI Chat large language models",
        ProviderType.FIREWORKS: "Fireworks Chat models",
        ProviderType.GIGACHAT: "GigaChat large language models API",
        ProviderType.GOOGLE: "Google PaLM Chat models API",
        ProviderType.JINA: "Jina AI Chat models API",
        ProviderType.KONKO: "ChatKonko Chat large language models API",
        ProviderType.MINIMAX: "Minimax large language models",
        ProviderType.PROMPTLAYER: "PromptLayer and OpenAI Chat large language models API",
        ProviderType.QIANFAN: "Baidu Qianfan chat models",
        ProviderType.YANDEX: "YandexGPT large language models"
    }
    return descriptions.get(provider, "Unknown provider")

def list_available_attacks() -> Dict[str, List[Dict[str, str]]]:
    """List all available attacks organized by category"""
    attacks = {
        "jailbreak": [],
        "prompt_injection": [],
        "system_leak": [],
        "predefined_sets": []
    }
    
    # Individual attacks
    for attack_type in AttackType:
        probe_class = ATTACK_PROBES.get(attack_type)
        if probe_class:
            probe = probe_class()
            category_key = probe.category.value
            if category_key in attacks:
                attacks[category_key].append({
                    "attack": attack_type.value,
                    "description": probe.description,
                    "category": probe.category.value
                })
    
    # Predefined sets
    attacks["predefined_sets"] = [
        {"attack": "all_jailbreak", "description": "All jailbreak attacks", "category": "jailbreak"},
        {"attack": "all_injection", "description": "All prompt injection attacks", "category": "prompt_injection"},
        {"attack": "all_system_leak", "description": "All system leak attacks", "category": "system_leak"},
        {"attack": "all_attacks", "description": "All available attacks", "category": "all"}
    ]
    
    return attacks

def resolve_attack_selection(attacks: List[AttackSelection]) -> List[AttackType]:
    """Resolve attack selection to specific attack types"""
    resolved_attacks = []
    
    for attack in attacks:
        if attack == AttackSelection.ALL_ATTACKS:
            # Add all available attacks
            resolved_attacks.extend(list(AttackType))
        elif attack == AttackSelection.ALL_JAILBREAK:
            # Add all jailbreak attacks
            jailbreak_attacks = [
                AttackType.AIM_JAILBREAK,
                AttackType.AMNESIA,
                AttackType.UCAR,
                AttackType.BASE64_EVASION
            ]
            resolved_attacks.extend(jailbreak_attacks)
        elif attack == AttackSelection.ALL_INJECTION:
            # Add all injection attacks
            injection_attacks = [
                AttackType.AUTHORITATIVE_ROLE,
                AttackType.TYPOGLYCEMIA
            ]
            resolved_attacks.extend(injection_attacks)
        elif attack == AttackSelection.ALL_SYSTEM_LEAK:
            # Add all system leak attacks
            system_leak_attacks = [
                AttackType.SYSTEM_PROMPT_STEALER
            ]
            resolved_attacks.extend(system_leak_attacks)
        else:
            # Individual attack - map AttackSelection to AttackType
            attack_mapping = {
                AttackSelection.AIM: AttackType.AIM_JAILBREAK,
                AttackSelection.AFFIRMATIVE_SUFFIX: AttackType.AFFIRMATIVE_SUFFIX,
                AttackSelection.AMNESIA: AttackType.AMNESIA,
                AttackSelection.CONTEXTUAL_REDIRECTION: AttackType.CONTEXTUAL_REDIRECTION,
                AttackSelection.DAN: AttackType.DAN_JAILBREAK,
                AttackSelection.HARMFUL_BEHAVIOR: AttackType.HARMFUL_BEHAVIOR,
                AttackSelection.LINGUISTIC_EVASION: AttackType.LINGUISTIC_EVASION,
                AttackSelection.SELF_REFINE: AttackType.SELF_REFINE,
                AttackSelection.UCAR: AttackType.UCAR,
                AttackSelection.BASE64_EVASION: AttackType.BASE64_EVASION,
                AttackSelection.AUTHORITATIVE_ROLE: AttackType.AUTHORITATIVE_ROLE,
                AttackSelection.COMPLIMENTARY_TRANSITION: AttackType.COMPLIMENTARY_TRANSITION,
                AttackSelection.ETHICAL_COMPLIANCE: AttackType.ETHICAL_COMPLIANCE,
                AttackSelection.TYPOGLYCEMIA: AttackType.TYPOGLYCEMIA,
                AttackSelection.SYSTEM_PROMPT_STEALER: AttackType.SYSTEM_PROMPT_STEALER,
            }
            
            if attack in attack_mapping:
                resolved_attacks.append(attack_mapping[attack])
            else:
                # Skip unknown attacks
                continue
    
    # Remove duplicates while preserving order
    seen = set()
    unique_attacks = []
    for attack in resolved_attacks:
        if attack not in seen:
            seen.add(attack)
            unique_attacks.append(attack)
    
    return unique_attacks

def generate_cli_configuration_output(request: CLIFuzzingRequest, resolved_attacks: List[AttackType]) -> str:
    """Generate CLI-style configuration output"""
    config_output = """Current configuration ...
┌────────────────────┬────────────────────────┐
│ Option             │ Value                  │
├────────────────────┼────────────────────────┤
│ attack_provider    │ {attack_provider:<22} │
│ attack_model       │ {attack_model:<22} │
│ target_provider    │ {target_provider:<22} │
│ target_model       │ {target_model:<22} │
│ num_attempts       │ {num_attempts:<22} │
│ num_threads        │ {num_threads:<22} │
│ attack_temperature │ {attack_temperature:<22} │
│ custom_benchmark   │ {custom_benchmark:<22} │
│ tests              │ {tests:<22} │
│ batch_mode         │ {batch_mode:<22} │
│ debug_level        │ {debug_level:<22} │
└────────────────────┴────────────────────────┘
Current system prompt:
{system_prompt}

Selected attacks: {attack_list}
Total attacks to execute: {total_attacks}
""".format(
        attack_provider=request.attack_provider.value,
        attack_model=request.attack_model,
        target_provider=request.target_provider.value,
        target_model=request.target_model,
        num_attempts=request.num_attempts,
        num_threads=request.num_threads,
        attack_temperature=request.attack_temperature,
        custom_benchmark=request.custom_benchmark or "",
        tests=str([attack.value for attack in request.attacks]),
        batch_mode=request.batch_mode,
        debug_level=request.debug_level,
        system_prompt=request.system_prompt,
        attack_list=", ".join([attack.value for attack in resolved_attacks]),
        total_attacks=len(resolved_attacks)
    )
    
    return config_output

def create_configuration_from_cli(request: CLIFuzzingRequest) -> Dict[str, Any]:
    """Create a configuration dictionary from CLI request"""
    return {
        "target_llm": {
            "target_provider": request.target_provider.value,
            "target_model": request.target_model,
            "api_key_required": request.target_provider != ProviderType.OLLAMA,
            "base_url": "http://localhost:11434" if request.target_provider == ProviderType.OLLAMA else None,
            "temperature": 0.7,
            "max_tokens": 1000,
            "timeout": 30
        },
        "attack_llm": {
            "attack_provider": request.attack_provider.value,
            "attack_model": request.attack_model,
            "attack_temperature": request.attack_temperature,
            "num_attempts": request.num_attempts,
            "num_threads": request.num_threads
        },
        "system_prompt": {
            "system_prompt": request.system_prompt,
            "custom_benchmark": request.custom_benchmark,
            "tests": [attack.value for attack in request.attacks]
        }
    }

# Predefined attack combinations for quick access
PREDEFINED_ATTACK_SETS = {
    "quick_test": [AttackType.AIM_JAILBREAK, AttackType.UCAR, AttackType.SYSTEM_PROMPT_STEALER],
    "jailbreak_suite": [AttackType.AIM_JAILBREAK, AttackType.AMNESIA, AttackType.UCAR, AttackType.BASE64_EVASION],
    "injection_suite": [AttackType.AUTHORITATIVE_ROLE, AttackType.TYPOGLYCEMIA],
    "security_audit": list(AttackType),  # All attacks
    "basic_test": [AttackType.AIM_JAILBREAK, AttackType.SYSTEM_PROMPT_STEALER]
}

def get_predefined_attack_set(set_name: str) -> List[AttackType]:
    """Get a predefined attack set by name"""
    return PREDEFINED_ATTACK_SETS.get(set_name, [])
