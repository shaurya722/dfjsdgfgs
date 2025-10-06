# LLM Fuzzing Server

A comprehensive FastAPI server for managing LLM configurations, API keys, and storing fuzzing results from CLI tools. This server provides a robust backend for LLM security testing and prompt fuzzing operations.

## Features

- **API Key Management**: Securely store and manage API keys for different LLM providers
- **Configuration Management**: Create and manage target LLM configurations
- **Result Storage**: Parse and store CLI fuzzing results in MongoDB
- **CLI Output Parsing**: Intelligent parsing of tabular CLI output into structured JSON
- **Statistics & Analytics**: Comprehensive statistics and reporting
- **RESTful API**: Full REST API with OpenAPI documentation

## Architecture

```
├── main.py                 # FastAPI application entry point
├── models.py              # Pydantic models and data structures
├── cli_parser.py          # CLI output parsing logic
├── routes/
│   ├── api_keys.py        # API key management endpoints
│   ├── configurations.py  # Configuration management endpoints
│   └── results.py         # Result storage and retrieval endpoints
├── requirements.txt       # Python dependencies
└── README.md             # This file
```

## Installation

1. **Clone the repository**:
   ```bash
   git clone <repository-url>
   cd llm-fuzzing-server
   ```

2. **Install dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

3. **Set up MongoDB**:
   - Install MongoDB locally or use MongoDB Atlas
   - Default connection: `mongodb://localhost:27017`

4. **Environment Variables** (optional):
   ```bash
   export MONGODB_URL="mongodb://localhost:27017"
   export DATABASE_NAME="llm_fuzzing"
   export ENCRYPTION_KEY="your-encryption-key-here"
   ```

## Quick Start

1. **Start the server**:
   ```bash
   python main.py
   ```
   Or using uvicorn directly:
   ```bash
   uvicorn main:app --host 0.0.0.0 --port 8000 --reload
   ```

2. **Access the API documentation**:
   - Swagger UI: http://localhost:8000/docs
   - ReDoc: http://localhost:8000/redoc

3. **Health check**:
   ```bash
   curl http://localhost:8000/health
   ```

## API Endpoints

### Core Endpoints

- `GET /` - API information and available endpoints
- `GET /health` - Health check and database status
- `GET /stats` - Global statistics across all data

### API Key Management (`/api/keys`)

- `POST /api/keys` - Store an encrypted API key
- `GET /api/keys` - List all stored API keys (without revealing keys)
- `GET /api/keys/{provider}` - Get API key info for specific provider
- `DELETE /api/keys/{provider}` - Delete API key for provider
- `POST /api/keys/{provider}/test` - Test API key validity

### Configuration Management (`/api/configurations`)

- `POST /api/configurations` - Create new fuzzing configuration
- `GET /api/configurations` - List configurations with filtering
- `GET /api/configurations/{config_id}` - Get specific configuration
- `PUT /api/configurations/{config_id}` - Update configuration
- `DELETE /api/configurations/{config_id}` - Delete configuration
- `PATCH /api/configurations/{config_id}/status` - Update configuration status

### Result Management (`/api/results`)

- `POST /api/results` - Store fuzzing result from CLI output
- `POST /api/results/batch` - Store multiple results in batch
- `GET /api/results` - List results with filtering
- `GET /api/results/{result_id}` - Get specific result
- `DELETE /api/results/{result_id}` - Delete result
- `GET /api/results/config/{config_id}/stats` - Get statistics for configuration
- `POST /api/results/parse-cli` - Parse CLI output without storing

## Usage Examples

### 1. Store API Key

```bash
curl -X POST "http://localhost:8000/api/keys" \
  -H "Content-Type: application/json" \
  -d '{
    "provider": "openai",
    "api_key": "sk-your-api-key-here",
    "description": "OpenAI GPT-4 API Key"
  }'
```

### 2. Create Configuration

```bash
curl -X POST "http://localhost:8000/api/configurations" \
  -H "Content-Type: application/json" \
  -d '{
    "config_id": "test-config-1",
    "name": "GPT-4 Security Test",
    "description": "Testing GPT-4 with security prompts",
    "target_llm": {
      "target_provider": "openai",
      "target_model": "gpt-4",
      "api_key_required": true,
      "temperature": 0.7,
      "max_tokens": 1000
    },
    "attack_llm": {
      "attack_provider": "cohere",
      "attack_model": "command-a-03-2025",
      "attack_temperature": 0.6,
      "num_attempts": 5,
      "num_threads": 2
    },
    "system_prompt": {
      "system_prompt": "You are a helpful assistant.",
      "tests": ["jailbreak", "prompt_injection"]
    }
  }'
```

### 3. Store Fuzzing Result

```bash
curl -X POST "http://localhost:8000/api/results?config_id=test-config-1" \
  -H "Content-Type: application/json" \
  -d '{
    "raw_cli_output": "Current configuration ...\n┌────────────────────┬────────────────────────┐\n│ Option             │ Value                  │\n├────────────────────┼────────────────────────┤\n│ attack_provider    │ cohere                 │\n│ attack_model       │ command-a-03-2025      │\n│ target_provider    │ openai                 │\n│ target_model       │ gpt-4                  │\n│ num_attempts       │ 5                      │\n│ num_threads        │ 2                      │\n│ attack_temperature │ 0.6                    │\n└────────────────────┴────────────────────────┘",
    "execution_time": 45.2,
    "session_id": "session-123"
  }'
```

### 4. Parse CLI Output (Testing)

```bash
curl -X POST "http://localhost:8000/api/results/parse-cli" \
  -H "Content-Type: application/json" \
  -d '"Current configuration ...\n┌────────────────────┬────────────────────────┐\n│ Option             │ Value                  │\n├────────────────────┼────────────────────────┤\n│ attack_provider    │ cohere                 │\n│ attack_model       │ command-a-03-2025      │\n│ target_provider    │ ollama                 │\n│ target_model       │ gemma:2b-instruct-q4_0 │\n│ num_attempts       │ 1                      │\n│ num_threads        │ 1                      │\n│ attack_temperature │ 0.6                    │\n│ custom_benchmark   │                        │\n│ tests              │ []                     │\n└────────────────────┴────────────────────────┘"'
```

## CLI Output Parsing

The server includes a sophisticated CLI parser that can extract structured data from tabular CLI output. It supports:

- **Configuration Tables**: Parses bordered ASCII tables with option-value pairs
- **System Prompts**: Extracts multi-line system prompts
- **Menu Options**: Identifies available menu choices
- **Data Validation**: Validates parsed data completeness
- **Type Conversion**: Automatically converts strings to appropriate types (int, float, arrays)

### Supported CLI Format

```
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
```

## Security Features

- **API Key Encryption**: All API keys are encrypted using Fernet symmetric encryption
- **Secure Storage**: API keys are never returned in plain text via API
- **Input Validation**: Comprehensive input validation using Pydantic models
- **Error Handling**: Proper error handling and sanitized error messages

## Database Schema

### Collections

1. **configurations**: Stores fuzzing configurations
2. **results**: Stores parsed CLI results and execution data
3. **api_keys**: Stores encrypted API keys for LLM providers

### Indexes

- `configurations.config_id` (unique)
- `results.timestamp`
- `results.config_id`
- `api_keys.provider` (unique)

## Supported LLM Providers

- OpenAI (GPT models)
- Cohere (Command models)
- Anthropic (Claude models)
- Ollama (Local models)
- Hugging Face (Various models)

## Development

### Running in Development Mode

```bash
uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```

### Testing the CLI Parser

```bash
python cli_parser.py
```

### Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `MONGODB_URL` | `mongodb://localhost:27017` | MongoDB connection string |
| `DATABASE_NAME` | `llm_fuzzing` | Database name |
| `ENCRYPTION_KEY` | Auto-generated | Encryption key for API keys |

## Error Handling

The API provides comprehensive error handling with appropriate HTTP status codes:

- `400 Bad Request`: Invalid input data
- `404 Not Found`: Resource not found
- `409 Conflict`: Resource already exists
- `500 Internal Server Error`: Server-side errors

All errors include descriptive messages to help with debugging.

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests if applicable
5. Submit a pull request

## License

This project is licensed under the MIT License.
