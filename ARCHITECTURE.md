# XSScan Architecture Documentation

## Overview

XSScan follows a strict layered architecture with clear separation of concerns. This document describes the architecture and design decisions.

## Architecture Layers

### 1. Core Engine (Scanner Layer)

**Location**: `xsscan/core/`

**Purpose**: Pure Python business logic with no external dependencies on CLI, printing, or user interaction.

**Components**:

- **`models.py`**: Data structures and enums
  - `Finding`: Represents a detected XSS vulnerability
  - `InjectionPoint`: Represents a point where payloads can be injected
  - `ScanContext`: Configuration for scan operations
  - Enums: `XSSType`, `Severity`, `InjectionContext`

- **`payloads.py`**: Payload generation
  - `PayloadGenerator`: Generates context-aware XSS payloads
  - Supports multiple injection contexts
  - Payload mutation capabilities

- **`crawler.py`**: Web crawling
  - `WebCrawler`: Discovers URLs and injection points
  - Link extraction from HTML
  - Form discovery
  - Rate limiting and timeout handling

- **`detector.py`**: XSS detection
  - `XSSDetector`: Tests injection points for vulnerabilities
  - Reflection detection
  - Execution context analysis
  - Confidence calculation

- **`scanner.py`**: Main orchestration
  - `XSSScanner`: Coordinates crawling and detection
  - Provides scan summary statistics

**Design Principles**:
- No CLI dependencies
- No printing or user interaction
- Fully testable
- Pure business logic

### 2. CLI Layer (Interface Layer)

**Location**: `xsscan/cli/`

**Purpose**: User interface and interaction using Typer and Rich.

**Components**:

- **`main.py`**: CLI command definitions
  - `scan`: Main scanning command
  - `config`: Configuration management
  - `report`: Report conversion
  - `version`: Version information

**Design Principles**:
- Professional terminal output with Rich
- Clear error messages
- Meaningful exit codes
- Input validation

### 3. Reporting Layer

**Location**: `xsscan/reporting/`

**Purpose**: Professional report generation and export.

**Components**:

- **`export.py`**: Report exporter
  - `ReportExporter`: Multi-format export
  - JSON export
  - HTML export (professional styling)
  - PDF export (using ReportLab)
  - TXT export

**Design Principles**:
- Client-ready reports
- Structured vulnerability schema
- Professional formatting

### 4. Configuration Management

**Location**: `xsscan/config/`

**Purpose**: Persistent configuration storage.

**Components**:

- **`manager.py`**: Configuration manager
  - `ConfigManager`: Handles config persistence
  - Stores in `~/.xsscan/config.json`
  - Type-safe configuration access

**Design Principles**:
- Persistent storage
- Type conversion
- Safe defaults

## Data Flow

```
User Input (CLI)
    ↓
CLI Layer (Validation, Formatting)
    ↓
Core Engine (ScanContext)
    ↓
Scanner (Orchestration)
    ↓
├─→ Crawler (Discovery)
│   └─→ Injection Points
│
└─→ Detector (Testing)
    └─→ Findings
        ↓
Reporting Layer (Export)
    ↓
Output (Console + Files)
```

## Key Design Decisions

### 1. Strict Layer Separation

- Core engine has zero knowledge of CLI
- CLI layer only handles I/O and validation
- Reporting is separate from detection logic

### 2. Async/Await Pattern

- All network operations are async
- Uses `httpx.AsyncClient` for HTTP requests
- Proper async context managers

### 3. Type Safety

- Uses dataclasses for structured data
- Type hints throughout
- Enum types for constants

### 4. Extensibility

- Plugin-ready architecture
- Easy to add new payload sets
- Easy to add new export formats
- Easy to add new detection methods

### 5. Security

- Rate limiting built-in
- Timeout controls
- Input sanitization
- No hardcoded secrets

## Future Enhancements

The architecture supports future enhancements:

1. **AI Analysis Modules**: Can be added to the core engine
2. **Plugin System**: Extensible payload and detection plugins
3. **CI/CD Integration**: Core engine is testable and integrable
4. **Stored XSS Detection**: Verification phase can be added
5. **DOM XSS Detection**: Additional context detection

## Testing Strategy

The architecture supports comprehensive testing:

- **Unit Tests**: Core engine components are fully testable
- **Integration Tests**: Scanner can be tested end-to-end
- **CLI Tests**: Typer commands can be tested
- **Mock Tests**: Network operations can be mocked

## Dependencies

### Core Dependencies
- `httpx`: Modern async HTTP client
- `beautifulsoup4`: HTML parsing
- `lxml`: Fast XML/HTML parser

### CLI Dependencies
- `typer`: Modern CLI framework
- `rich`: Beautiful terminal output

### Reporting Dependencies
- `reportlab`: PDF generation

### Configuration Dependencies
- `appdirs`: Cross-platform config directory

## Entry Point

The CLI entry point is defined in `pyproject.toml`:

```toml
[project.scripts]
xsscan = "xsscan.cli.main:main"
```

This creates the `xsscan` command that users can run.

