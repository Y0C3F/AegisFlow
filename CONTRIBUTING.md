# Contributing to AegisFlow

Thank you for your interest in contributing to **AegisFlow**!

## Development Setup
1. Fork and clone the repository.
2. Create a Python 3.12+ virtual environment and install dependencies:
   ```bash
   python -m venv .venv
   source .venv/bin/activate  # or .venv\Scripts\Activate.ps1 on Windows
   pip install -r requirements.txt
   pip install -e .
   ```
3. Run the test suite before submitting changes:
   ```bash
   pytest tests -v
   ```

## Guidelines
- Keep CLI and Web API backed by the shared engine modules in `aegisflow/`.
- Never fabricate production telemetry or bypass input validation.
- Include unit/integration tests for any new parser, collector, or intelligence rule.
