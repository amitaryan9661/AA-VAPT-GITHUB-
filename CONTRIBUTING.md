# Contributing to AA-VAPT

Thank you for your interest in contributing to **AA-VAPT**! Contributions that improve vulnerability analysis, security tool integrations, documentation, and test coverage are welcome.

## Local Development Setup

### Prerequisites
- **Python 3.10+**
- **Node.js** (for frontend syntax checks)
- **Ollama** running on port `11434` (for local LLM & RAG features)
- Optional: **Docker & Docker Compose**

### Option 1: Local Python + Static Frontend
1. Install backend dependencies:
   ```bash
   pip install -r backend/requirements.txt
   ```
2. Start the FastAPI backend on port `8000`:
   ```bash
   uvicorn backend.main:app --host 0.0.0.0 --port 8000 --reload
   ```
3. Serve the frontend on port `8181`:
   ```bash
   python3 -m http.server 8181
   ```
4. Ensure Ollama is running on port `11434` (e.g. `ollama serve`).

### Option 2: Docker Compose
```bash
docker compose up --build
```
Refer to `docker-compose.yml` and `ARCHITECTURE.md` for service ports and configuration details.

## Running Tests & Checks

Before opening a pull request, run the test suite and frontend syntax verification:

```bash
# Python backend & analyzer tests
pytest tests/

# Frontend JavaScript syntax check
node check_syntax.js
```

## How to Contribute

### Opening Issues
- **Bug reports:** Include steps to reproduce, expected vs. actual behavior, Python/OS version, and relevant logs (redact any sensitive target data).
- **Feature & enhancement requests:** Describe the use case—such as improvements to OWASP WSTG checklists, Nessus `.nessus` XML parsing, Nmap output analysis, or Burp Suite / SOAR workflows.

### Submitting Pull Requests
1. Fork the repository and create a feature branch from `main`.
2. Keep changes focused and well-documented.
3. Add or update tests in `tests/` when modifying backend or analyzer logic.
4. Run `pytest tests/` and `node check_syntax.js` to verify everything passes.
5. Open a Pull Request with a clear summary of your changes.

### Reporting Security Issues
Please do not disclose unpatched vulnerabilities in public issue threads with exploit payloads against third-party targets. Report security bugs in AA-VAPT responsibly to the maintainer.
