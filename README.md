# soc-alert-triage-agent

Local-first **SOC Analyst L2 Alert Triage & MITRE ATT&CK Correlation Agent** with zero external dependencies, deterministic offline detection, local **Ollama** support, and optional OpenAI-compatible summarization.

---

## Folder Structure

```text
soc-alert-triage-agent/
├── .github/workflows/ci.yml   # Automated unittest pipeline
├── samples/sample_alerts.jsonl
├── src/
│   ├── parser.py              # JSONL & plain-text security log normalizer
│   ├── detector.py            # MITRE ATT&CK rules (T1110, T1059.001, T1548.003, T1041)
│   ├── triage.py              # Severity sorting + Offline / Ollama / OpenAI summarizer
│   └── cli.py                 # CLI runner (--input, --provider, --json)
├── tests/test_triage.py       # Unit & integration tests
├── .env.example
├── Dockerfile
├── LICENSE
└── pyproject.toml
```

---

## Quick Start

### 1. Offline Mode (Zero API Keys)
```bash
git clone https://github.com/Im044/soc-alert-triage-agent.git
cd soc-alert-triage-agent
python -m src.cli --input samples/sample_alerts.jsonl
```

### 2. Local AI Mode via Ollama (e.g., `qwen3.5:2b` on 4 GB VRAM)
```bash
cp .env.example .env
python -m src.cli --input samples/sample_alerts.jsonl --provider ollama
```

### 3. Run Tests
```bash
python -m unittest discover -s tests -v
```

### 4. Deploy via Docker
```bash
docker build -t soc-alert-triage-agent .
docker run --rm soc-alert-triage-agent
```

---

## License

MIT — see [LICENSE](./LICENSE).
