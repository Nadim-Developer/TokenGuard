# TokenGuard Quickstart Example (Zero API Keys)

Run an OpenAI-compatible request locally against TokenGuard's deterministic `tg-mock` provider without needing external provider credentials.

## 1. Initialize & Start Local Control Plane

```bash
python -m tokenguard init
python -m tokenguard dev
```

## 2. Run Quickstart Request

In another terminal:

```bash
python examples/quickstart/quickstart.py
```

## Expected Output

See [expected_output.txt](expected_output.txt).
