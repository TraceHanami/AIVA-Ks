# Replay datasets

The checked-in JSONL files are **synthetic fixtures** written for deterministic
pipeline evaluation. They are not recordings of real hosts or Atomic Red Team
runs. Technique labels describe the intended scenario, not ground truth for a
real incident. No real-data intent-model accuracy is available.

Each JSONL line follows `streaming/schemas/event.schema.json`. `manifest.json`
lists benign baselines and attack scenarios. The current evaluation uses process,
file, and IPv4 connection-attempt fields. It does not model successful network
connections, IPv6, packet content, or file contents.

Record a real authorized run from Kafka with:

```sh
python scripts/record_events.py --brokers localhost:9092 --duration 120 --out datasets/recordings/run.jsonl
```

Review and label recordings manually before adding them to an evaluation
manifest. Preserve source, collection date, sensor/kernel version, consent, and
scenario notes. Do not add sensitive command lines or user data without review.
