# AI Log Triage Assistant

Detects SSH brute-force attacks and port scans in logs, then (next step) asks an LLM to explain and rate each alert and measures how accurate it is.

## Status
- [x] Log generator (`generate_logs.py`) with ground-truth labels
- [x] Rule-based detector (`detector.py`), sliding-window thresholds
- [x] Detector evaluation (`evaluate_detector.py`)
- [ ] LLM triage step (Claude API): explanation, severity, suggested action
- [ ] LLM evaluation against labels (accuracy, failure cases)
- [ ] FastAPI dashboard

## Run
    python3 generate_logs.py
    python3 detector.py
    python3 evaluate_detector.py

## Results so far
Rule-based detector: 5 true positives, 0 false alarms, 1 miss. It misses a slow brute-force attack (1 attempt per 30 s) because the window is 60 s. That limit is a finding, not a bug.
