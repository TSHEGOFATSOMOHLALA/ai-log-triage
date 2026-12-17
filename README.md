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
Rule-based detector: 6 of 7 attacks caught, 3 false alarms, 1 miss (a slow brute-force attack at 1 attempt per 30 s, which slips under the 60 s window).
Offline baseline ("internal = safe"): 7/9 on flagged alerts. It wrongly trusts a compromised internal laptop and wrongly blocks a staff member typing wrongly from home.
Claude (manual run in the chat, one batch, no API credit): 9/9 on the same alerts, including both hard cases.
Limitations: a small synthetic test set (9 alerts), a single run, and no test of repeatability. The next step is a bigger, messier test set and checking whether severity ratings are consistent across runs.
