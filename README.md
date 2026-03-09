# skvil-crucible

> **This project has been discontinued.** The code is available as-is for reference purposes. No further updates, bug fixes, or feature development will be made.

Certification pipeline for the [skvil](https://skvil.com) ecosystem.

Receives AI agent skill submissions, runs deep static analysis (and eventually dynamic sandbox analysis via EvilFactory), and issues **Skvil Certificates** — the trust anchor of the ecosystem.

## What it does

1. Accepts a GitHub URL via `POST /submit`
2. Clones the repo (shallow, no hooks, sandboxed)
3. Hashes all files (deterministic composite hash — same algorithm as the client scanner)
4. Scans 32+ pattern categories in parallel across all CPU cores
5. Scores the skill (0–100)
6. Issues a certificate if the skill passes, notifies the skvil main API

## Stack

Rust + Axum + Tokio + rayon + SQLite

## API

```
GET  /health          — health check
POST /submit          — enqueue a skill for analysis
GET  /job/:id         — poll job status
GET  /cert/:hash      — lookup certificate by composite hash
```

## Part of the skvil ecosystem

| Service | Role |
|---------|------|
| [skvil-skill](https://github.com/Skvil-IA/skvil-skill) | Client scanner — runs locally in user agents |
| skvil API | Main API — keys, reputation, EMA scoring |
| **skvil-crucible** | Certification pipeline (this repo) |
| EvilFactory | Agent orchestrator — dynamic sandbox analysis |
