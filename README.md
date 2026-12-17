# JavaScript-ThreatGuard

Sistem keamanan browser berbasis analisis statis (`tree-sitter`), Machine Learning, dan LLM (opsional *opt-in*) untuk mendeteksi **Malicious JavaScript** dan **DOM XSS**.

> **Peringatan Keamanan Lab:** Jangan pernah mengeksekusi sampel JavaScript berbahaya atau payload DOM XSS di komputer utama maupun sesi browsing harian. Gunakan VM/container terisolasi bila suatu saat diperlukan analisis dinamis.

## Struktur Repositori
- `docs/` — Keputusan Phase 0, PRD ringkas, matriks visibilitas MV3, dan *dataset card*.
- `contracts/schemas/` — Kontrak JSON Schema bersama antar komponen.
- `backend/` — FastAPI, SQLAlchemy, parser AST, ML/LLM engine, dan *decision engine*.
- `ml/` — Pipeline dataset, pelatihan, evaluasi komparatif (`ML-ONLY`, `LLM-ONLY`, `HYBRID`). `ml/data/` dan `ml/artifacts/` diabaikan Git.
- `dashboard/` — Aplikasi web React + TypeScript (`USER VIEW` & `TECHNICAL VIEW`).
- `extension/` — Ekstensi Chrome Manifest V3 (penjaga langsung & layar peringatan).
- `lab/` — Panduan lingkungan pengujian terisolasi.

## Quickstart Lingkungan Dasar
1. Salin `.env.example` menjadi `.env` dan isi kata sandi DB serta token lokal acak.
2. Validasi file compose dengan `docker compose config`.
3. (Layanan PostgreSQL dan aplikasi backend akan dijalankan bertahap mulai langkah berikutnya.)

Lihat `docs/phase-0-summary.md` untuk keputusan arsitektur yang dikunci.
