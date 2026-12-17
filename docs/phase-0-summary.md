# Phase 0 — Ringkasan Keputusan Terkunci (JavaScript-ThreatGuard)

Status: **Disetujui Project Owner**

## Tujuan Produk
Sistem keamanan browser berbasis bukti untuk mendeteksi:
1. **Malicious JavaScript** (`Benign` / `Malicious` / `Unknown`) — dikerjakan lebih dulu.
2. **DOM-based XSS** (`Safe` / `Vulnerable` / `Unconfirmed`) — dikerjakan pada sub-tahap kedua.

## Peran Komponen
- **Chrome Extension (MV3):** Penjaga langsung saat browsing, melakukan observasi terbatas, redaksi lokal, caching hash SHA-256, dan menampilkan layar peringatan *"Lanjutkan / Batal"* khusus untuk temuan risiko tinggi.
- **Backend API (FastAPI + PostgreSQL):** Analisis statis (`tree-sitter`), orkestrasi AI (`ML-ONLY`, `LLM-ONLY`, `HYBRID`), penyimpanan riwayat, dan penguncian akses lokal.
- **Web Dashboard (React + TypeScript):** Menyediakan `USER VIEW` (awam) dan `TECHNICAL VIEW` (bukti teknis, riwayat, perbandingan model, cek manual).

## Keputusan Arsitektur (ADR)
| ADR | Keputusan | Alasan Singkat |
|---|---|---|
| ADR-01 | `tree-sitter` (JavaScript) di Python | Kuat membaca JS modern, cepat, aman (tanpa eksekusi kode), tanpa runtime Node.js tambahan di backend. |
| ADR-02 | Monolit modular FastAPI + PostgreSQL (tanpa Redis/Celery) | Ringan, sederhana untuk MVP, cukup untuk beban lokal dan riset. |
| ADR-03 | 1 token lokal acak di `.env` + validasi `Origin` / CORS | Mencegah situs web jahat mengeksploitasi backend `localhost` tanpa hardcode kunci di ekstensi. |
| ADR-04 | Retensi 30 hari + hapus manual + default `STORE_RAW_SNIPPETS=false` | Meminimalkan risiko penyimpanan data sensitif dan menjaga ukuran database. |
| ADR-05 | Antarmuka adapter LLM modular, *opt-in* (default mati) | Provider bisa diganti, mendukung pengujian *mock*, dan melindungi privasi kode pengguna. |
| ADR-06 | Dataset & pipeline bertahap: Malicious JS dulu, lalu DOM XSS | Menghindari *scope creep* dan memudahkan validasi kualitas data per kategori. |
| ADR-07 | Layar peringatan interaktif *"Lanjutkan / Batal"* (high-risk only) | Ancaman di cache dicegat sebelum dibuka; situs baru risiko tinggi dialihkan setelah terdeteksi; tombol *Lanjutkan* memakai izin sementara untuk mencegah *redirect loop*. |

## Batasan Kejujuran Sistem
- Untuk situs baru pertama kali dikunjungi, skrip dapat sempat berjalan sesaat sebelum deteksi selesai.
- Ekstensi MV3 tidak memiliki visibilitas 100% (skrip lintas origin non-CORS, Web Workers, *sandboxed iframe*, dan WebAssembly terbatas/di luar cakupan MVP).
- Kemunculan API sensitif seperti `innerHTML` atau `eval` saja tidak pernah dianggap cukup untuk memberi label `Vulnerable`.
