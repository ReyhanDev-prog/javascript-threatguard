# Panduan Penggunaan JavaScript-ThreatGuard (MVP Lokal)

Dokumen ini menjelaskan cara menjalankan dan menggunakan aplikasi web **JavaScript-ThreatGuard** (MVP lokal) serta fungsi setiap bagian pada halaman web.

---

## 1. Gambaran Singkat

JavaScript-ThreatGuard adalah sistem analisis statis untuk mendeteksi **Malicious JavaScript** tanpa mengeksekusi kode. Pada tahap MVP ini:

- Analisis berjalan secara **RULE-ONLY** (berbasis aturan/heuristik + fitur AST `tree-sitter`).
- Hasil analisis bersifat transparan: ada **verdict**, **risk score**, **confidence**, dan **alasan/bukti aturan**.
- Riwayat scan disimpan ke database PostgreSQL.
- Akses endpoint scan dilindungi **token lokal** (`X-ThreatGuard-Token`) sesuai konfigurasi `.env`.

> **Peringatan keamanan:** Jangan menjalankan/mengeksekusi sampel JavaScript berbahaya di komputer utama. Aplikasi ini hanya melakukan analisis statis (tidak menjalankan kode).

---

## 2. Prasyarat

- **Python 3.11+** (proyek ini sudah menyiapkan virtual environment di `backend/.venv`).
- **PostgreSQL** yang aktif dan dapat diakses sesuai konfigurasi `.env`.
- Browser (Chrome/Edge/Firefox) untuk membuka UI lokal.
- (Opsional) Docker Desktop jika ingin menjalankan PostgreSQL via `docker-compose.yml`.

---

## 3. Cara Menjalankan Aplikasi

### 3.1. Siapkan konfigurasi `.env`

1. Jika belum ada, salin template:
   ```powershell
   Copy-Item .env.example .env
   ```
2. Buka `.env` lalu pastikan nilai berikut sudah terisi dengan benar:
   - `POSTGRES_HOST`, `POSTGRES_PORT`, `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD`
   - `THREATGUARD_LOCAL_TOKEN` (token acak lokal)
   - `CORS_ALLOWED_ORIGINS` (default sudah aman untuk lokal)
   - `DATA_RETENTION_DAYS` (default `30`)
   - `STORE_RAW_SNIPPETS` (default `false`)

Contoh lokasi file: `D:\data\reyhan\javascript-threatguard\.env`

### 3.2. Jalankan PostgreSQL

**Opsi A — Docker (sesuai desain repo):**
```powershell
cd D:\data\reyhan\javascript-threatguard
docker compose config --quiet
docker compose up -d
```
Pastikan `POSTGRES_PORT` di `.env` sesuai (default `5432`).

**Opsi B — PostgreSQL lokal yang sudah terpasang:**
- Jalankan service PostgreSQL lokal Anda.
- Sesuaikan `POSTGRES_HOST/PORT/DB/USER/PASSWORD` di `.env` agar menunjuk ke instance yang aktif.

### 3.3. Jalankan backend FastAPI

```powershell
cd D:\data\reyhan\javascript-threatguard\backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

Jika berhasil, backend aktif di `http://127.0.0.1:8000`.

### 3.4. Buka aplikasi web

Buka browser ke:

- **UI utama:** http://127.0.0.1:8000/
- **Swagger API Docs:** http://127.0.0.1:8000/docs
- **Health check:** http://127.0.0.1:8000/api/v1/health

Contoh respons health yang sehat:
```json
{"status":"ok","service":"javascript-threatguard-backend","environment":"development","checks":{"database":"ok"}}
```

---

## 4. Cara Mendapatkan Local Token

Endpoint scan (`/api/v1/scans/*`) membutuhkan token lokal jika `THREATGUARD_LOCAL_TOKEN` di `.env` terisi.

### Melihat token yang sudah ada
```powershell
cd D:\data\reyhan\javascript-threatguard
Select-String -Path .\.env -Pattern '^THREATGUARD_LOCAL_TOKEN='
```
Salin nilai setelah tanda `=`.

### Membuat token baru
```powershell
cd D:\data\reyhan\javascript-threatguard\backend
.\.venv\Scripts\python.exe .\scripts\generate_local_token.py
```
Lalu tempel hasilnya ke baris `THREATGUARD_LOCAL_TOKEN=` di file `.env`, kemudian restart backend.

> Token ini bersifat rahasia lokal. Jangan commit `.env` ke Git.

---

## 5. Cara Penggunaan (Langkah demi Langkah)

1. **Jalankan backend** dan pastikan health check `ok`.
2. Buka **http://127.0.0.1:8000/**.
3. Pada kolom **Local Token (X-ThreatGuard-Token)**, tempel token dari `.env`.
   - Token disimpan di `localStorage` browser (agar tidak perlu tempel ulang setiap refresh).
4. (Opsional) Isi **Filename** dan/atau **Source URL** sebagai metadata scan.
5. Tempel kode JavaScript ke area **Kode JavaScript**.
   - Anda bisa klik **Contoh Benign** atau **Contoh Mencurigakan** untuk mencoba cepat.
6. Klik tombol **Analisis**.
7. Lihat hasil pada panel kanan:
   - Verdict (`Benign` / `Malicious` / `Unknown`)
   - Risk Score, Confidence, Mode
   - Alasan/bukti aturan dan ringkasan fitur
8. Riwayat scan akan muncul di tabel **Riwayat Scan** (bagian bawah).
9. Gunakan tombol **Lihat** untuk membuka detail scan lama, atau **Hapus** untuk menghapusnya.
10. Gunakan **Cleanup Retensi** untuk menghapus scan yang lebih lama dari `DATA_RETENTION_DAYS`.

---

## 6. Bagian-Bagian Website

Halaman UI utama (`/`) terdiri dari bagian-bagian berikut.

### 6.1. Header / Judul

- **Judul:** `JavaScript-ThreatGuard (Local MVP)` — identitas aplikasi.
- **Subjudul:** menjelaskan bahwa analisis bersifat statis (rule-based, tanpa eksekusi kode).
- **Link `API Docs`:** tautan ke `/docs` (Swagger UI) untuk melihat dan mencoba endpoint API secara langsung.

### 6.2. Panel Input Analisis (Kiri)

Panel ini dipakai untuk mengirim kode JavaScript yang akan dianalisis.

| Bagian | Fungsi |
|---|---|
| **Local Token (X-ThreatGuard-Token)** | Kolom input token lokal. Wajib diisi jika token dikonfigurasi di `.env`. Nilai disimpan otomatis di browser (`localStorage`). Dikirim sebagai header `X-ThreatGuard-Token`. |
| **Filename (opsional)** | Nama file sumber (mis. `sample.js`) untuk metadata riwayat. |
| **Source URL (opsional)** | URL asal skrip (jika ada) untuk metadata riwayat. |
| **Kode JavaScript** | Area teks utama untuk menempelkan kode JS yang akan dianalisis. |
| **Tombol `Analisis`** | Mengirim kode ke endpoint `POST /api/v1/scans/malicious-js` lalu menampilkan hasilnya. |
| **Tombol `Contoh Benign`** | Mengisi textarea dengan contoh kode aman (normal) untuk uji cepat. |
| **Tombol `Contoh Mencurigakan`** | Mengisi textarea dengan contoh kode mencurigakan (mis. `atob` + `eval` + indikasi jaringan) untuk uji cepat. |
| **Tombol `Bersihkan`** | Mengosongkan textarea kode dan pesan status. |
| **Status (teks kecil)** | Menampilkan status proses: "Menganalisis...", sukses (dengan ID scan), atau pesan error. |

### 6.3. Panel Hasil Analisis (Kanan)

Panel ini menampilkan hasil scan terbaru (atau hasil scan yang dipilih dari riwayat).

| Bagian | Fungsi |
|---|---|
| **Badge Verdict** | Label hasil akhir: `Benign` (aman), `Malicious` (berbahaya), atau `Unknown` (tidak cukup bukti/ambigu). |
| **Risk Score** | Skor risiko (0–100). Semakin tinggi, semakin banyak/kuat indikator berbahaya yang terdeteksi. |
| **Confidence** | Tingkat keyakinan sistem (0–1) terhadap hasil, berdasarkan kekuatan bukti/indikator. |
| **Mode** | Mode analisis yang efektif. MVP saat ini: `RULE-ONLY`. |
| **Alasan / Bukti Aturan** | Daftar aturan yang terpicu (severity, poin, nama rule, pesan penjelasan, dan data pendukung). Ini adalah bagian transparansi/"bukti" analisis. |
| **Ringkasan Fitur (AST/indikator)** | Ringkasan fitur hasil ekstraksi statis (parse/AST, hitungan, string, obfuscation, indikator mencurigakan) dalam format JSON ringkas. |

### 6.4. Panel Riwayat Scan (Bawah)

Panel ini menampilkan data scan yang tersimpan di database.

| Bagian | Fungsi |
|---|---|
| **Tombol `Refresh`** | Memuat ulang daftar riwayat dan statistik dari server. |
| **Tombol `Cleanup Retensi`** | Memanggil endpoint cleanup untuk menghapus scan yang lebih lama dari `DATA_RETENTION_DAYS` (default 30 hari). |
| **Kotak Statistik** | Menampilkan total scan dan jumlah per verdict (mis. Benign/Malicious/Unknown). |
| **Tabel Riwayat** | Daftar scan terbaru dengan kolom: `ID`, `Waktu`, `Verdict`, `Risk`, `Conf`, `File/URL`, `Hash`, `Aksi`. |
| **Kolom `Hash`** | Potongan hash SHA-256 dari konten yang dianalisis (untuk identifikasi/deduplikasi). |
| **Tombol `Lihat` (per baris)** | Mengambil detail scan dari server dan menampilkannya kembali ke panel Hasil Analisis. |
| **Tombol `Hapus` (per baris)** | Menghapus satu record scan dari database (dengan konfirmasi). |

---

## 7. Penjelasan Hasil (Cara Membaca)

- **Benign**: tidak ditemukan indikator berbahaya yang kuat.
- **Unknown**: ada sinyal mencurigakan, tetapi belum cukup kuat/konklusif untuk dinyatakan malicious (atau bukti tidak lengkap).
- **Malicious**: ditemukan kombinasi indikator berbahaya yang kuat (mis. eksekusi dinamis + obfuscation/indikator jaringan).

Contoh indikator yang dideteksi (rule-based MVP):
- `eval()` / `Function` constructor (eksekusi kode dinamis)
- `atob` / `unescape` / decode string
- string/base64/hex obfuscation, string sangat panjang
- URL mencurigakan (termasuk URL berbasis IP langsung)
- API jaringan/storage (`fetch`, `XMLHttpRequest`, cookie/storage)
- pola DOM sink/source berisiko (sebagai sinyal)

> Catatan: hasil MVP ini adalah analisis statis berbasis aturan (bukan bukti eksekusi). Mode ML/LLM/HYBRID direncanakan pada tahap berikutnya.

---

## 8. Endpoint API Terkait (Referensi)

| Method | Endpoint | Fungsi | Auth Token |
|---|---|---|---|
| GET | `/api/v1/health` | Cek status service & koneksi DB | Tidak |
| POST | `/api/v1/scans/malicious-js` | Analisis kode JavaScript | Ya* |
| GET | `/api/v1/scans` | Daftar riwayat scan | Ya* |
| GET | `/api/v1/scans/stats` | Statistik ringkas scan | Ya* |
| GET | `/api/v1/scans/{id}` | Detail satu scan | Ya* |
| DELETE | `/api/v1/scans/{id}` | Hapus satu scan | Ya* |
| POST | `/api/v1/scans/cleanup` | Hapus scan lama (retensi) | Ya* |
| GET | `/docs` | Swagger UI | Tidak |

\*Wajib jika `THREATGUARD_LOCAL_TOKEN` di `.env` diisi. Kirim token via header `X-ThreatGuard-Token: <token>` (atau `Authorization: Bearer <token>`).

---

## 9. Menjalankan Test

```powershell
cd D:\data\reyhan\javascript-threatguard\backend
.\.venv\Scripts\python.exe -m pytest -q
```

---

## 10. Catatan & Batasan MVP

- Analisis saat ini **RULE-ONLY** untuk **Malicious JavaScript** (DOM XSS belum menjadi alur penuh di UI ini).
- Analisis bersifat **statis** (tidak menjalankan kode). Ini aman, tetapi bisa ada *false positive/false negative*.
- Skrip/indikator tertentu bisa tidak terlihat penuh tergantung konteks (keterbatasan visibilitas/obfuscation).
- `STORE_RAW_SNIPPETS=false` secara default untuk meminimalkan risiko penyimpanan data sensitif.
- Retensi default 30 hari (`DATA_RETENTION_DAYS=30`) dan bisa dibersihkan manual via tombol **Cleanup Retensi**.
- `.env` berisi rahasia lokal (token/password DB) dan **tidak boleh** di-commit.
