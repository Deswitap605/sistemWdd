# WDD.Story — Sistem Booking Event Wedding Content Creator

Aplikasi web berbasis **Python/Flask** dan **SQLite** yang dikemas menggunakan **Docker** dan telah melalui proses *security hardening* dasar (Authentication, RBAC, Least Privilege, Secret Management, CSRF Protection, Security Headers, Non-root Container, dan Audit Logging).

---

## Fitur Utama

- **Dashboard Ringkasan** — statistik total booking, status (`Pending`, `Confirmed`, `Completed`, `Cancelled`), jumlah paket, dan jadwal event terdekat.
- **Manajemen Booking Event (CRUD)** — tambah, lihat, cari/filter, ubah status/detail, dan hapus reservasi pasangan wedding.
- **Manajemen Paket Konten (CRUD)** — kelola paket Wedding Content Creator (`Intimate Akad`, `Silver Story`, `Gold Reel`, `Platinum Full Day`).
- **Role-Based Access Control (RBAC)**
  - `ADMIN`: akses penuh (CRUD Booking & Paket, Panel Admin, Manajemen User, Security Audit Logs).
  - `USER`: dapat melihat Dashboard, Booking (nomor kontak klien lain disamarkan), dan mengajukan booking baru dari **Paket Konten** (status otomatis `Pending`); akses ke `/admin`, edit, dan hapus ditolak dengan `HTTP 403 ACCESS DENIED`.
- **Panel Admin & Audit Log** — memantau status konfigurasi keamanan runtime, mengelola akun pengguna, dan meninjau log aktivitas keamanan (`SUCCESS`, `FAILED`, `DENIED`).

---

## Struktur Proyek

```text
projekcloudcomp/
├── app.py                              # Aplikasi Flask, RBAC, CSRF, Audit Log, SQLite
├── requirements.txt                    # Dependensi Python (Flask, Werkzeug, Gunicorn)
├── Dockerfile                          # Hardened Dockerfile (python:3.12-slim + non-root user)
├── docker-compose.yml                  # Opsional: jalankan dengan volume & env_file
├── .dockerignore                       # Mengecualikan .env, DB, git, docs dari image
├── .gitignore                          # Mengecualikan secret & DB dari Git repository
├── .env.example                        # Template environment variables (tanpa secret asli)
├── static/
│   ├── style.css                       # Styling editorial bertema wedding (offline-ready)
│   └── app.js                          # Konfirmasi aksi hapus (patuh CSP)
├── templates/
│   ├── base.html
│   ├── login.html
│   ├── dashboard.html
│   ├── bookings.html
│   ├── booking_form.html
│   ├── packages.html
│   ├── package_form.html
│   ├── admin.html
│   └── error.html
├── tests/
│   └── test_security.py                # Pengujian otomatis Test 1–5 + CSRF + Healthcheck
└── docs/
    └── panduan_laporan_dan_analisis.md # Security Audit Matrix, Zero Trust, Jawaban Analisis & Checklist Screenshot
```

---

## Persiapan Environment Variable (Secret Management)

Aplikasi **tidak menyimpan password atau `SECRET_KEY` secara hard-coded** di source code. Buat file `.env` dari template:

```powershell
Copy-Item .env.example .env
```

Lalu edit `.env` dan isi nilai Anda sendiri (jangan pernah commit `.env` ke GitHub):

```env
SECRET_KEY=isi_dengan_string_acak_panjang_minimal_32_karakter
ADMIN_USERNAME=admin
ADMIN_PASSWORD=PasswordKuatAdmin123!
USER_USERNAME=viewer
USER_PASSWORD=PasswordKuatViewer123!
DATA_DIR=/app/data
COOKIE_SECURE=false
PORT=5000
```

> Untuk membuat `SECRET_KEY` acak di Docker/Python:
> `docker run --rm python:3.12-slim python -c "import secrets; print(secrets.token_hex(32))"`

---

## Menjalankan dengan Docker

### 1. Build Docker Image
```powershell
docker build -t wddstory-booking .
```

### 2. Cek Hasil Build
```powershell
docker images wddstory-booking
```

### 3. Jalankan Container
```powershell
docker run -d --name wddstory-app -p 5000:5000 --env-file .env -v wddstory_data:/app/data wddstory-booking
```

### 4. Verifikasi Container Berjalan
```powershell
docker ps
```

Buka browser di: `http://localhost:5000`

### Alternatif: Docker Compose
```powershell
docker compose up -d --build
```

---

## Pengujian Keamanan (Test 1–5)

### Pengujian Manual
1. **Test 1 — Login Berhasil**: buka `http://localhost:5000`, login menggunakan akun `ADMIN_USERNAME` dan `ADMIN_PASSWORD` dari `.env` → masuk ke Dashboard.
2. **Test 2 — Password Salah**: masukkan username benar + password salah → ditolak dengan pesan `Username atau password salah.` (HTTP 401) dan tercatat di audit log sebagai `FAILED`.
3. **Test 3 — RBAC (`USER → /admin`)**: login sebagai akun `USER_USERNAME`, lalu akses `http://localhost:5000/admin` → tampil halaman **403 ACCESS DENIED** dan tercatat di audit log sebagai `DENIED`.
4. **Test 4 — Secret Check**: jalankan pencarian di `app.py` untuk membuktikan tidak ada password hard-coded:
   ```powershell
   Select-String -Path app.py -Pattern 'admin123|password\s*=\s*"'
   ```
5. **Test 5 — Non-root Container**: buktikan aplikasi di dalam container berjalan sebagai `appuser` (bukan `root`):
   ```powershell
   docker exec wddstory-app whoami
   docker exec wddstory-app id
   ```
   Output yang diharapkan: `appuser` (`uid=10001(appuser) gid=10001(appgroup)`).

### Pengujian Otomatis (via Container)
```powershell
docker run --rm -v "${PWD}:/work" -w /work python:3.12-slim sh -c "pip install -q -r requirements.txt && python -m unittest discover -s tests -v"
```

### Vulnerability Scanning (Opsional, jika Docker Scout tersedia)
```powershell
docker scout quickview wddstory-booking:latest
```

---

## Dokumentasi Tugas

Lihat [docs/panduan_laporan_dan_analisis.md](docs/panduan_laporan_dan_analisis.md) untuk:
- Daftar temuan *Security Assessment* & **Security Audit Matrix**
- **Zero Trust Mini Analysis** (5 pilar + diagram alur)
- Jawaban **10 Pertanyaan Analisis** (Bagian O)
- Kerangka **Laporan PDF 10–15 halaman** (BAB 1–7)
- Checklist **14 Screenshot Wajib** (Bagian L)
