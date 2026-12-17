# Proteksi Warnet - Client v3

Tool untuk mengunci akun Client warnet via Registry (HKCU).
Jalankan **DI AKUN CLIENT** dengan **Run as administrator**.

## 🚀 Build Otomatis di GitHub (Tanpa Install Python di PC)

Repo ini sudah ada GitHub Actions. Tinggal push, `.exe` jadi sendiri.

### Cara 1: Build tiap push ke `main`
1. Push kode ini ke repo GitHub kamu
2. Buka tab **Actions** > **Build Proteksi Warnet v3**
3. Tunggu sampai hijau ✅
4. Download `.exe` di bagian **Artifacts** bawah halaman Actions

### Cara 2: Build + Release (Recommended)
Buat tag versi, otomatis jadi Release + file `.exe` bisa di-download publik:

```bash
git tag v3.0.0
git push origin v3.0.0
```

Lalu buka tab **Releases** di GitHub, `.exe` sudah ada di sana.

### Cara 3: Build manual dari tab Actions
1. Buka **Actions** > **Build Proteksi Warnet v3** > **Run workflow**
2. Isi `app_version` misal `v3.0.1`
3. Run, tunggu, download di Artifacts.

## 📁 Struktur Repo

```
.
├── .github/workflows/build.yml   # Workflow build otomatis
├── proteksi_warnet_v3.py         # Source code utama
├── requirements.txt              # pyinstaller
├── assets/
│   └── icon.ico                  # Icon .exe (opsional, ganti dengan icon kamu)
└── README.md
```

## 🔐 Sebelum Build - WAJIB GANTI PASSWORD

Buka `proteksi_warnet_v3.py`, ganti baris ini:

```python
DEFAULT_PASSWORD = "warnet123"
```

Ganti jadi password kuat kamu, contoh `Warnet-Jakarta-2026!`.
Setelah `.exe` pertama jalan di client, langsung klik **GANTI PASSWORD ADMIN** di dalam aplikasi.

## 🖥️ Cara Pakai di PC Client

1. Copy `.exe` ke PC Client
2. **Logout** dari akun Admin, **Login** ke akun **CLIENT**
3. Klik kanan `.exe` > **Run as administrator**
4. Masukkan password Admin
5. Klik **TERAPKAN PROTEKSI**
6. Logoff / Restart

Untuk buka kunci: jalankan lagi dengan cara yang sama > **KEMBALIKAN / BUKA KUNCI**.

## 🛠️ Build Lokal (Kalau mau build di PC sendiri)

```bash
pip install -r requirements.txt
pyinstaller --noconfirm --onefile --windowed --clean --name "ProteksiWarnet-v3" proteksi_warnet_v3.py
```

Hasilnya ada di folder `dist/`.

## ⚠️ Catatan Penting

- Akun Client harus **Standard User**, bukan Administrator.
- Jangan jalankan di akun Admin, v3 akan menolak otomatis.
- `DisallowRun` bisa diakali rename file. Untuk blokir 100% pakai AppLocker / SRP.
- File config tersimpan di `%ProgramData%\ProteksiWarnet\` (hanya bisa ditulis Admin).
```

## Yang dimatikan
- Control Panel & Settings
- Registry Editor
- CMD + file .bat/.cmd
- PowerShell + Windows Terminal
- Task Manager + MMC
- Shutdown/Restart dari Start Menu
