import tkinter as tk
from tkinter import messagebox, simpledialog
import winreg
import json
import os
import hashlib
import ctypes
import getpass
import secrets

APP_NAME = "Proteksi Warnet - Client v3"
APP_TITLE = "PROTEKSI WARNET - AKUN CLIENT v3"

# ======================================================
# V3 - PERBAIKAN:
# 1. Password pakai PBKDF2 + Salt (bukan SHA256 polos)
# 2. Config disimpan di %ProgramData% (bukan di samping .exe)
#    -> Client (Standard User) tidak bisa baca / hapus / reset
# 3. DisableCMD = 2 (blokir CMD + file .bat/.cmd)
# 4. Backup & Restore DisallowRun yang benar
# 5. Cek akun: cegah lock akun Administrator / Admin
# 6. Hapus flag DisallowRun saat unlock
# ======================================================

# --- CONFIG: Disimpan di ProgramData, bukan di samping exe ---
# %ProgramData% default: C:\ProgramData
# Standard User hanya bisa baca, tidak bisa tulis/hapus di sini
# kalau folder dibuat oleh Admin.
PROGRAM_DATA = os.environ.get("ProgramData", r"C:\ProgramData")
CONFIG_DIR = os.path.join(PROGRAM_DATA, "ProteksiWarnet")
CONFIG_FILE = os.path.join(CONFIG_DIR, "admin_config.json")
BACKUP_FILE = os.path.join(CONFIG_DIR, "backup_policy.json")

# Password default HANYA dipakai kalau config belum ada.
# GANTI DI SINI sebelum build pertama, lalu langsung Ganti Password
# lewat tombol di aplikasi setelah build.
DEFAULT_PASSWORD = "warnet123"

# PBKDF2 setting: 600.000 iterasi = lambat di brute-force, cepat untuk login
PBKDF2_ITERATIONS = 600_000

# Akun yang DILARANG di-lock (jangan sampai lock akun Admin sendiri)
PROTECTED_USERS = {"administrator", "admin", "administrador", "system"}

# ======================================================
# PASSWORD - PBKDF2 + SALT
# ======================================================
def hash_password_new(pw: str):
    salt = secrets.token_hex(16)  # 16 byte salt acak
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), PBKDF2_ITERATIONS)
    return {"salt": salt, "hash": dk.hex(), "iterations": PBKDF2_ITERATIONS}

def verify_password(pw: str, data: dict):
    try:
        dk = hashlib.pbkdf2_hmac(
            "sha256", pw.encode(),
            data["salt"].encode(),
            data.get("iterations", PBKDF2_ITERATIONS)
        )
        return secrets.compare_digest(dk.hex(), data["hash"])
    except Exception:
        return False

def ensure_config_dir():
    try:
        os.makedirs(CONFIG_DIR, exist_ok=True)
        return True
    except Exception as e:
        print(f"Gagal buat folder config: {e}")
        return False

def get_admin_data():
    # 1. Kalau sudah ada config di ProgramData, pakai itu
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r") as f:
                data = json.load(f)
                # Format baru v3: ada salt + hash
                if "salt" in data and "hash" in data:
                    return data
                # Format lama v2 (SHA256 polos) -> migrasi otomatis ke PBKDF2
                # Caranya: anggap tidak ada, paksa buat baru dari default
                # Supaya tidak bisa dipakai lagi hash lama
                pass
        except Exception:
            pass
    # 2. Belum ada config -> buat dari DEFAULT_PASSWORD (hanya sekali)
    # Ini hanya terjadi saat pertama kali dijalankan sebagai Admin
    data = hash_password_new(DEFAULT_PASSWORD)
    if ensure_config_dir():
        try:
            with open(CONFIG_FILE, "w") as f:
                json.dump(data, f)
        except Exception as e:
            print(f"Gagal simpan config awal: {e}")
    return data

def cek_password():
    pw = simpledialog.askstring("Password Admin", "Masukkan Password Admin:", show="*")
    if pw is None:
        return False
    data = get_admin_data()
    if verify_password(pw, data):
        return True
    messagebox.showerror("Salah", "Password Admin salah!")
    return False

def ganti_password():
    if not cek_password():
        return
    baru1 = simpledialog.askstring("Ganti Password", "Password Baru (min 8 karakter):", show="*")
    if not baru1:
        return
    if len(baru1) < 8:
        messagebox.showerror("Gagal", "Password minimal 8 karakter!")
        return
    baru2 = simpledialog.askstring("Ganti Password", "Ulangi Password Baru:", show="*")
    if baru1 != baru2:
        messagebox.showerror("Gagal", "Password baru tidak sama!")
        return
    data = hash_password_new(baru1)
    if not ensure_config_dir():
        messagebox.showerror("Gagal", "Tidak bisa simpan config.\nJalankan sebagai Administrator!")
        return
    try:
        with open(CONFIG_FILE, "w") as f:
            json.dump(data, f)
        messagebox.showinfo("Sukses", "Password Admin berhasil diganti!\nTersimpan aman di %ProgramData%\\ProteksiWarnet")
    except Exception as e:
        messagebox.showerror("Gagal", f"Gagal simpan password: {e}")

# ======================================================
# DAFTAR POLICY - HKCU = Hanya akun yang login
# ======================================================
POLICIES = [
    # 1. Matikan Control Panel & Settings
    (r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoControlPanel", 1),
    # 2. Matikan Registry Editor
    (r"Software\Microsoft\Windows\CurrentVersion\Policies\System", "DisableRegistryTools", 1),
    # 3. Matikan CMD + file .bat/.cmd (V3: 2, bukan 1)
    (r"Software\Microsoft\Windows\CurrentVersion\Policies\System", "DisableCMD", 2),
    # 4. Matikan Shutdown / Restart / Sleep dari Start Menu
    (r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoClose", 1),
    # 5. Matikan Taskbar Settings
    (r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoSetTaskbar", 1),
    # 6. Matikan Task Manager
    (r"Software\Microsoft\Windows\CurrentVersion\Policies\System", "DisableTaskMgr", 1),
    # 7. Aktifkan DisallowRun
    (r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "DisallowRun", 1),
]

BLOCKED_APPS = [
    "powershell.exe",
    "powershell_ise.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "wt.exe",           # V3: Windows Terminal
    "cmd.exe",          # V3: double block
    "regedit.exe",      # V3: double block
    "regedt32.exe",
    "taskmgr.exe",      # V3: double block
    "mmc.exe",          # V3: blokir Microsoft Management Console (gpedit, dll)
]

DISALLOW_PATH = r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\DisallowRun"

# ======================================================
# HELPER REGISTRY
# ======================================================
def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except Exception:
        return False

def get_current_user():
    try:
        return getpass.getuser()
    except Exception:
        return "Client"

def is_protected_account():
    """Cegah lock akun Admin sendiri."""
    user = get_current_user().lower()
    return user in PROTECTED_USERS

def set_reg(path, name, value, reg_type=winreg.REG_DWORD):
    try:
        key = winreg.CreateKey(winreg.HKEY_CURRENT_USER, path)
        winreg.SetValueEx(key, name, 0, reg_type, value)
        winreg.CloseKey(key)
        return True
    except Exception as e:
        print(f"Gagal {path} {name}: {e}")
        return False

def delete_reg(path, name):
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_SET_VALUE)
        winreg.DeleteValue(key, name)
        winreg.CloseKey(key)
        return True
    except Exception:
        return False

def read_reg(path, name):
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_READ)
        val, _ = winreg.QueryValueEx(key, name)
        winreg.CloseKey(key)
        return val
    except Exception:
        return None

def read_all_disallow():
    """Baca semua isi DisallowRun lama untuk di-backup."""
    result = {}
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, DISALLOW_PATH, 0, winreg.KEY_READ)
        i = 0
        while True:
            try:
                name, val, _ = winreg.EnumValue(key, i)
                result[name] = val
                i += 1
            except OSError:
                break
        winreg.CloseKey(key)
    except Exception:
        pass
    return result

def terapkan():
    if is_protected_account():
        messagebox.showerror(
            "DITOLAK!",
            f"Kamu login sebagai '{get_current_user()}'.\n\n"
            "Ini akun Admin / Protected.\n"
            "JANGAN jalankan proteksi di akun ini!\n\n"
            "Cara benar:\n"
            "1. Logout, login ke akun CLIENT\n"
            "2. Klik kanan .exe > Run as administrator\n"
            "3. Masukkan password Admin\n"
            "4. Baru klik TERAPKAN"
        )
        return

    if not cek_password():
        return

    user = get_current_user()
    if not messagebox.askyesno(
        "Konfirmasi - CEK AKUN!",
        f"Kamu akan mengunci akun:\n\n>>> {user} <<<\n\n"
        "Pastikan ini AKUN CLIENT, bukan akun Admin!\n\n"
        "- Control Panel: MATI\n"
        "- Registry Editor: MATI\n"
        "- CMD + .bat: MATI\n"
        "- PowerShell + Terminal: MATI\n"
        "- Task Manager: MATI\n"
        "- Shutdown dari Start Menu: MATI\n\n"
        "Perlu Logoff / Restart agar penuh.\nLanjutkan?"
    ):
        return

    # --- BACKUP (V3: termasuk DisallowRun lama) ---
    backup = {"policies": {}, "disallow_old": {}}
    for path, name, _ in POLICIES:
        old = read_reg(path, name)
        backup["policies"][f"{path}|{name}"] = old

    # Backup DisallowRun lama (kalau sebelumnya sudah ada)
    backup["disallow_old"] = read_all_disallow()

    if ensure_config_dir():
        try:
            with open(BACKUP_FILE, "w") as f:
                json.dump(backup, f, indent=2)
        except Exception as e:
            print(f"Gagal backup: {e}")

    # --- TERAPKAN POLICY ---
    sukses = 0
    for path, name, value in POLICIES:
        if set_reg(path, name, value):
            sukses += 1

    # --- BLOKIR APPS ---
    # Hapus dulu isi lama 1-30 biar bersih, lalu tulis baru
    for i in range(1, 31):
        delete_reg(DISALLOW_PATH, str(i))
    for i, app in enumerate(BLOCKED_APPS, start=1):
        set_reg(DISALLOW_PATH, str(i), app, winreg.REG_SZ)

    messagebox.showinfo(
        "Sukses",
        f"Proteksi diterapkan untuk akun: {user}\n"
        f"{sukses}/{len(POLICIES)} policy + {len(BLOCKED_APPS)} aplikasi diblokir.\n\n"
        "Silakan Logoff / Restart PC Client."
    )
    update_status()

def kembalikan():
    if not cek_password():
        return
    if not messagebox.askyesno(
        "Konfirmasi",
        f"Kembalikan semua policy untuk akun:\n>>> {get_current_user()} <<<\nAkun ini akan normal lagi."
    ):
        return

    # 1. Hapus semua policy
    for path, name, _ in POLICIES:
        delete_reg(path, name)

    # 2. Hapus daftar DisallowRun 1-30
    for i in range(1, 31):
        delete_reg(DISALLOW_PATH, str(i))

    # 3. (V3 FIX) Hapus juga flag DisallowRun-nya, jangan sisakan =1
    # Flag ini sudah dihapus di loop POLICIES di atas, tapi pastikan lagi:
    delete_reg(r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "DisallowRun")

    # 4. Restore backup kalau ada
    if os.path.exists(BACKUP_FILE):
        try:
            with open(BACKUP_FILE) as f:
                backup = json.load(f)
            # Format baru v3
            if isinstance(backup, dict) and "policies" in backup:
                for k, v in backup["policies"].items():
                    if v is not None:
                        path, name = k.split("|")
                        set_reg(path, name, int(v))
                # Restore DisallowRun lama
                old_disallow = backup.get("disallow_old", {})
                if old_disallow:
                    # Kalau dulu ada DisallowRun, aktifkan lagi
                    set_reg(r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "DisallowRun", 1)
                    for k, v in old_disallow.items():
                        set_reg(DISALLOW_PATH, str(k), str(v), winreg.REG_SZ)
            # Format lama v2 (fallback)
            elif isinstance(backup, dict):
                for k, v in backup.items():
                    if v is not None and "|" in k:
                        path, name = k.split("|")
                        set_reg(path, name, int(v))
        except Exception as e:
            print(f"Gagal restore backup: {e}")

    messagebox.showinfo("Sukses", "Semua proteksi dihapus.\nSilakan Logoff / Restart agar normal.")
    update_status()

def update_status():
    aktif = 0
    for path, name, _ in POLICIES:
        if read_reg(path, name) == 1 or (name == "DisableCMD" and read_reg(path, name) == 2):
            aktif += 1
    user = get_current_user()
    status_label.config(text=f"Status: {aktif}/{len(POLICIES)} policy AKTIF\nAkun: {user} | Config: {CONFIG_DIR}")
    status_label.config(fg="red" if aktif > 0 else "green")

    # Warning kalau akun protected
    if is_protected_account():
        warn_label.config(
            text=f"⚠ KAMU LOGIN SEBAGAI '{user}' - AKUN INI DILINDUNGI!\nJangan klik TERAPKAN di sini. Login ke akun CLIENT dulu.",
            fg="red"
        )
    else:
        warn_label.config(text="", fg="red")

# --- UI ---
root = tk.Tk()
root.title(APP_NAME)
root.geometry("580x540")
root.resizable(False, False)

tk.Label(root, text=APP_TITLE, font=("Segoe UI", 13, "bold")).pack(pady=10)
tk.Label(root, text="Jalankan DI AKUN CLIENT.\nLogin akun Client > Klik kanan .exe > Run as administrator.", font=("Segoe UI", 10), fg="gray").pack()

warn_label = tk.Label(root, text="", font=("Segoe UI", 9, "bold"), fg="red", wraplength=520, justify="center")
warn_label.pack(pady=4)

status_label = tk.Label(root, text="Memeriksa...", font=("Segoe UI", 10, "bold"))
status_label.pack(pady=8)

frame = tk.Frame(root)
frame.pack(pady=5)
tk.Button(frame, text="✅ TERAPKAN PROTEKSI", font=("Segoe UI", 12, "bold"), bg="#16a34a", fg="white", width=34, height=2, command=terapkan).pack(pady=5)
tk.Button(frame, text="↩ KEMBALIKAN / BUKA KUNCI", font=("Segoe UI", 12, "bold"), bg="#dc2626", fg="white", width=34, height=2, command=kembalikan).pack(pady=5)
tk.Button(frame, text="🔑 GANTI PASSWORD ADMIN", font=("Segoe UI", 10), bg="#eab308", fg="black", width=34, height=1, command=ganti_password).pack(pady=8)

tk.Label(
    root,
    text="Yang dimatikan di akun Client:\n• Control Panel & Settings  • Registry Editor\n• CMD & file .bat/.cmd  • PowerShell & Windows Terminal\n• Task Manager & MMC  • Shutdown/Restart dari Start Menu\n\nV3: Password pakai PBKDF2 + Salt, config di %ProgramData%\nClient tidak bisa reset password dengan hapus file.",
    font=("Segoe UI", 9), justify="left"
).pack(pady=10)

if not is_admin():
    tk.Label(root, text="⚠ Jalankan sebagai Administrator (Klik kanan > Run as administrator)", fg="orange", font=("Segoe UI", 9, "bold")).pack()

# Buat config awal kalau belum ada (biar langsung ada file di ProgramData)
get_admin_data()
update_status()
root.mainloop()
