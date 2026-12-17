import tkinter as tk
from tkinter import messagebox, simpledialog
import winreg
import json
import os
import hashlib
import ctypes
import getpass
import secrets
from ctypes import wintypes

APP_NAME = "Proteksi Warnet - Client v3.1"
APP_TITLE = "PROTEKSI WARNET - AKUN CLIENT v3.1"

# ======================================================
# V3.1 - FIX BUG DITOLAK SEBAGAI 'Administrator'
# Penyebab v3: getpass.getuser() saat Run as Administrator
# mengembalikan nama akun ADMIN, bukan akun CLIENT yang login.
# Fix: pakai WTSQuerySessionInformation -> user konsol / layar
# ======================================================

PROGRAM_DATA = os.environ.get("ProgramData", r"C:\ProgramData")
CONFIG_DIR = os.path.join(PROGRAM_DATA, "ProteksiWarnet")
CONFIG_FILE = os.path.join(CONFIG_DIR, "admin_config.json")
BACKUP_FILE = os.path.join(CONFIG_DIR, "backup_policy.json")

DEFAULT_PASSWORD = "warnet123"
PBKDF2_ITERATIONS = 600_000
PROTECTED_USERS = {"administrator", "admin", "administrador", "system"}

# ======================================================
# FIX UTAMA: AMBIL USER KONSOL, BUKAN USER PROSES
# ======================================================
def get_console_user():
    """User yang lagi login di layar (session konsol)."""
    try:
        WTS_CURRENT_SESSION = 0xFFFFFFFF
        WTSUserName = 5
        buffer = ctypes.c_void_p()
        bytes_returned = wintypes.DWORD()
        res = ctypes.windll.wtsapi32.WTSQuerySessionInformationW(
            0, WTS_CURRENT_SESSION, WTSUserName,
            ctypes.byref(buffer), ctypes.byref(bytes_returned)
        )
        if res and buffer.value:
            username = ctypes.wstring_at(buffer.value)
            ctypes.windll.wtsapi32.WTSFreeMemory(buffer)
            if username:
                return username
    except Exception as e:
        print(f"Gagal get_console_user: {e}")
    # Fallback 1: USERNAME dari environment (user yang login)
    try:
        u = os.environ.get("USERNAME")
        if u:
            return u
    except Exception:
        pass
    # Fallback 2: getpass
    try:
        return getpass.getuser()
    except Exception:
        return "Client"

def get_current_user():
    return get_console_user()

def get_process_user():
    """User yang menjalankan proses ini (bisa beda karena Run as Admin). Untuk debug saja."""
    try:
        return getpass.getuser()
    except Exception:
        return "?"

# ======================================================
# PASSWORD - PBKDF2 + SALT
# ======================================================
def hash_password_new(pw: str):
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), PBKDF2_ITERATIONS)
    return {"salt": salt, "hash": dk.hex(), "iterations": PBKDF2_ITERATIONS}

def verify_password(pw: str, data: dict):
    try:
        dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), data["salt"].encode(), data.get("iterations", PBKDF2_ITERATIONS))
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
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r") as f:
                data = json.load(f)
                if "salt" in data and "hash" in data:
                    return data
        except Exception:
            pass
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
# POLICY
# ======================================================
POLICIES = [
    (r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoControlPanel", 1),
    (r"Software\Microsoft\Windows\CurrentVersion\Policies\System", "DisableRegistryTools", 1),
    (r"Software\Microsoft\Windows\CurrentVersion\Policies\System", "DisableCMD", 2),
    (r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoClose", 1),
    (r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoSetTaskbar", 1),
    (r"Software\Microsoft\Windows\CurrentVersion\Policies\System", "DisableTaskMgr", 1),
    (r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "DisallowRun", 1),
]

BLOCKED_APPS = [
    "powershell.exe", "powershell_ise.exe", "pwsh.exe",
    "wscript.exe", "cscript.exe", "mshta.exe",
    "wt.exe", "cmd.exe", "regedit.exe", "regedt32.exe",
    "taskmgr.exe", "mmc.exe",
]
DISALLOW_PATH = r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\DisallowRun"

def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except Exception:
        return False

def is_protected_account():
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
    # V3.1 FIX: JANGAN LANGSUNG TOLAK. Tanya 2x saja kalau terdeteksi Admin.
    # Karena Run as Administrator memang bikin proses jalan sebagai Admin,
    # tapi yang dikunci adalah HKCU akun yang login di layar (console user).
    if is_protected_account():
        if not messagebox.askyesno(
            "PERINGATAN - TERDETEKSI AKUN ADMIN?",
            f"Akun yang login di layar terdeteksi sebagai:\n>>> {get_current_user()} <<<\n\n"
            "Ini kelihatan seperti akun Admin.\n"
            "Kalau kamu SALAH AKUN, klik NO dan login ke akun CLIENT dulu.\n\n"
            "Yakin tetap lanjut kunci akun ini?"
        ):
            return
        if not messagebox.askyesno("KONFIRMASI TERAKHIR", "Yakin 100%? Akun ini akan ikut terkunci!"):
            return

    if not cek_password():
        return

    user = get_current_user()
    if not messagebox.askyesno(
        "Konfirmasi - CEK AKUN!",
        f"Kamu akan mengunci akun:\n\n>>> {user} <<<\n"
        f"(Proses jalan sebagai: {get_process_user()})\n\n"
        "Pastikan ini AKUN CLIENT, bukan akun Admin!\n\n"
        "- Control Panel: MATI\n- Registry Editor: MATI\n- CMD + .bat: MATI\n"
        "- PowerShell + Terminal: MATI\n- Task Manager: MATI\n"
        "- Shutdown dari Start Menu: MATI\n\n"
        "Perlu Logoff / Restart agar penuh.\nLanjutkan?"
    ):
        return

    backup = {"policies": {}, "disallow_old": {}}
    for path, name, _ in POLICIES:
        backup["policies"][f"{path}|{name}"] = read_reg(path, name)
    backup["disallow_old"] = read_all_disallow()
    if ensure_config_dir():
        try:
            with open(BACKUP_FILE, "w") as f:
                json.dump(backup, f, indent=2)
        except Exception as e:
            print(f"Gagal backup: {e}")

    sukses = 0
    for path, name, value in POLICIES:
        if set_reg(path, name, value):
            sukses += 1
    for i in range(1, 31):
        delete_reg(DISALLOW_PATH, str(i))
    for i, app in enumerate(BLOCKED_APPS, start=1):
        set_reg(DISALLOW_PATH, str(i), app, winreg.REG_SZ)

    messagebox.showinfo("Sukses", f"Proteksi diterapkan untuk akun: {user}\n{sukses}/{len(POLICIES)} policy + {len(BLOCKED_APPS)} aplikasi diblokir.\n\nSilakan Logoff / Restart PC Client.")
    update_status()

def kembalikan():
    if not cek_password():
        return
    if not messagebox.askyesno("Konfirmasi", f"Kembalikan semua policy untuk akun:\n>>> {get_current_user()} <<<\nAkun ini akan normal lagi."):
        return
    for path, name, _ in POLICIES:
        delete_reg(path, name)
    for i in range(1, 31):
        delete_reg(DISALLOW_PATH, str(i))
    delete_reg(r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "DisallowRun")
    if os.path.exists(BACKUP_FILE):
        try:
            with open(BACKUP_FILE) as f:
                backup = json.load(f)
            if isinstance(backup, dict) and "policies" in backup:
                for k, v in backup["policies"].items():
                    if v is not None:
                        path, name = k.split("|")
                        set_reg(path, name, int(v))
                old_disallow = backup.get("disallow_old", {})
                if old_disallow:
                    set_reg(r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "DisallowRun", 1)
                    for k, v in old_disallow.items():
                        set_reg(DISALLOW_PATH, str(k), str(v), winreg.REG_SZ)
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
    status_label.config(text=f"Status: {aktif}/{len(POLICIES)} policy AKTIF\nAkun layar: {user} | Proses: {get_process_user()}")
    status_label.config(fg="red" if aktif > 0 else "green")
    if is_protected_account():
        warn_label.config(text=f"⚠ Akun layar terdeteksi '{user}'. Pastikan ini memang akun yang mau dikunci!", fg="red")
    else:
        warn_label.config(text="", fg="red")

# --- UI ---
root = tk.Tk()
root.title(APP_NAME)
root.geometry("580x540")
root.resizable(False, False)
tk.Label(root, text=APP_TITLE, font=("Segoe UI", 13, "bold")).pack(pady=10)
tk.Label(root, text="Login AKUN CLIENT > Klik kanan .exe > Run as administrator.", font=("Segoe UI", 10), fg="gray").pack()
warn_label = tk.Label(root, text="", font=("Segoe UI", 9, "bold"), fg="red", wraplength=520, justify="center")
warn_label.pack(pady=4)
status_label = tk.Label(root, text="Memeriksa...", font=("Segoe UI", 10, "bold"))
status_label.pack(pady=8)
frame = tk.Frame(root)
frame.pack(pady=5)
tk.Button(frame, text="✅ TERAPKAN PROTEKSI", font=("Segoe UI", 12, "bold"), bg="#16a34a", fg="white", width=34, height=2, command=terapkan).pack(pady=5)
tk.Button(frame, text="↩ KEMBALIKAN / BUKA KUNCI", font=("Segoe UI", 12, "bold"), bg="#dc2626", fg="white", width=34, height=2, command=kembalikan).pack(pady=5)
tk.Button(frame, text="🔑 GANTI PASSWORD ADMIN", font=("Segoe UI", 10), bg="#eab308", fg="black", width=34, height=1, command=ganti_password).pack(pady=8)
tk.Label(root, text="Yang dimatikan di akun Client:\n• Control Panel & Settings  • Registry Editor\n• CMD & file .bat/.cmd  • PowerShell & Windows Terminal\n• Task Manager & MMC  • Shutdown/Restart dari Start Menu\n\nV3.1: Fix deteksi akun pakai WTS (user layar), bukan user proses.", font=("Segoe UI", 9), justify="left").pack(pady=10)
if not is_admin():
    tk.Label(root, text="⚠ Jalankan sebagai Administrator (Klik kanan > Run as administrator)", fg="orange", font=("Segoe UI", 9, "bold")).pack()
get_admin_data()
update_status()
root.mainloop()
