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

APP_NAME = "Proteksi Warnet - Client v3.3"
APP_TITLE = "PROTEKSI WARNET - AKUN CLIENT v3.3"

# ======================================================
# V3.2 - FIX AKAR MASALAH
# Bug v3 / v3.1: Run as Administrator -> HKCU = HKCU Admin
# -> yang ke-lock akun Admin, Client lolos.
# Fix v3.2: Tulis ke HKEY_USERS\<SID Client>, bukan HKCU
# ======================================================

PROGRAM_DATA = os.environ.get("ProgramData", r"C:\ProgramData")
CONFIG_DIR = os.path.join(PROGRAM_DATA, "ProteksiWarnet")
CONFIG_FILE = os.path.join(CONFIG_DIR, "admin_config.json")
BACKUP_FILE = os.path.join(CONFIG_DIR, "backup_policy.json")  # legacy, untuk kompatibilitas v3.2

def get_backup_file_for_sid(sid):
    # V3.3 FIX: backup dipisah per akun, biar unlock Admin tidak ketukar dengan backup Client
    safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in sid)
    return os.path.join(CONFIG_DIR, f"backup_policy_{safe}.json")
DEFAULT_PASSWORD = "warnet123"
PBKDF2_ITERATIONS = 600_000
PROTECTED_USERS = {"administrator", "admin", "administrador", "system"}

# ======================================================
# 1. CARI AKUN CLIENT + SID-NYA
# ======================================================
def get_console_user():
    try:
        WTS_CURRENT_SESSION = 0xFFFFFFFF
        WTSUserName = 5
        buffer = ctypes.c_void_p()
        br = wintypes.DWORD()
        res = ctypes.windll.wtsapi32.WTSQuerySessionInformationW(0, WTS_CURRENT_SESSION, WTSUserName, ctypes.byref(buffer), ctypes.byref(br))
        if res and buffer.value:
            u = ctypes.wstring_at(buffer.value)
            ctypes.windll.wtsapi32.WTSFreeMemory(buffer)
            if u:
                return u
    except Exception as e:
        print(f"get_console_user gagal: {e}")
    return os.environ.get("USERNAME") or getpass.getuser()

def get_user_sid(username):
    """Ambil SID dari username, contoh S-1-5-21-xxx-1001"""
    try:
        # LookupAccountNameW
        advapi32 = ctypes.windll.advapi32
        sid_size = wintypes.DWORD(0)
        domain_size = wintypes.DWORD(0)
        sid_type = wintypes.DWORD(0)
        # Panggil pertama untuk dapat ukuran
        advapi32.LookupAccountNameW(None, username, None, ctypes.byref(sid_size), None, ctypes.byref(domain_size), ctypes.byref(sid_type))
        sid_buf = ctypes.create_string_buffer(sid_size.value)
        domain_buf = ctypes.create_unicode_buffer(domain_size.value)
        if advapi32.LookupAccountNameW(None, username, sid_buf, ctypes.byref(sid_size), domain_buf, ctypes.byref(domain_size), ctypes.byref(sid_type)):
            # ConvertSidToStringSidW
            str_sid = ctypes.c_wchar_p()
            if ctypes.windll.advapi32.ConvertSidToStringSidW(sid_buf, ctypes.byref(str_sid)):
                result = str_sid.value
                ctypes.windll.kernel32.LocalFree(str_sid)
                return result
    except Exception as e:
        print(f"get_user_sid gagal: {e}")
    return None

def get_target_hive():
    """
    Kembalikan root registry yang HARUS ditulis.
    Kalau target = Client, kembalikan HKEY_USERS\\<SID Client>
    Kalau gagal dapat SID, fallback ke HKCU (dengan warning)
    """
    user = get_console_user()
    sid = get_user_sid(user)
    if sid:
        return (winreg.HKEY_USERS, sid, user, True)
    return (winreg.HKEY_CURRENT_USER, "", user, False)

def get_current_user():
    return get_console_user()

def get_process_user():
    try:
        return getpass.getuser()
    except Exception:
        return "?"

# ======================================================
# PASSWORD - PBKDF2 + SALT (di ProgramData)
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
    except Exception:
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
        except Exception:
            pass
    return data

def cek_password():
    pw = simpledialog.askstring("Password Admin", "Masukkan Password Admin:", show="*")
    if pw is None:
        return False
    if verify_password(pw, get_admin_data()):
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
        messagebox.showerror("Gagal", "Tidak bisa simpan config. Jalankan sebagai Administrator!")
        return
    try:
        with open(CONFIG_FILE, "w") as f:
            json.dump(data, f)
        messagebox.showinfo("Sukses", "Password Admin berhasil diganti!")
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
BLOCKED_APPS = ["powershell.exe","powershell_ise.exe","pwsh.exe","wscript.exe","cscript.exe","mshta.exe","wt.exe","cmd.exe","regedit.exe","regedt32.exe","taskmgr.exe","mmc.exe"]
DISALLOW_REL = r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\DisallowRun"

# ======================================================
# HELPER REGISTRY - PAKAI HKEY_USERS\<SID>
# ======================================================
def _full_path(rel_path, sid):
    if sid:
        return f"{sid}\\{rel_path}"
    return rel_path

def _root_for_target():
    root, sid, user, ok = get_target_hive()
    return root, sid, user, ok

def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except Exception:
        return False

def is_protected_account():
    return get_current_user().lower() in PROTECTED_USERS

def set_reg_target(rel_path, name, value, reg_type=winreg.REG_DWORD):
    root, sid, user, ok = _root_for_target()
    try:
        full = _full_path(rel_path, sid)
        key = winreg.CreateKey(root, full)
        winreg.SetValueEx(key, name, 0, reg_type, value)
        winreg.CloseKey(key)
        return True
    except Exception as e:
        print(f"Gagal set {full} {name}: {e}")
        return False

def delete_reg_target(rel_path, name):
    root, sid, user, ok = _root_for_target()
    try:
        full = _full_path(rel_path, sid)
        key = winreg.OpenKey(root, full, 0, winreg.KEY_SET_VALUE)
        winreg.DeleteValue(key, name)
        winreg.CloseKey(key)
        return True
    except Exception:
        return False

def read_reg_target(rel_path, name):
    root, sid, user, ok = _root_for_target()
    try:
        full = _full_path(rel_path, sid)
        key = winreg.OpenKey(root, full, 0, winreg.KEY_READ)
        val, _ = winreg.QueryValueEx(key, name)
        winreg.CloseKey(key)
        return val
    except Exception:
        return None

def read_all_disallow_target():
    result = {}
    root, sid, user, ok = _root_for_target()
    try:
        full = _full_path(DISALLOW_REL, sid)
        key = winreg.OpenKey(root, full, 0, winreg.KEY_READ)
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

# ======================================================
# TERAPKAN / KEMBALIKAN
# ======================================================
def terapkan():
    root, sid, target_user, sid_ok = _root_for_target()
    if not sid_ok:
        messagebox.showerror("Gagal", "Tidak bisa dapat SID akun Client.\nPastikan kamu login di akun Client, bukan Remote Desktop aneh.\n\nProgram dibatalkan demi keamanan (biar tidak salah kunci akun Admin).")
        return

    if is_protected_account():
        if not messagebox.askyesno("PERINGATAN - AKUN ADMIN?", f"Akun layar terdeteksi:\n>>> {target_user} <<<\n\nIni akun Admin. Kalau salah akun klik NO.\nYakin tetap kunci akun ini?"):
            return
        if not messagebox.askyesno("KONFIRMASI TERAKHIR", "Yakin 100%? Akun Admin akan ikut terkunci!"):
            return

    if not cek_password():
        return

    if not messagebox.askyesno("Konfirmasi - CEK AKUN!", f"Kamu akan mengunci akun:\n\n>>> {target_user} <<<\nSID: {sid}\nProses jalan sebagai: {get_process_user()}\n\nPastikan ini AKUN CLIENT!\n\n- Control Panel: MATI\n- Registry Editor: MATI\n- CMD + .bat: MATI\n- PowerShell + Terminal: MATI\n- Task Manager: MATI\n- Shutdown dari Start Menu: MATI\n\nPerlu Logoff / Restart agar penuh.\nLanjutkan?"):
        return

    backup = {"policies": {}, "disallow_old": {}, "target_user": target_user, "target_sid": sid}
    for path, name, _ in POLICIES:
        backup["policies"][f"{path}|{name}"] = read_reg_target(path, name)
    backup["disallow_old"] = read_all_disallow_target()
    # V3.3: simpan backup per-SID target, bukan 1 file barengan
    backup_file = get_backup_file_for_sid(sid)
    if ensure_config_dir():
        try:
            with open(backup_file, "w") as f:
                json.dump(backup, f, indent=2)
            # Simpan juga ke file lama biar v3.2 masih bisa baca
            with open(BACKUP_FILE, "w") as f:
                json.dump(backup, f, indent=2)
        except Exception as e:
            print(f"Gagal backup: {e}")

    sukses = 0
    for path, name, value in POLICIES:
        if set_reg_target(path, name, value):
            sukses += 1
    for i in range(1, 31):
        delete_reg_target(DISALLOW_REL, str(i))
    for i, app in enumerate(BLOCKED_APPS, start=1):
        set_reg_target(DISALLOW_REL, str(i), app, winreg.REG_SZ)

    messagebox.showinfo("Sukses", f"Proteksi diterapkan untuk akun: {target_user}\nTarget registry: HKEY_USERS\\{sid}\n{sukses}/{len(POLICIES)} policy + {len(BLOCKED_APPS)} aplikasi diblokir.\n\nWAJIB Logoff / Restart akun Client agar Task Manager dll benar-benar mati.")
    update_status()

def kembalikan():
    root, sid, target_user, sid_ok = _root_for_target()
    if not sid_ok:
        messagebox.showerror("Gagal", "Tidak bisa dapat SID akun Client. Batal demi keamanan.")
        return
    if not cek_password():
        return
    if not messagebox.askyesno("Konfirmasi", f"Kembalikan semua policy untuk akun:\n>>> {target_user} <<<\nSID: {sid}\nAkun ini akan normal lagi."):
        return
    for path, name, _ in POLICIES:
        delete_reg_target(path, name)
    for i in range(1, 31):
        delete_reg_target(DISALLOW_REL, str(i))
    delete_reg_target(r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "DisallowRun")
    # V3.3: baca backup milik SID target ini dulu
    backup_file = get_backup_file_for_sid(sid)
    _bf = backup_file if os.path.exists(backup_file) else BACKUP_FILE
    if os.path.exists(_bf):
        try:
            with open(_bf) as f:
                backup = json.load(f)
            if isinstance(backup, dict) and "policies" in backup:
                for k, v in backup["policies"].items():
                    if v is not None:
                        path, name = k.split("|")
                        set_reg_target(path, name, int(v))
                old = backup.get("disallow_old", {})
                if old:
                    set_reg_target(r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "DisallowRun", 1)
                    for k, v in old.items():
                        set_reg_target(DISALLOW_REL, str(k), str(v), winreg.REG_SZ)
        except Exception as e:
            print(f"Gagal restore: {e}")
    messagebox.showinfo("Sukses", "Semua proteksi dihapus.\nSilakan Logoff / Restart agar normal.")
    update_status()

def update_status():
    aktif = 0
    for path, name, _ in POLICIES:
        if read_reg_target(path, name) == 1 or (name == "DisableCMD" and read_reg_target(path, name) == 2):
            aktif += 1
    root, sid, target_user, sid_ok = _root_for_target()
    status_label.config(text=f"Status: {aktif}/{len(POLICIES)} policy AKTIF\nTarget: {target_user} | SID: {sid[:20]}... | Proses: {get_process_user()}")
    status_label.config(fg="red" if aktif > 0 else "green")
    if is_protected_account():
        warn_label.config(text=f"⚠ Target terdeteksi '{target_user}'. Pastikan ini akun yang mau dikunci!", fg="red")
    else:
        warn_label.config(text="", fg="red")

# --- UI ---
root = tk.Tk()
root.title(APP_NAME)
root.geometry("600x560")
root.resizable(False, False)
tk.Label(root, text=APP_TITLE, font=("Segoe UI", 13, "bold")).pack(pady=10)
tk.Label(root, text="Login AKUN CLIENT > Klik kanan .exe > Run as administrator.\nV3.2 menulis ke HKEY_USERS\\SID Client, bukan HKCU Admin.", font=("Segoe UI", 9), fg="gray").pack()
warn_label = tk.Label(root, text="", font=("Segoe UI", 9, "bold"), fg="red", wraplength=540, justify="center")
warn_label.pack(pady=4)
status_label = tk.Label(root, text="Memeriksa...", font=("Segoe UI", 10, "bold"))
status_label.pack(pady=8)
frame = tk.Frame(root)
frame.pack(pady=5)
tk.Button(frame, text="✅ TERAPKAN PROTEKSI", font=("Segoe UI", 12, "bold"), bg="#16a34a", fg="white", width=34, height=2, command=terapkan).pack(pady=5)
tk.Button(frame, text="↩ KEMBALIKAN / BUKA KUNCI", font=("Segoe UI", 12, "bold"), bg="#dc2626", fg="white", width=34, height=2, command=kembalikan).pack(pady=5)
tk.Button(frame, text="🔑 GANTI PASSWORD ADMIN", font=("Segoe UI", 10), bg="#eab308", fg="black", width=34, height=1, command=ganti_password).pack(pady=8)
tk.Label(root, text="Yang dimatikan di akun Client:\n• Control Panel & Settings  • Registry Editor\n• CMD & file .bat/.cmd  • PowerShell & Windows Terminal\n• Task Manager & MMC  • Shutdown/Restart dari Start Menu\n\nV3.2: Tulis ke HKEY_USERS\\SID Client. Akun Admin tidak ikut ke-lock.", font=("Segoe UI", 9), justify="left").pack(pady=10)
if not is_admin():
    tk.Label(root, text="⚠ Jalankan sebagai Administrator (Klik kanan > Run as administrator)", fg="orange", font=("Segoe UI", 9, "bold")).pack()
get_admin_data()
update_status()
root.mainloop()
