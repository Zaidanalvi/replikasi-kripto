from scapy.all import IP, TCP, Raw, send, sniff
from modules.symmetric import encrypt as sym_encrypt
from modules.asymmetric import generate_rsa_keypair, generate_ecc_keypair, rsa_encrypt, rsa_sign, ecc_sign
from modules.hashing import hash_text
import time
import threading

print("\n" + "="*60)
print("🎯 MENU ALGORITMA & BENCHMARK PENGIRIMAN PC 1")
print("="*60)

# ==========================================
# INPUT 1: Menu Pilihan Algoritma
# ==========================================
algo_enkrip = input("[1] Pilih Enkripsi Pesan (AES-128 / AES-256 / DES / RSA / TIDAK)\n    > [Tekan Enter untuk AES-128]: ").upper() or "AES-128"

if algo_enkrip in ["RSA", "TIDAK"]:
    bungkus_rsa = "TIDAK"
else:
    bungkus_rsa = input("[2] Bungkus Kunci Enkripsi dengan RSA? (YA / TIDAK)\n    > [Tekan Enter untuk YA]: ").upper() or "YA"

algo_hash = input("[3] Pilih Hashing Segel (MD5 / SHA-256 / TIDAK)\n    > [Tekan Enter untuk SHA-256]: ").upper() or "SHA-256"
algo_sign = input("[4] Pilih Tanda Tangan (RSA / ECC / TIDAK)\n    > [Tekan Enter untuk RSA]: ").upper() or "RSA"

# ==========================================
# INPUT 2: Pengaturan Jaringan & Pesan
# ==========================================
target_ip  = input("\n[5] Masukkan IP PC Penerima (misal: 192.168.2.2)\n    > ")
pesan_asli = input("[6] Ketik Pesan Rahasia yang ingin dikirim:\n    > ")

if not target_ip:
    print("[-] IP Penerima tidak boleh kosong!")
    exit()
if not pesan_asli:
    pesan_asli = "Ini adalah pesan rahasia default dari PC 1."

print("\n[*] Menyiapkan Kunci untuk Stempel (Berjaga-jaga)...")
if algo_sign == "ECC":
    keys_pc1 = generate_ecc_keypair("P-256")
else:
    keys_pc1 = generate_rsa_keypair(2048)

kunci_privat_pc1 = keys_pc1['private_key_pem']
kunci_publik_pc1 = keys_pc1['public_key_pem']
KUNCI_PUBLIK_PC2 = None

def tangkap_kunci(paket):
    global KUNCI_PUBLIK_PC2
    if paket.haslayer(Raw):
        payload = paket[Raw].load.decode(errors="ignore")
        if payload.startswith("KUNCI_PUB_PC2||"):
            KUNCI_PUBLIK_PC2 = payload.split("||")[1]
            print(f"[+] Gembok Publik {target_ip} Berhasil Diterima!")
            return True
    return False

# ==========================================
# TAHAP 1: Minta Gembok ke PC Penerima
# ==========================================
print(f"\n[*] Langkah 1: Meminta Gembok Publik ke {target_ip} (Standby)...")
def tembak_permintaan():
    time.sleep(0.5)
    send(IP(dst=target_ip)/TCP(dport=80)/Raw(load="MINTA_KUNCI"), verbose=False)

threading.Thread(target=tembak_permintaan).start()
sniff(iface="enp0s3", filter=f"tcp and src host {target_ip}", stop_filter=tangkap_kunci, timeout=10)

if not KUNCI_PUBLIK_PC2:
    print(f"[-] Gagal mendapat balasan! Pastikan terima.py di {target_ip} menyala.")
    exit()

# ==========================================
# TAHAP 2: Eksekusi & Hitung Waktu (Benchmark)
# ==========================================
print(f"\n[*] Langkah 2: Memproses Pesan Utama (Menghitung Waktu & Ukuran)...")

# --- MENGHITUNG ENKRIPSI ---
t_mulai_enkrip = time.perf_counter()
if algo_enkrip == "RSA":
    if len(pesan_asli) > 190:
        pesan_asli = pesan_asli[:190]
    teks_dikirim = rsa_encrypt(pesan_asli, KUNCI_PUBLIK_PC2)['ciphertext_b64']
    kunci_simetris_kirim = "TIDAK_ADA"
elif algo_enkrip != "TIDAK":
    hasil_enkripsi = sym_encrypt(algo_enkrip, pesan_asli)
    teks_dikirim = hasil_enkripsi['ciphertext_hex']
    kunci_simetris = hasil_enkripsi['key_hex']
    if bungkus_rsa == "YA":
        kunci_simetris_kirim = rsa_encrypt(kunci_simetris, KUNCI_PUBLIK_PC2)['ciphertext_b64']
    else:
        kunci_simetris_kirim = kunci_simetris 
else:
    teks_dikirim = pesan_asli
    kunci_simetris_kirim = "TIDAK_ADA"
t_selesai_enkrip = time.perf_counter()
waktu_enkrip_ms = (t_selesai_enkrip - t_mulai_enkrip) * 1000

# Mengirim paket konfigurasi
paket_config = IP(dst=target_ip)/TCP(dport=80)/Raw(
    load=f"CONFIG||{bungkus_rsa}||{kunci_simetris_kirim}||{algo_enkrip}||{algo_hash}||{algo_sign}||{kunci_publik_pc1}"
)
send(paket_config, verbose=False)
time.sleep(2)

# --- MENGHITUNG HASHING ---
t_mulai_hash = time.perf_counter()
if algo_hash != "TIDAK":
    nilai_hash = hash_text(algo_hash, pesan_asli)['hash']
else:
    nilai_hash = "TIDAK_ADA"
t_selesai_hash = time.perf_counter()
waktu_hash_ms = (t_selesai_hash - t_mulai_hash) * 1000

# --- MENGHITUNG TANDA TANGAN (SIGNATURE) ---
t_mulai_sign = time.perf_counter()
if algo_sign == "TIDAK":
    tanda_tangan = "TIDAK_ADA"
elif algo_sign == "ECC":
    tanda_tangan = ecc_sign(pesan_asli, kunci_privat_pc1)['signature_b64']
else:
    tanda_tangan = rsa_sign(pesan_asli, kunci_privat_pc1)['signature_b64']
t_selesai_sign = time.perf_counter()
waktu_sign_ms = (t_selesai_sign - t_mulai_sign) * 1000

# ==========================================
# TAHAP 3: Tampilkan Laporan Performa
# ==========================================
print(f"    -------------------------------------------------")
print(f"    ⏱️  [PERFORMA ENKRIPSI {algo_enkrip}]")
print(f"        Waktu Proses : {waktu_enkrip_ms:.3f} ms")
print(f"        Ukuran Data  : {len(teks_dikirim)} Bytes")
print(f"        Ciphertext   : {teks_dikirim[:40]}...")
print(f"    -------------------------------------------------")
print(f"    ⏱️  [PERFORMA HASHING {algo_hash}]")
print(f"        Waktu Proses : {waktu_hash_ms:.3f} ms")
print(f"        Ukuran Data  : {len(nilai_hash)} Bytes")
print(f"        Segel Hash   : {nilai_hash[:40]}...")
print(f"    -------------------------------------------------")
print(f"    ⏱️  [PERFORMA SIGNATURE {algo_sign}]")
print(f"        Waktu Proses : {waktu_sign_ms:.3f} ms")
print(f"        Ukuran Data  : {len(tanda_tangan)} Bytes")
print(f"        Signature    : {tanda_tangan[:40]}...")
print(f"    -------------------------------------------------")

paket_pesan = IP(dst=target_ip)/TCP(dport=80)/Raw(load=f"PESAN||{teks_dikirim}||{nilai_hash}||{tanda_tangan}")
send(paket_pesan, verbose=False)
print(f"[+] Selesai! Pesan dan data performa ditembakkan ke {target_ip}.")