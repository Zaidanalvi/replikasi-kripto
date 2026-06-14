from scapy.all import sniff, IP, TCP, Raw, send
from modules.symmetric import decrypt as sym_decrypt
from modules.asymmetric import generate_rsa_keypair, rsa_decrypt, rsa_verify, ecc_verify
from modules.hashing import verify_hash
import time

print("[*] Satpam PC 2 menyala. Sedang membuat Gembok RSA (Standby)...")
rsa_keys = generate_rsa_keypair(2048)
KUNCI_PRIVAT_PC2 = rsa_keys['private_key_pem']
KUNCI_PUBLIK_PC2 = rsa_keys['public_key_pem']

SETTING = {}

def proses_paket(paket):
    global SETTING

    if paket.haslayer(Raw):
        payload = paket[Raw].load.decode(errors="ignore")

        if payload == "MINTA_KUNCI":
            print("\n[+] PC 1 meminta Gembok. Mengirimkan...")
            send(IP(dst=paket[IP].src)/TCP(dport=80)/Raw(load=f"KUNCI_PUB_PC2||{KUNCI_PUBLIK_PC2}"), verbose=False)

        elif payload.startswith("CONFIG||"):
            print("\n[+] Menerima Paket Konfigurasi dari PC 1...")
            pecahan = payload.split("||")
            
            bungkus_rsa = pecahan[1]
            kunci_simetris_kirim = pecahan[2]
            SETTING['enkrip'] = pecahan[3]
            SETTING['hash']   = pecahan[4]
            SETTING['sign']   = pecahan[5]
            SETTING['pub_key_pc1'] = pecahan[6]

            if SETTING['enkrip'] == "RSA":
                SETTING['kunci_simetris'] = None
                print(f"[*] Info Terbaca -> Enkripsi: ASIMETRIS MURNI (RSA)")
            elif SETTING['enkrip'] != "TIDAK":
                if bungkus_rsa == "YA":
                    SETTING['kunci_simetris'] = rsa_decrypt(kunci_simetris_kirim, KUNCI_PRIVAT_PC2)['plaintext']
                    print(f"[*] Info Terbaca -> Enkripsi: {SETTING['enkrip']} (HIBRIDA - Kunci dibungkus RSA)")
                else:
                    SETTING['kunci_simetris'] = kunci_simetris_kirim
                    print(f"[⚠️] BAHAYA! Enkripsi: {SETTING['enkrip']} (SIMETRIS MURNI - Kunci dikirim TELANJANG!)")
            else:
                SETTING['kunci_simetris'] = None
                print(f"[*] Info Terbaca -> Enkripsi: TIDAK ADA (Plaintext)")

        elif payload.startswith("PESAN||"):
            print("\n[+] Menerima Pesan Utama! Memproses Dekripsi dan Verifikasi...")
            pecahan = payload.split("||")
            teks_dikirim = pecahan[1]
            nilai_hash = pecahan[2]
            tanda_tangan = pecahan[3]

            try:
                # --- MENGHITUNG WAKTU DEKRIPSI ---
                t_mulai_dekrip = time.perf_counter()
                if SETTING['enkrip'] == "RSA":
                    hasil_dekripsi = rsa_decrypt(teks_dikirim, KUNCI_PRIVAT_PC2)
                    pesan_terbaca = hasil_dekripsi['plaintext']
                elif SETTING['enkrip'] != "TIDAK":
                    hasil_dekripsi = sym_decrypt(SETTING['enkrip'], teks_dikirim, SETTING['kunci_simetris'])
                    pesan_terbaca = hasil_dekripsi['plaintext']
                else:
                    pesan_terbaca = teks_dikirim 
                t_selesai_dekrip = time.perf_counter()
                waktu_dekrip_ms = (t_selesai_dekrip - t_mulai_dekrip) * 1000

                with open("pesan_rahasia_masuk.txt", "a") as f:
                    f.write(pesan_terbaca + "\n")

                # --- MENGHITUNG WAKTU CEK HASH ---
                t_mulai_hash = time.perf_counter()
                status_hash = ""
                if SETTING['hash'] != "TIDAK":
                    cek_hash = verify_hash(SETTING['hash'], pesan_terbaca, nilai_hash)
                    status_hash = "[✅] Cocok!" if cek_hash['match'] else "[-❌-] RUSAK!"
                else:
                    status_hash = "[⚠️] MATI!"
                t_selesai_hash = time.perf_counter()
                waktu_hash_ms = (t_selesai_hash - t_mulai_hash) * 1000

                # --- MENGHITUNG WAKTU CEK SIGNATURE ---
                t_mulai_sign = time.perf_counter()
                status_sign = ""
                if SETTING['sign'] != "TIDAK":
                    if SETTING['sign'] == "RSA":
                        cek_sign = rsa_verify(pesan_terbaca, tanda_tangan, SETTING['pub_key_pc1'])
                    else:
                        cek_sign = ecc_verify(pesan_terbaca, tanda_tangan, SETTING['pub_key_pc1'])
                    status_sign = "[✅] Asli!" if cek_sign['valid'] else "[-❌-] PALSU!"
                else:
                    status_sign = "[⚠️] MATI!"
                t_selesai_sign = time.perf_counter()
                waktu_sign_ms = (t_selesai_sign - t_mulai_sign) * 1000

                # --- MENAMPILKAN LAPORAN PERFORMA DEKRIPSI ---
                print(f"    -------------------------------------------------")
                print(f"    🔓 Teks Masuk Asli : {pesan_terbaca}")
                print(f"    -------------------------------------------------")
                print(f"    ⏱️  [PERFORMA DEKRIPSI {SETTING['enkrip']}]")
                print(f"        Status       : {'Selesai' if SETTING['enkrip'] != 'TIDAK' else 'Plaintext'}")
                print(f"        Waktu Proses : {waktu_dekrip_ms:.3f} ms")
                print(f"    -------------------------------------------------")
                print(f"    ⏱️  [PERFORMA CEK HASH {SETTING['hash']}]")
                print(f"        Status       : {status_hash}")
                print(f"        Waktu Proses : {waktu_hash_ms:.3f} ms")
                print(f"    -------------------------------------------------")
                print(f"    ⏱️  [PERFORMA CEK SIGNATURE {SETTING['sign']}]")
                print(f"        Status       : {status_sign}")
                print(f"        Waktu Proses : {waktu_sign_ms:.3f} ms")
                print(f"    -------------------------------------------------")

            except Exception as e:
                print(f"[-] Gagal memproses pesan. Error: {e}")

print("[*] Satpam jaringan siap menunggu paket...")
sniff(iface="enp0s3", filter="tcp", prn=proses_paket, store=0)