# ZTA Dashboard

Dashboard Flask untuk memantau hasil deteksi anomali trafik dan mengelola
kebijakan keamanan pada OpenStack.

## Alur aplikasi

1. Pengguna login ke dashboard.
2. Dashboard menampilkan ringkasan dan alert dari `detector.py`.
3. Deteksi manual atau upload CSV mengirim fitur trafik ke detector.
4. Hasil dengan tindakan `block` diteruskan ke `openstack_client.py`, yang
   mencari instance aktif berdasarkan IP dari inventory OpenStack. Isolasi
   melepas Security Groups hanya dari instance tersebut dan memasang
   quarantine SG khusus; VM lain yang berbagi SG awal tidak ikut terputus.
5. Status di dashboard hanya ditandai blocked setelah operasi OpenStack yang
   diminta berhasil. Riwayat detector disimpan di memori proses dan akan hilang
   saat aplikasi restart.
6. Tombol ZTA menemukan seluruh instance proyek dan membuat policy SG khusus
   per instance. Role ditentukan lewat konfigurasi, bukan nama/IP yang
   di-hardcode. Instance tanpa role eksplisit memakai role `workload`.

## Konfigurasi

Jangan simpan secret atau kredensial OpenStack di source code. Atur environment
variable berikut sebelum menjalankan aplikasi:

| Variable | Wajib | Keterangan |
|---|---|---|
| `FLASK_SECRET_KEY` | Ya | Secret acak minimal 32 karakter untuk menandatangani session; gunakan nilai berbeda per deployment. |
| `DASHBOARD_USERNAME` | Ya | Username dashboard. |
| `DASHBOARD_PASSWORD` | Ya | Password dashboard, minimal 16 karakter. |
| `OS_AUTH_URL` | Untuk OpenStack | URL Identity API. |
| `OS_USERNAME` | Untuk OpenStack | Akun layanan OpenStack dengan hak akses minimum yang diperlukan. |
| `OS_PASSWORD` | Untuk OpenStack | Password akun layanan; jangan gunakan akun admin pribadi. |
| `OS_PROJECT_NAME` | Untuk OpenStack | Project yang dikelola. |
| `OS_USER_DOMAIN` | Tidak | Default `Default`. |
| `OS_PROJECT_DOMAIN` | Tidak | Default `Default`. |
| `ZTA_CAPTURE_TOKEN` | Untuk upload otomatis capture | Token acak minimal 32 karakter. Endpoint capture hanya menerima request loopback dengan token ini. |
| `FLASK_HOST` | Tidak | Default `127.0.0.1`. |
| `FLASK_PORT` | Tidak | Default `5000`. |
| `SESSION_COOKIE_SECURE` | Tidak | Default `true`; jangan dinonaktifkan jika diakses melalui HTTPS. |
| `ZTA_ADMIN_CIDR` | Saat menerapkan policy | IP/CIDR admin yang diizinkan SSH (contoh `198.51.100.24/32`). Tanpa nilai ini, policy tidak diterapkan. |
| `ZTA_INSTANCE_ROLES` | Tidak | JSON object yang memetakan ID/nama instance ke `web`, `database`, atau `workload`. Contoh: `{"instance-id":"web"}`. Default semua instance `workload`. |
| `ZTA_WEB_PUBLIC` | Tidak | Default `true`; role `web` menerima TCP 80/443 dari IPv4/IPv6 mana pun. Memerlukan routing/Floating IP/load balancer agar dapat dicapai dari internet. |
| `ZTA_WEB_CIDRS` | Jika web tidak publik | JSON array CIDR sumber yang boleh mengakses TCP 80/443, contoh `["10.0.0.0/24"]`. |
| `ZTA_DATABASE_PORT` | Jika ada role database | Port database yang menerima koneksi hanya dari instance role `web`, melalui remote Security Group. |
| `ZTA_EGRESS_RULES` | Tidak | JSON array allowlist egress; default `[]` berarti semua koneksi keluar ditutup. Setiap rule perlu `protocol`, `remote_ip_prefix` atau `remote_group_id`, dan rentang port untuk TCP/UDP. |

Buat secret session dengan:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Untuk development lokal melalui HTTP, set `SESSION_COOKIE_SECURE=false`.
Jangan gunakan konfigurasi HTTP tersebut untuk deployment nyata.

### Menghubungkan OpenStack melalui file RC

Unduh file OpenStack RC untuk project yang akan dikelola dari Horizon, lalu
muat variabelnya di terminal yang sama dengan terminal Flask. File RC dapat
meminta password OpenStack; jika tidak, masukkan password secara tersembunyi
sebelum menjalankan aplikasi:

```bash
source /path/ke/project-openrc.sh

# Aplikasi memakai nama variabel domain tanpa akhiran _NAME.
export OS_USER_DOMAIN="${OS_USER_DOMAIN_NAME:-Default}"
export OS_PROJECT_DOMAIN="${OS_PROJECT_DOMAIN_NAME:-Default}"

if [ -z "$OS_PASSWORD" ]; then
  read -rsp "Password OpenStack: " OS_PASSWORD
  printf '\n'
  export OS_PASSWORD
fi

cd /path/ke/zta_project/app
python app.py
```

Pastikan file RC mengatur `OS_AUTH_URL`, `OS_USERNAME`, dan `OS_PROJECT_NAME`.
Jangan menampilkan atau membagikan isi file RC maupun nilai password. Jika
variabel environment diubah setelah Flask berjalan, hentikan lalu jalankan
ulang Flask agar konfigurasi OpenStack yang baru dibaca.

Contoh konfigurasi policy (ganti ID instance dan jaringan dengan nilai
environment OpenStack sendiri):

```bash
export ZTA_ADMIN_CIDR="198.51.100.24/32"
export ZTA_INSTANCE_ROLES='{"<web-instance-id>":"web","<db-instance-id>":"database"}'
export ZTA_DATABASE_PORT="5432"
export ZTA_EGRESS_RULES='[{"protocol":"udp","port_range_min":53,"port_range_max":53,"remote_ip_prefix":"<resolver-ip>/32"}]'
```

Instance yang tidak dicantumkan dalam `ZTA_INSTANCE_ROLES` memakai role
`workload`: hanya SSH dari `ZTA_ADMIN_CIDR` yang diizinkan masuk. Role database
perlu minimal satu role web dan `ZTA_DATABASE_PORT`. Egress selain allowlist
yang dikonfigurasi akan ditutup.

## Menjalankan

Siapkan virtual environment dan install dependency dari root project:

```bash
cd /path/ke/zta_project
python3 -m venv venv
source venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt

# Isi FLASK_SECRET_KEY, DASHBOARD_USERNAME, dan DASHBOARD_PASSWORD
# seperti dijelaskan pada bagian Konfigurasi.
cd app
python app.py
```

Buka `http://127.0.0.1:5000` dan login memakai `DASHBOARD_USERNAME` serta
`DASHBOARD_PASSWORD`. Pastikan artefak model yang tercantum di
`ml/models/system_config.json` tersedia sebelum menjalankan aplikasi.

File `requirements.txt` memuat dependency runtime aplikasi, evaluasi model,
dan ekstraksi PCAP. Script capture juga membutuhkan utilitas sistem
`tcpdump`, `timeout`, dan `ip`; utilitas tersebut tidak dipasang melalui pip.

File `app/metrics_config.example.json` adalah contoh konfigurasi evaluasi
offline. Salin menjadi `app/metrics_config.json`, lalu ganti path CSV dengan
data lokal. File konfigurasi lokal tersebut dan hasil metrik tidak perlu
diunggah ke repository.

### Artefak model

File model berukuran besar dan tidak disertakan dalam repository. Untuk
mengaktifkan deteksi, sediakan artefak model secara lokal di `ml/models/`:

- `rf_model_final.pkl`
- `isolation_forest_final.pkl`
- `scaler.pkl`
- `label_encoder.pkl`
- `if_threshold.pkl`
- `system_config.json`

Artefak harus berasal dari training/eksperimen project ini dan cocok dengan
versi konfigurasi fitur. Model `joblib`/pickle dapat menjalankan kode saat
dimuat; jangan gunakan file model dari sumber yang tidak dipercaya. Tanpa
artefak tersebut, aplikasi dapat dibuka tetapi model deteksi tidak akan aktif.
README ini belum menyediakan tautan unduhan; distribusikan model secara
terpisah hanya jika ukuran dan izin redistribusinya memungkinkan.

## Capture trafik di testbed OpenStack

`capture.sh` menangkap trafik dari tap interface VM di compute host, lalu
mengekstrak fitur PCAP menjadi CSV dengan `tools/pcap2csv/extract.py`. Gunakan
hanya pada OpenStack/testbed yang kamu kelola atau yang penggunaannya sudah
mendapat izin. PCAP dapat memuat seluruh isi paket dan informasi sensitif;
simpan hasilnya dengan aman dan jangan unggah data capture mentah ke repository
publik.

Prasyarat pada host tempat tap interface tersedia:

- `tcpdump`, `timeout`, dan `ip` (umumnya disediakan oleh `iproute2`).
- Virtual environment proyek di `venv/` dengan dependency ekstraksi PCAP.
- Hak `sudo` untuk menjalankan `tcpdump` pada interface host.
- Dashboard Flask harus berjalan untuk upload dan analisis otomatis.

Untuk upload otomatis tanpa melemahkan login dashboard, buat token acak di
terminal Flask dan gunakan nilainya lagi saat script capture meminta token:

```bash
export ZTA_CAPTURE_TOKEN="$(python -c 'import secrets; print(secrets.token_hex(32))')"
```

Jangan bagikan atau commit token tersebut. Endpoint upload capture hanya
menerima request dari loopback dan menolak token yang tidak cocok. Saat
menjalankan `capture.sh`, masukkan token yang sama pada prompt tersembunyi.

Sebelum menjalankan, lihat nama interface pada compute host:

```bash
ip -br link
```

Sesuaikan nilai `IFACE_WEBSERVER`, `IFACE_DBSERVER`, dan `IFACE_ATTACKER` di
bagian konfigurasi atas `capture.sh` dengan tap interface testbed kamu. Nilai
default di script berasal dari lingkungan pengembangan penulis dan kemungkinan
tidak cocok di deployment lain. `IFACE_ATTACKER` hanya ditampilkan sebagai
informasi; capture dilakukan pada interface web dan database.

Jalankan dari root project:

```bash
sudo bash capture.sh
```

Pilih salah satu mode:

1. **Monitoring**: menangkap interface web dan database dalam siklus 60 detik
   sampai dihentikan dengan `Ctrl+C`.
2. **Skenario tunggal**: pilih label skenario dan kondisi sebelum/sesudah ZTA;
   durasi capture ditentukan oleh kombinasi pilihan tersebut. Script hanya
   merekam trafik yang sedang terjadi—jalankan aktivitas uji yang sudah
   diotorisasi secara terpisah di testbed.

Durasi yang dipilih hanya membatasi perekaman `tcpdump`. Setelah perekaman
berhenti, script masih mengekstrak fitur dari PCAP dan mengirim CSV ke
dashboard. Karena itu, total waktu sampai script selesai bergantung pada jumlah
paket dan bisa lebih lama dari durasi capture; script menunggu proses pada
interface web dan database selesai.

Hasil PCAP disimpan di `captures/`, CSV di `captures/csv/`, dan log di
`capture.log`. Setelah ekstraksi, script mengirim CSV ke endpoint capture
lokal yang memakai token khusus; endpoint dashboard biasa tetap memerlukan
login dan CSRF. Jika Flask tidak aktif, token salah, atau CSV melebihi batas
dashboard (10 MB/100.000 baris), upload gagal dan file CSV tetap tersimpan
untuk diimpor manual lewat bagian **Analisis CSV**. Jika interface tidak
ditemukan, ubah konfigurasi interface di script dan jalankan kembali pada
host compute yang memiliki interface tersebut.

Kolom `src_ip` pada CSV dipilih per window dengan memprioritaskan sumber paket
TCP pembuka koneksi (SYN tanpa ACK); jika tidak ada, ekstraktor memakai alamat
sumber valid yang paling sering muncul. Nilai kosong, sentinel `0`, dan alamat
unspecified seperti `0.0.0.0` ditampilkan sebagai `unknown`, bukan dipakai
sebagai IP untuk tindakan OpenStack.

## Deployment

Aplikasi memiliki autentikasi satu akun operator dan proteksi CSRF untuk
request perubahan. Untuk deployment bersama:

- Jalankan di belakang reverse proxy dengan HTTPS; jangan expose server Flask
  development ke internet atau jaringan yang tidak dipercaya.
- Simpan environment secret di secret manager atau konfigurasi deployment,
  bukan di repository.
- Berikan akun layanan OpenStack hak minimum. Endpoint block saat ini dapat
  mengganti SG pada instance target; policy ZTA mengganti SG lama tiap instance.
- Atur `ZTA_ADMIN_CIDR`, `ZTA_INSTANCE_ROLES`, port database dan allowlist
  egress sesuai inventori jaringan sebelum menerapkan policy. Tanpa egress
  allowlist, VM tidak dapat memulai koneksi keluar (termasuk DNS, update, dan
  koneksi aplikasi).
- Role `web` membuka TCP 80/443 untuk semua sumber secara default. Pastikan
  hanya instance web yang dipetakan sebagai `web`; IP publik/Floating IP,
  routing external network, load balancer, dan firewall tetap diperlukan
  untuk akses internet.
- Policy mengubah Security Group satu per satu. Pantau daftar instance yang
  gagal/rollback, dan validasi dampak jaringan di staging sebelum produksi.
- Data status block dan aturan egress yang perlu dipulihkan masih disimpan di
  memori proses. Restart dapat menghilangkan data pemulihan; persistensikan
  state dan uji prosedur recovery sebelum menggunakannya untuk layanan nyata.
- Autentikasi saat ini belum menyediakan banyak pengguna, role, atau audit log
  persisten; tambahkan integrasi identity provider/RBAC dan audit sebelum
  menjadikannya layanan produksi organisasi.
- Terapkan rate limit login pada reverse proxy dan pantau log autentikasi.

Upload CSV dibatasi 10 MB dan 100.000 baris.
