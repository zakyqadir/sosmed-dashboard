# BACKLOG — sosmed-dashboard

Weekly Matrix & Performance Summary versi **native** (bukan iframe app lama), read-only.
Sumber: SQLite `sosmedtracker/tracker.db` (`stores`, `daily_tracking`, `weekly_tracking`).
Publik: `https://control.mataharijakarta.cloud/sosmed` (portal proxy `/sosmed/*` → `127.0.0.1:8097`, `APP_BASE=/sosmed`).
Login: SSO portal (`/sosmed/sso`) + fallback NIK/PIN. Tema ikut cookie `ph_theme`, auto-refresh 120 dtk saat embed.

## Status

| ID | Judul | Status | Catatan |
|---|---|---|---|
| **FEAT-001** | App native: KPI 4 kartu, Weekly Matrix (grup store → channel × minggu), Performance Summary, filter platform/metric/store, Export CSV | 🟡 Sebagian (7 Des 2026) | KPI sudah **sama** dengan app asli: 12 store, 56.249 follower, 4.410 post |
| **BUG-001** | Label minggu keluar `W026` (week_number di `weekly_tracking` = 0 / tidak terisi) | 🔴 Terbuka | harus menurunkan minggu dari `daily_tracking` (seperti app asli), bukan dari `weekly_tracking` |
| **FEAT-002** | kolom minggu W.. mengikuti data harian + gain mingguan dihitung dari `daily_tracking` | ⬜ | ikut perbaikan BUG-001 |
| **FEAT-003** | Live Streaming & Account List | ⬜ Backlog | belum diporting (di luar dua dashboard yang diminta) |

## Definisi angka (disamakan dengan app asli)

- **Total Stores** = seluruh store di master `stores` (termasuk yang `Deactivated`) → 12.
- **Total Followers / Posts** = hanya channel `status = Active`, memakai baris `daily_tracking` terakhir
  per `(store_code, platform, username)` (ROW_NUMBER, sama seperti `/api/stores`).
- **Net follower harian** = jumlah `daily_followers_gain` pada tanggal terakhir untuk channel aktif.

## Verifikasi (7 Des 2026)

- `/sosmed/health` → `{"status":"ok","db":true,"base":"/sosmed"}`; lewat portal 200.
- SSO `/sosmed/sso` → 303 + `sd_session`; dashboard tampil tanpa login (screenshot
  `Documents/hub-sosmed-native.png`).
- KPI dibandingkan dengan angka app asli (12 / 56.249 / 4.410) → **cocok**.

| FEAT-004 | SSO kuki bersama: bootstrap /login + terbit login/cp/sso + sapu logout (mds_sso.py). | Done (18 Des 2026) | e2e 8197 PASS |
