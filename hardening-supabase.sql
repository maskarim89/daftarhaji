-- =====================================================================
-- HARDENING KEAMANAN SUPABASE — Tabungan Haji PP. Asy-Syafi'iyyah
-- Jalankan SEKALI di Supabase > SQL Editor (aman dijalankan ulang).
-- Menggantikan kebijakan lama "auth.uid() IS NOT NULL" (yang mengizinkan
-- SIAPA PUN yang punya akun login membaca/menghapus data NIK).
-- =====================================================================

-- 1) Daftar admin resmi -------------------------------------------------
CREATE TABLE IF NOT EXISTS public.admin_users (
  user_id    UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE public.admin_users ENABLE ROW LEVEL SECURITY;   -- tanpa policy = tidak bisa diakses lewat API

CREATE OR REPLACE FUNCTION public.is_admin()
RETURNS BOOLEAN
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
AS $$ SELECT EXISTS (SELECT 1 FROM public.admin_users WHERE user_id = auth.uid()) $$;

REVOKE ALL ON FUNCTION public.is_admin() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.is_admin() TO authenticated;

-- 2) DAFTARKAN AKUN ADMIN (ganti email dengan email admin Anda) ---------
-- Prasyarat: akun sudah dibuat di Authentication > Users (Add user > centang Auto Confirm).
INSERT INTO public.admin_users (user_id)
  SELECT id FROM auth.users WHERE email = 'achfas91@gmail.com'
  ON CONFLICT (user_id) DO NOTHING;

-- 3) Validasi data di sisi server (bukan hanya di browser) --------------
ALTER TABLE public.pendaftaran_haji
  DROP CONSTRAINT IF EXISTS chk_nik_peserta,  DROP CONSTRAINT IF EXISTS chk_kode_pos,
  DROP CONSTRAINT IF EXISTS chk_no_hp,        DROP CONSTRAINT IF EXISTS chk_email,
  DROP CONSTRAINT IF EXISTS chk_panjang_teks, DROP CONSTRAINT IF EXISTS chk_ortu;

ALTER TABLE public.pendaftaran_haji
  ADD CONSTRAINT chk_nik_peserta  CHECK (nik_peserta ~ '^[0-9]{16}$') NOT VALID,
  ADD CONSTRAINT chk_kode_pos     CHECK (kode_pos ~ '^[0-9]{5}$') NOT VALID,
  ADD CONSTRAINT chk_no_hp        CHECK (no_hp ~ '^[0-9+]{8,20}$') NOT VALID,
  ADD CONSTRAINT chk_email        CHECK (char_length(email) <= 254 AND email ~ '^[^@\s]+@[^@\s]+\.[^@\s]+$') NOT VALID,
  ADD CONSTRAINT chk_panjang_teks CHECK (
        char_length(nama_peserta) BETWEEN 2 AND 100 AND char_length(tempat_lahir) <= 100
    AND char_length(nama_ibu_kandung_peserta) <= 100 AND char_length(alamat_lengkap) <= 300
    AND char_length(kelurahan) <= 100 AND char_length(kecamatan) <= 100
    AND char_length(kabupaten) <= 100 AND char_length(nama_ponpes) <= 100
    AND char_length(pendidikan) <= 50 AND char_length(jenis_kelamin) <= 20) NOT VALID,
  ADD CONSTRAINT chk_ortu         CHECK (
        (nik_ktp_ortu = '-' OR nik_ktp_ortu ~ '^[0-9]{16}$')
    AND (no_hp_ortu  = '-' OR no_hp_ortu  ~ '^[0-9+]{8,20}$')
    AND char_length(nama_orang_tua) <= 100 AND char_length(nama_ibu_kandung_ortu) <= 100) NOT VALID;
-- NOT VALID = hanya berlaku untuk data baru. Setelah data lama dicek, jalankan:
--   ALTER TABLE public.pendaftaran_haji VALIDATE CONSTRAINT chk_nik_peserta;  (dst.)

-- Opsional: cegah NIK ganda per kategori
-- CREATE UNIQUE INDEX IF NOT EXISTS uq_nik_kategori ON public.pendaftaran_haji (nik_peserta, kategori);

-- 4) Kebijakan akses pendaftaran ----------------------------------------
ALTER TABLE public.pendaftaran_haji ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS "Publik dapat mendaftar tanpa login" ON public.pendaftaran_haji;
DROP POLICY IF EXISTS "Admin dapat melihat semua data"     ON public.pendaftaran_haji;
DROP POLICY IF EXISTS "Admin dapat memperbarui data"       ON public.pendaftaran_haji;
DROP POLICY IF EXISTS "Admin dapat menghapus data"         ON public.pendaftaran_haji;

-- Publik hanya boleh MENAMBAH data, dan hanya jika kategorinya sedang dibuka
CREATE POLICY "Publik mendaftar saat kategori aktif" ON public.pendaftaran_haji
  FOR INSERT TO anon, authenticated
  WITH CHECK (EXISTS (SELECT 1 FROM public.pengaturan_kategori k
                      WHERE k.kategori = pendaftaran_haji.kategori AND k.is_active));

CREATE POLICY "Admin melihat data"  ON public.pendaftaran_haji FOR SELECT TO authenticated USING (public.is_admin());
CREATE POLICY "Admin mengubah data" ON public.pendaftaran_haji FOR UPDATE TO authenticated USING (public.is_admin()) WITH CHECK (public.is_admin());
CREATE POLICY "Admin menghapus data" ON public.pendaftaran_haji FOR DELETE TO authenticated USING (public.is_admin());

-- Batasi hak tabel: anon hanya INSERT
REVOKE ALL ON public.pendaftaran_haji FROM anon;
GRANT INSERT ON public.pendaftaran_haji TO anon;

-- 5) Pengaturan: publik boleh baca, hanya admin boleh ubah --------------
DROP POLICY IF EXISTS "Admin dapat mengubah status kategori"   ON public.pengaturan_kategori;
DROP POLICY IF EXISTS "Admin dapat mengubah pengaturan aplikasi" ON public.pengaturan_aplikasi;
CREATE POLICY "Admin mengubah status kategori"    ON public.pengaturan_kategori
  FOR ALL TO authenticated USING (public.is_admin()) WITH CHECK (public.is_admin());
CREATE POLICY "Admin mengubah pengaturan aplikasi" ON public.pengaturan_aplikasi
  FOR ALL TO authenticated USING (public.is_admin()) WITH CHECK (public.is_admin());

-- =====================================================================
-- WAJIB di Dashboard Supabase (tidak bisa lewat SQL):
--  • Authentication > Sign In / Providers: MATIKAN "Allow new users to sign up"
--  • Authentication > Attack Protection: aktifkan CAPTCHA (Turnstile) + leaked password protection
--  • Authentication > Multi-Factor: aktifkan MFA untuk akun admin
--  • Kunci "sb_publishable_..." di kode memang publik by design; yang melindungi data adalah RLS di atas.
-- =====================================================================
