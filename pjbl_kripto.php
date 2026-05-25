<?php
function get_openssl_config(): array
{
    $config = [
        'digest_alg' => 'sha256',
        'private_key_bits' => 2048,
        'private_key_type' => OPENSSL_KEYTYPE_RSA,
    ];

    // Khusus Windows (Laragon): cari openssl.cnf agar RSA bisa di-generate
    if (strtoupper(substr(PHP_OS, 0, 3)) === 'WIN') {
        $kandidat = [
            'C:/laragon/bin/apache/httpd-2.4.54-win64-VS16/conf/openssl.cnf',
            'C:/laragon/bin/apache/httpd-2.4.64-win64-VS17/conf/openssl.cnf',
        ];

        // Coba temukan dari path PHP yang sedang berjalan
        $phpIni = php_ini_loaded_file();
        if ($phpIni) {
            $kandidat[] = dirname($phpIni) . '/extras/ssl/openssl.cnf';
        }

        // Scan folder apache untuk semua versi
        $apacheBase = 'C:/laragon/bin/apache';
        if (is_dir($apacheBase)) {
            foreach (glob($apacheBase . '/*/conf/openssl.cnf') as $path) {
                $kandidat[] = $path;
            }
        }

        foreach ($kandidat as $path) {
            if (file_exists($path)) {
                $config['config'] = $path;
                break;
            }
        }
    }
    return $config;
}

// ─── Fungsi Caesar Cipher ─────────────────────────────────────────────────────
/**
 * Menggeser setiap huruf sebesar $shift posisi (mod 26).
 * Huruf besar (A–Z) dan huruf kecil (a–z) ditangani terpisah.
 * Karakter non-alfabet (spasi, angka, tanda baca) tidak digeser.
 * Dekripsi = geser ke arah negatif (balik arah).
 */
function fungsi_caesar(string $teks, int $shift, string $mode): string
{
    // Balik arah jika mode dekripsi
    if ($mode === 'dekripsi')
        $shift = -$shift;

    $hasil = '';
    for ($i = 0; $i < strlen($teks); $i++) {
        $c = $teks[$i];
        if (ctype_upper($c)) {
            // Rentang A(65)–Z(90), basis 65, mod 26
            $hasil .= chr((ord($c) - 65 + $shift % 26 + 26) % 26 + 65);
        } elseif (ctype_lower($c)) {
            // Rentang a(97)–z(122), basis 97, mod 26
            $hasil .= chr((ord($c) - 97 + $shift % 26 + 26) % 26 + 97);
        } else {
            // Spasi, angka, simbol → tidak digeser
            $hasil .= $c;
        }
    }
    return $hasil;
}

// ─── Fungsi RSA: Generate Keypair ────────────────────────────────────────────
/**
 * Membangkitkan pasangan kunci RSA 2048-bit menggunakan ekstensi OpenSSL.
 * Mengembalikan array ['public' => '...', 'private' => '...']
 * atau ['error' => 'pesan_error'] jika gagal.
 */
function rsa_generate_keypair(): array
{
    $config = get_openssl_config();

    // Bersihkan antrean error OpenSSL sebelumnya
    while (openssl_error_string()) {
    }

    $resource = openssl_pkey_new($config);
    if (!$resource) {
        $err = '';
        while ($msg = openssl_error_string())
            $err .= $msg . "\n";
        return ['error' => 'Gagal generate keypair. Pastikan OpenSSL aktif.<br><pre>' . htmlspecialchars($err) . '</pre>'];
    }

    // Ekspor private key dalam format PEM
    openssl_pkey_export($resource, $private_pem, null, $config);

    // Ambil public key dari detail resource
    $details = openssl_pkey_get_details($resource);
    $public_pem = $details['key'];

    return ['public' => $public_pem, 'private' => $private_pem];
}

// ─── Fungsi RSA: Enkripsi dengan Public Key ───────────────────────────────────
/**
 * Mengenkripsi $pesan menggunakan $public_pem.
 * Output di-encode Base64 agar aman ditransmisikan sebagai teks.
 */
function rsa_enkripsi(string $pesan, string $public_pem): array
{
    // Validasi bahwa key adalah public key yang valid
    $key = @openssl_pkey_get_public($public_pem);
    if (!$key) {
        return ['error' => 'Public Key tidak valid. Pastikan format PEM benar (-----BEGIN PUBLIC KEY-----)'];
    }

    $terenkripsi = '';
    $ok = openssl_public_encrypt($pesan, $terenkripsi, $key);
    if (!$ok) {
        return ['error' => 'Enkripsi gagal. Pastikan panjang pesan tidak melebihi kapasitas kunci RSA 2048-bit.'];
    }

    // Bungkus dengan Base64 agar bisa ditampilkan & dikirim
    return ['hasil' => base64_encode($terenkripsi)];
}

// ─── Fungsi RSA: Dekripsi dengan Private Key ─────────────────────────────────
/**
 * Mendekripsi $pesan_base64 menggunakan $private_pem.
 * Input di-decode dari Base64 terlebih dahulu.
 */
function rsa_dekripsi(string $pesan_base64, string $private_pem): array
{
    // Validasi format private key
    $key = @openssl_pkey_get_private($private_pem);
    if (!$key) {
        return ['error' => 'Private Key tidak valid. Pastikan format PEM benar (-----BEGIN RSA PRIVATE KEY-----)'];
    }

    $terdekripsi = '';
    $ok = openssl_private_decrypt(base64_decode($pesan_base64), $terdekripsi, $key);
    if (!$ok) {
        return ['error' => 'Dekripsi gagal. Pastikan ciphertext di-encode Base64 dan kunci sesuai.'];
    }

    return ['hasil' => $terdekripsi];
}

// ─── Fungsi Digital Signature: Sign ──────────────────────────────────────────
/**
 * Menandatangani $dokumen dengan $private_pem menggunakan algoritma SHA-256.
 * Menghasilkan tanda tangan digital dalam format Base64.
 */
function ds_sign(string $dokumen, string $private_pem): array
{
    $key = @openssl_pkey_get_private($private_pem);
    if (!$key) {
        return ['error' => 'Private Key tidak valid untuk signing.'];
    }

    $signature = '';
    $ok = openssl_sign($dokumen, $signature, $key, OPENSSL_ALGO_SHA256);
    if (!$ok) {
        return ['error' => 'Proses signing gagal.'];
    }

    return ['signature' => base64_encode($signature)];
}

// ─── Fungsi Digital Signature: Verify ────────────────────────────────────────
/**
 * Memverifikasi apakah $tanda_tangan_base64 cocok dengan $dokumen
 * menggunakan $public_pem.
 * Return: 'valid', 'invalid', atau 'error'.
 */
function ds_verify(string $dokumen, string $tanda_tangan_base64, string $public_pem): string
{
    $key = @openssl_pkey_get_public($public_pem);
    if (!$key)
        return 'error';

    $decoded = base64_decode($tanda_tangan_base64, true);
    if ($decoded === false)
        return 'error';

    $result = openssl_verify($dokumen, $decoded, $key, OPENSSL_ALGO_SHA256);
    if ($result === 1)
        return 'valid';
    if ($result === 0)
        return 'invalid';
    return 'error';
}

// ═══════════════════════════════════════════════════════════════════════════════
//  CONTROLLER — Routing berbasis switch-case (struktur wajib dari claude.md)
// ═══════════════════════════════════════════════════════════════════════════════

$hasil_akhir = '';      // Hasil teks utama
$pesan_error = '';      // Pesan error jika ada
$pesan_sukses = '';      // Pesan sukses
$data_tambahan = [];      // Data tambahan (keypair, signature, dll.)

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // Ambil semua input dari form dengan null-coalescing
    $algoritma = $_POST['algoritma'] ?? '';
    $mode = $_POST['mode'] ?? 'enkripsi';
    $pesan = trim($_POST['pesan'] ?? '');
    $kunci = trim($_POST['kunci'] ?? '');
    $kunci2 = trim($_POST['kunci2'] ?? '');   // Dipakai untuk signature (tanda tangan input)

    switch ($algoritma) {

        // ── CASE 1: SHA-256 Hashing ─────────────────────────────────────────
        case 'hash':
            // Validasi: pesan tidak boleh kosong
            if (empty($pesan)) {
                $pesan_error = 'Input teks tidak boleh kosong.';
                break;
            }
            // Fungsi hash bawaan PHP — satu arah, tidak bisa dibalik
            $hasil_akhir = hash('sha256', $pesan);
            $pesan_sukses = 'SHA-256 berhasil di-generate. Hash ini bersifat satu arah (tidak bisa didekripsi).';
            break;

        // ── CASE 2: XOR Cipher ──────────────────────────────────────────────
        case 'xor':
            // Validasi input
            if (empty($pesan) || empty($kunci)) {
                $pesan_error = 'Pesan dan Kunci XOR tidak boleh kosong.';
                break;
            }

            if ($mode === 'enkripsi') {
                // Enkripsi: XOR bitwise pesan dengan kunci → konversi ke hex
                // Operasi XOR bersifat involusi: A⊕B=C dan C⊕B=A
                $hasil_akhir = bin2hex($pesan ^ $kunci);
                $pesan_sukses = 'Enkripsi XOR berhasil. Output dalam format hexadecimal.';
            } else {
                // Dekripsi: decode hex → XOR dengan kunci yang sama
                $hex_check = preg_replace('/[^0-9a-fA-F]/', '', $pesan);
                if (strlen($hex_check) % 2 !== 0 || empty($hex_check)) {
                    $pesan_error = 'Input dekripsi XOR harus berupa string hexadecimal yang valid.';
                    break;
                }
                $hasil_akhir = hex2bin($pesan) ^ $kunci;
                $pesan_sukses = 'Dekripsi XOR berhasil.';
            }
            break;

        // ── CASE 3: Caesar Cipher ───────────────────────────────────────────
        case 'caesar':
            // Validasi: pesan tidak boleh kosong
            if (empty($pesan)) {
                $pesan_error = 'Pesan tidak boleh kosong.';
                break;
            }
            // Validasi: kunci harus berupa angka integer
            if (!is_numeric($kunci)) {
                $pesan_error = 'Kunci Caesar harus berupa angka integer (contoh: 3, 13, -7).';
                break;
            }

            // Panggil fungsi Caesar dengan shift dan mode
            $hasil_akhir = fungsi_caesar($pesan, (int) $kunci, $mode);
            $label_mode = ($mode === 'enkripsi') ? 'Enkripsi' : 'Dekripsi';
            $pesan_sukses = "Caesar Cipher {$label_mode} berhasil dengan shift " . abs((int) $kunci) . ".";
            break;

        // ── CASE 4: RSA OpenSSL ─────────────────────────────────────────────
        case 'rsa':
            if ($mode === 'generate') {
                // Sub-mode: Generate Keypair RSA 2048-bit
                $result = rsa_generate_keypair();
                if (isset($result['error'])) {
                    $pesan_error = $result['error'];
                } else {
                    $data_tambahan = $result; // Berisi 'public' dan 'private'
                    $pesan_sukses = 'Keypair RSA 2048-bit berhasil dibangkitkan! Salin dan simpan kedua kunci.';
                }

            } elseif ($mode === 'enkripsi') {
                // Sub-mode: Enkripsi dengan Public Key
                if (empty($pesan) || empty($kunci)) {
                    $pesan_error = 'Pesan dan Public Key wajib diisi untuk enkripsi RSA.';
                    break;
                }
                $result = rsa_enkripsi($pesan, $kunci);
                if (isset($result['error'])) {
                    $pesan_error = $result['error'];
                } else {
                    $hasil_akhir = $result['hasil'];
                    $pesan_sukses = 'Enkripsi RSA berhasil. Output di-encode Base64.';
                }

            } elseif ($mode === 'dekripsi') {
                // Sub-mode: Dekripsi dengan Private Key
                if (empty($pesan) || empty($kunci)) {
                    $pesan_error = 'Ciphertext Base64 dan Private Key wajib diisi untuk dekripsi RSA.';
                    break;
                }
                $result = rsa_dekripsi($pesan, $kunci);
                if (isset($result['error'])) {
                    $pesan_error = $result['error'];
                } else {
                    $hasil_akhir = $result['hasil'];
                    $pesan_sukses = 'Dekripsi RSA berhasil. Plaintext berhasil dipulihkan.';
                }
            }
            break;

        // ── CASE 5: Digital Signature (BONUS +10) ───────────────────────────
        case 'signature':
            if ($mode === 'generate') {
                // Generate Keypair RSA 2048-bit khusus untuk Digital Signature
                $result = rsa_generate_keypair();
                if (isset($result['error'])) {
                    $pesan_error = $result['error'];
                } else {
                    $data_tambahan = $result; // Berisi 'public' dan 'private'
                    $pesan_sukses = 'Keypair RSA untuk Digital Signature berhasil dibangkitkan!';
                }
            } elseif ($mode === 'sign') {
                // Sign dokumen dengan Private Key
                if (empty($pesan) || empty($kunci)) {
                    $pesan_error = 'Dokumen dan Private Key wajib diisi untuk signing.';
                    break;
                }
                $result = ds_sign($pesan, $kunci);
                if (isset($result['error'])) {
                    $pesan_error = $result['error'];
                } else {
                    $hasil_akhir = $result['signature'];
                    $pesan_sukses = 'Dokumen berhasil ditandatangani secara digital!';
                }

            } elseif ($mode === 'verify') {
                // Verifikasi tanda tangan dengan Public Key
                if (empty($pesan) || empty($kunci) || empty($kunci2)) {
                    $pesan_error = 'Dokumen, Public Key, dan Tanda Tangan Digital semuanya wajib diisi untuk verifikasi.';
                    break;
                }
                $status = ds_verify($pesan, $kunci2, $kunci);
                if ($status === 'valid') {
                    $pesan_sukses = '✅ DOKUMEN SAH! Tanda tangan cocok — dokumen tidak pernah dimodifikasi.';
                    $hasil_akhir = 'VALID';
                } elseif ($status === 'invalid') {
                    $pesan_error = '❌ DOKUMEN PALSU! Tanda tangan tidak cocok — dokumen telah dimodifikasi atau kunci salah.';
                    $hasil_akhir = 'INVALID';
                } else {
                    $pesan_error = 'Verifikasi gagal. Pastikan Public Key dan format Tanda Tangan (Base64) benar.';
                }
            }
            break;

        // ── Default: algoritma tidak dikenal ────────────────────────────────
        default:
            $pesan_error = 'Algoritma tidak dikenal: ' . htmlspecialchars($algoritma);
    }
}

// Variabel POST untuk re-populate form
$post = $_POST ?? [];
?>
<!DOCTYPE html>
<html lang="id">

<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Kriptografi - Tugas 8 PjBL Kriptografi</title>
    <meta name="description"
        content="Dashboard kriptografi interaktif: SHA-256, XOR Cipher, Caesar Cipher, RSA OpenSSL, dan Digital Signature. Tugas 8 PjBL Kriptografi.">
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link
        href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap"
        rel="stylesheet">
    <style>
        /* =============================================
           KRIPTO-KIT — MONOCHROMATIC DARK THEME
           Sesuai gaya tugas 1–5 (zinc palette)
           ============================================= */

        /* [ RESET ] */
        *,
        *::before,
        *::after {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }

        /* [ BODY ] */
        body {
            font-family: 'Inter', system-ui, -apple-system, sans-serif;
            background-color: #09090b;
            color: #e4e4e7;
            min-height: 100vh;
            -webkit-font-smoothing: antialiased;
            -moz-osx-font-smoothing: grayscale;
            position: relative;
            overflow-x: hidden;
            line-height: 1.5;
        }

        /* Ambient background glow — subtle only */
        body::before {
            content: '';
            position: fixed;
            inset: 0;
            background:
                radial-gradient(ellipse 700px 500px at 15% 10%, rgba(63, 63, 70, .10) 0%, transparent 70%),
                radial-gradient(ellipse 600px 500px at 85% 85%, rgba(63, 63, 70, .07) 0%, transparent 70%);
            pointer-events: none;
            z-index: 0;
        }

        .ambient-glow {
            position: fixed;
            border-radius: 50%;
            filter: blur(100px);
            pointer-events: none;
            z-index: 0;
        }

        .glow-1 {
            width: 500px;
            height: 500px;
            background: rgba(161, 161, 170, .04);
            top: -150px;
            left: -150px;
            animation: drift 25s infinite ease-in-out;
        }

        .glow-2 {
            width: 400px;
            height: 400px;
            background: rgba(113, 113, 122, .03);
            bottom: -100px;
            right: -100px;
            animation: drift 25s infinite ease-in-out reverse;
        }

        @keyframes drift {

            0%,
            100% {
                transform: translate(0, 0);
            }

            50% {
                transform: translate(30px, -20px);
            }
        }

        .cursor-glow {
            position: fixed;
            width: 700px;
            height: 700px;
            background: radial-gradient(circle, rgba(255, 255, 255, .025) 0%, rgba(255, 255, 255, .008) 35%, transparent 70%);
            border-radius: 50%;
            pointer-events: none;
            z-index: 0;
            top: 0;
            left: 0;
            transform: translate3d(0, 0, 0) translate(-50%, -50%);
            will-change: transform;
            transition: opacity .5s ease;
        }

        /* ── PAGE WRAPPER ─────────────────────────────── */
        .page-wrapper {
            position: relative;
            z-index: 1;
            min-height: 100vh;
            display: flex;
            flex-direction: column;
            align-items: center;
            padding: 3.5rem 1.25rem 4rem;
        }

        /* ── HEADER ───────────────────────────────────── */
        .header {
            text-align: center;
            margin-bottom: 2.5rem;
            width: 100%;
            max-width: 720px;
        }

        .badge {
            display: inline-flex;
            align-items: center;
            gap: .5rem;
            padding: .35rem 1rem;
            border-radius: 9999px;
            background: rgba(255, 255, 255, .04);
            border: 1px solid rgba(255, 255, 255, .06);
            font-size: .68rem;
            font-weight: 500;
            letter-spacing: .06em;
            color: #71717a;
            margin-bottom: 1.25rem;
            text-transform: uppercase;
        }

        .badge-dot {
            width: 6px;
            height: 6px;
            border-radius: 50%;
            background: #52525b;
            animation: pulse-dot 2.5s infinite;
        }

        @keyframes pulse-dot {

            0%,
            100% {
                opacity: 1;
            }

            50% {
                opacity: .3;
            }
        }

        .header h1 {
            font-size: 2.5rem;
            font-weight: 800;
            letter-spacing: -.035em;
            color: #fafafa;
            margin-bottom: .5rem;
            line-height: 1.1;
        }

        .header p {
            color: #71717a;
            font-size: .9rem;
            line-height: 1.6;
        }

        .header p span {
            color: #a1a1aa;
            font-weight: 500;
        }

        /* ── NAVIGATION TABS ──────────────────────────── */
        .nav-tabs {
            display: flex;
            gap: 6px;
            overflow-x: auto;
            padding-bottom: 4px;
            margin-bottom: 1.75rem;
            scrollbar-width: none;
            width: 100%;
            max-width: 720px;
        }

        .nav-tabs::-webkit-scrollbar {
            display: none;
        }

        .nav-tab {
            display: flex;
            align-items: center;
            gap: 7px;
            padding: 8px 18px;
            border-radius: 50px;
            border: 1px solid rgba(255, 255, 255, .06);
            background: rgba(255, 255, 255, .02);
            color: #71717a;
            font-size: .8rem;
            font-weight: 500;
            cursor: pointer;
            white-space: nowrap;
            transition: all .22s ease;
        }

        .nav-tab:hover {
            border-color: rgba(255, 255, 255, .12);
            color: #a1a1aa;
        }

        .nav-tab.active {
            background: rgba(255, 255, 255, .06);
            border-color: rgba(255, 255, 255, .18);
            color: #fafafa;
        }

        .tab-svg {
            width: 14px;
            height: 14px;
            stroke: currentColor;
            stroke-width: 2.2px;
            fill: none;
        }

        /* ── CARD ─────────────────────────────────────── */
        .card {
            width: 100%;
            max-width: 720px;
        }

        .card-inner {
            background: rgba(255, 255, 255, .02);
            backdrop-filter: blur(12px);
            -webkit-backdrop-filter: blur(12px);
            border: 1px solid rgba(255, 255, 255, .06);
            border-radius: 1.1rem;
            padding: 2rem 2.25rem;
            box-shadow: 0 28px 60px -15px rgba(0, 0, 0, .55);
        }

        /* Panel visibility */
        .algo-panel {
            display: none;
        }

        .algo-panel.active {
            display: block;
            animation: fadeIn .35s ease;
        }

        /* Panel header */
        .panel-header {
            display: flex;
            align-items: center;
            gap: 10px;
            margin-bottom: .4rem;
        }

        .panel-icon-wrap {
            width: 34px;
            height: 34px;
            background: rgba(255, 255, 255, .04);
            border: 1px solid rgba(255, 255, 255, .07);
            border-radius: 8px;
            display: flex;
            align-items: center;
            justify-content: center;
            color: #a1a1aa;
            flex-shrink: 0;
        }

        .panel-icon-wrap svg {
            width: 16px;
            height: 16px;
            stroke: currentColor;
            stroke-width: 2.2px;
            fill: none;
        }

        .panel-title {
            font-size: 1.15rem;
            font-weight: 700;
            color: #fafafa;
        }

        .panel-desc {
            font-size: .82rem;
            color: #71717a;
            margin-bottom: 1.25rem;
            line-height: 1.6;
        }

        /* Info box */
        .info-box {
            background: rgba(255, 255, 255, .015);
            border: 1px solid rgba(255, 255, 255, .05);
            border-radius: .75rem;
            padding: .9rem 1.1rem;
            font-size: .79rem;
            color: #a1a1aa;
            margin-bottom: 1.4rem;
            line-height: 1.7;
        }

        .info-box strong {
            color: #d4d4d8;
        }

        .info-box code {
            font-family: 'JetBrains Mono', monospace;
            background: rgba(255, 255, 255, .06);
            padding: 1px 5px;
            border-radius: 4px;
            font-size: .78rem;
            color: #e4e4e7;
        }

        /* ── TWO-COLUMN FORM GRID ─────────────────────── */
        .form-row {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 1.1rem;
            margin-bottom: 1.1rem;
        }

        /* ── FORM ELEMENTS ────────────────────────────── */
        .form-group {
            display: flex;
            flex-direction: column;
            margin-bottom: 1.1rem;
        }

        .form-label {
            font-size: .64rem;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: .1em;
            color: #52525b;
            margin-bottom: .45rem;
            display: block;
        }

        .form-label span {
            color: #ef4444;
            margin-left: 2px;
        }

        .form-label small {
            text-transform: none;
            font-weight: 400;
            color: #3f3f46;
        }

        .form-input,
        textarea,
        select {
            width: 100%;
            padding: .82rem 1rem;
            background: rgba(255, 255, 255, .025);
            border: 1px solid rgba(255, 255, 255, .08);
            border-radius: .75rem;
            color: #fafafa;
            font-family: inherit;
            font-size: .9rem;
            outline: none;
            transition: border-color .25s ease, background .25s ease, box-shadow .25s ease;
        }

        .form-input:focus,
        textarea:focus,
        select:focus {
            border-color: rgba(255, 255, 255, .22);
            background: rgba(255, 255, 255, .04);
            box-shadow: 0 0 0 3px rgba(255, 255, 255, .035);
        }

        .form-input::placeholder,
        textarea::placeholder {
            color: #3f3f46;
        }

        textarea {
            font-family: 'JetBrains Mono', monospace;
            min-height: 108px;
            resize: vertical;
            font-size: .82rem;
            line-height: 1.65;
        }

        textarea.key-textarea {
            min-height: 130px;
        }

        /* ── MODE SELECTOR (radio pills) ──────────────── */
        .mode-selector {
            display: flex;
            gap: 8px;
            margin-bottom: 1.25rem;
            flex-wrap: wrap;
        }

        .mode-selector input[type=radio] {
            display: none;
        }

        .mode-selector label {
            display: flex;
            align-items: center;
            gap: 6px;
            padding: 8px 18px;
            border-radius: 50px;
            border: 1px solid rgba(255, 255, 255, .06);
            background: rgba(255, 255, 255, .02);
            color: #71717a;
            font-size: .8rem;
            font-weight: 500;
            cursor: pointer;
            transition: all .22s ease;
        }

        .mode-selector input[type=radio]:checked+label {
            background: rgba(255, 255, 255, .06);
            border-color: rgba(255, 255, 255, .18);
            color: #fafafa;
        }

        .mode-selector label:hover {
            border-color: rgba(255, 255, 255, .12);
            color: #a1a1aa;
        }

        /* ── BUTTONS ──────────────────────────────────── */
        .btn-row {
            display: flex;
            gap: 10px;
            flex-wrap: wrap;
            margin-top: .75rem;
        }

        .btn-submit {
            padding: .82rem 1.6rem;
            background: #18181b;
            color: #fafafa;
            font-family: inherit;
            font-size: .875rem;
            font-weight: 500;
            border: 1px solid rgba(255, 255, 255, .1);
            border-radius: .75rem;
            cursor: pointer;
            display: inline-flex;
            align-items: center;
            justify-content: center;
            gap: 8px;
            transition: all .25s ease;
            flex: 1;
        }

        .btn-submit:hover {
            background: #27272a;
            transform: translateY(-1px);
            box-shadow: 0 4px 14px rgba(0, 0, 0, .35);
        }

        .btn-submit:active {
            transform: translateY(0);
        }

        .btn-reset {
            padding: .82rem 1.25rem;
            background: rgba(255, 255, 255, .02);
            border: 1px solid rgba(255, 255, 255, .05);
            color: #71717a;
            border-radius: .75rem;
            font-family: inherit;
            font-size: .875rem;
            font-weight: 500;
            cursor: pointer;
            transition: all .2s;
        }

        .btn-reset:hover {
            background: rgba(255, 255, 255, .05);
            color: #a1a1aa;
        }

        /* ── RESULT AREA ──────────────────────────────── */
        .result-section {
            margin-top: 1.5rem;
            animation: fadeIn .35s ease;
        }

        .divider {
            display: flex;
            align-items: center;
            gap: 1rem;
            margin-bottom: 1.25rem;
        }

        .divider-line {
            flex: 1;
            height: 1px;
            background: rgba(255, 255, 255, .06);
        }

        .divider-text {
            font-size: .63rem;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: .1em;
            color: #52525b;
        }

        .result-header {
            display: flex;
            align-items: center;
            justify-content: space-between;
            margin-bottom: .5rem;
        }

        .result-label {
            font-size: .63rem;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: .1em;
            color: #71717a;
        }

        .btn-copy {
            background: rgba(255, 255, 255, .04);
            border: 1px solid rgba(255, 255, 255, .07);
            color: #a1a1aa;
            font-size: .72rem;
            font-family: inherit;
            padding: 4px 12px;
            border-radius: 6px;
            cursor: pointer;
            transition: all .2s;
        }

        .btn-copy:hover {
            background: rgba(255, 255, 255, .09);
            color: #fafafa;
        }

        .result-box {
            background: rgba(0, 0, 0, .32);
            border: 1px solid rgba(255, 255, 255, .06);
            border-radius: .75rem;
            padding: 1rem 1.1rem;
            font-family: 'JetBrains Mono', monospace;
            font-size: .8rem;
            color: #fafafa;
            word-break: break-all;
            white-space: pre-wrap;
            line-height: 1.65;
            max-height: 220px;
            overflow-y: auto;
        }

        /* Highlighted result (SHA-256) */
        .result-box-highlighted {
            border-color: rgba(255, 255, 255, .1);
            background: rgba(255, 255, 255, .025);
        }

        /* ── ERROR / SUCCESS BOXES ────────────────────── */
        .error-box,
        .success-box {
            display: flex;
            align-items: center;
            gap: .625rem;
            padding: .78rem 1rem;
            margin-top: 1.25rem;
            border-radius: .75rem;
            font-size: .82rem;
            font-weight: 500;
            animation: fadeIn .3s ease;
        }

        .error-box svg,
        .success-box svg {
            width: 16px;
            height: 16px;
            flex-shrink: 0;
        }

        .error-box {
            background: rgba(239, 68, 68, .06);
            border: 1px solid rgba(239, 68, 68, .14);
            color: #fca5a5;
        }

        .success-box {
            background: rgba(34, 197, 94, .05);
            border: 1px solid rgba(34, 197, 94, .12);
            color: #86efac;
        }

        /* ── STATUS BADGE (verify) ────────────────────── */
        .status-badge-wrap {
            display: flex;
            justify-content: center;
            margin: .5rem 0 1rem;
        }

        .status-badge {
            display: inline-flex;
            align-items: center;
            gap: .5rem;
            padding: .5rem 1.5rem;
            border-radius: 9999px;
            font-size: .78rem;
            font-weight: 600;
        }

        .status-badge svg {
            width: 14px;
            height: 14px;
            flex-shrink: 0;
        }

        .status-valid {
            background: rgba(34, 197, 94, .06);
            border: 1px solid rgba(34, 197, 94, .15);
            color: #86efac;
        }

        .status-invalid {
            background: rgba(239, 68, 68, .06);
            border: 1px solid rgba(239, 68, 68, .15);
            color: #fca5a5;
        }

        /* Hide HTML5 number input spinners (gambar 2) */
        input[type=number]::-webkit-outer-spin-button,
        input[type=number]::-webkit-inner-spin-button {
            -webkit-appearance: none;
            margin: 0;
        }

        input[type=number] {
            -moz-appearance: textfield;
        }

        /* ── FOOTER ───────────────────────────────────── */
        .footer {
            margin-top: 3rem;
            text-align: center;
            width: 100%;
        }

        .footer-line {
            width: 40px;
            height: 1px;
            background: rgba(255, 255, 255, .08);
            margin: 0 auto 1.25rem;
        }

        /* Social Media Buttons (gambar 3) */
        .footer-socials {
            display: flex;
            justify-content: center;
            gap: 12px;
            margin-bottom: 1.25rem;
        }

        .social-btn {
            display: flex;
            align-items: center;
            justify-content: center;
            width: 42px;
            height: 42px;
            border-radius: 10px;
            background: rgba(255, 255, 255, 0.03);
            border: 1px solid rgba(255, 255, 255, 0.06);
            color: #a1a1aa;
            transition: all 0.22s ease;
            text-decoration: none;
        }

        .social-btn:hover {
            background: rgba(255, 255, 255, 0.08);
            border-color: rgba(255, 255, 255, 0.18);
            color: #fafafa;
            transform: translateY(-2px);
            box-shadow: 0 4px 12px rgba(0, 0, 0, 0.35);
        }

        .social-btn svg {
            width: 18px;
            height: 18px;
            stroke: currentColor;
            stroke-width: 2;
            fill: none;
        }

        .footer-name {
            font-size: .875rem;
            font-weight: 700;
            color: #e4e4e7;
            margin-bottom: .15rem;
            letter-spacing: 0.05em;
            text-transform: uppercase;
        }

        .footer-sub {
            font-size: .75rem;
            color: #52525b;
            margin-bottom: 1rem;
        }

        .footer-copy {
            font-size: .7rem;
            color: #3f3f46;
            letter-spacing: .02em;
            text-transform: uppercase;
        }

        /* ── COPY TOAST ───────────────────────────────── */
        #copy-toast {
            position: fixed;
            bottom: 24px;
            right: 24px;
            background: #18181b;
            border: 1px solid rgba(255, 255, 255, .09);
            box-shadow: 0 4px 20px rgba(0, 0, 0, .45);
            color: #e4e4e7;
            padding: 10px 18px;
            border-radius: 8px;
            font-size: .8rem;
            font-weight: 500;
            opacity: 0;
            transform: translateY(10px);
            transition: all .25s cubic-bezier(.4, 0, .2, 1);
            z-index: 9999;
            pointer-events: none;
        }

        #copy-toast.show {
            opacity: 1;
            transform: translateY(0);
        }

        /* ── ANIMATIONS ───────────────────────────────── */
        @keyframes fadeIn {
            from {
                opacity: 0;
                transform: translateY(8px);
            }

            to {
                opacity: 1;
                transform: translateY(0);
            }
        }

        /* ── MOBILE NAV STYLES ────────────────────────── */
        .mobile-nav-container {
            display: none;
            width: 100%;
            max-width: 720px;
            margin-bottom: 1.25rem;
            position: relative;
            z-index: 100;
        }

        .mobile-menu-toggle {
            width: 100%;
            display: flex;
            align-items: center;
            justify-content: space-between;
            padding: 0.85rem 1.25rem;
            background: rgba(255, 255, 255, 0.03);
            backdrop-filter: blur(12px);
            -webkit-backdrop-filter: blur(12px);
            border: 1px solid rgba(255, 255, 255, 0.08);
            border-radius: 50px;
            color: #fafafa;
            font-family: inherit;
            font-size: 0.85rem;
            font-weight: 600;
            cursor: pointer;
            transition: all 0.25s cubic-bezier(0.4, 0, 0.2, 1);
            box-shadow: 0 4px 20px rgba(0, 0, 0, 0.2);
        }

        .mobile-menu-toggle:hover,
        .mobile-menu-toggle:focus {
            background: rgba(255, 255, 255, 0.06);
            border-color: rgba(255, 255, 255, 0.15);
        }

        .mobile-menu-toggle .toggle-left {
            display: flex;
            align-items: center;
            gap: 12px;
        }

        .hamburger-icon {
            width: 16px;
            height: 16px;
            stroke: currentColor;
            stroke-width: 2.2;
            stroke-linecap: round;
            fill: none;
            transition: transform 0.3s ease;
        }

        .hamburger-icon line {
            transition: transform 0.3s ease, opacity 0.2s ease;
        }

        /* Animate Hamburger to X when open */
        .mobile-menu-toggle.menu-open .hamburger-icon .line-1 {
            transform: translateY(6px) rotate(45deg);
            transform-origin: center;
        }

        .mobile-menu-toggle.menu-open .hamburger-icon .line-2 {
            opacity: 0;
        }

        .mobile-menu-toggle.menu-open .hamburger-icon .line-3 {
            transform: translateY(-6px) rotate(-45deg);
            transform-origin: center;
        }

        .chevron-icon {
            width: 16px;
            height: 16px;
            stroke: #71717a;
            stroke-width: 2.2;
            stroke-linecap: round;
            stroke-linejoin: round;
            fill: none;
            transition: transform 0.3s cubic-bezier(0.4, 0, 0.2, 1);
        }

        .mobile-menu-toggle.menu-open .chevron-icon {
            transform: rotate(180deg);
            stroke: #fafafa;
        }

        /* ── RESPONSIVE ───────────────────────────────── */
        @media (max-width: 768px) {
            .page-wrapper {
                padding: 2.5rem 1rem 3rem;
            }

            .header h1 {
                font-size: 2rem;
            }

            .card-inner {
                padding: 1.5rem 1.25rem;
            }

            .form-row {
                grid-template-columns: 1fr;
                gap: .9rem;
            }

            .mobile-nav-container {
                display: flex;
            }

            .nav-tabs {
                display: none;
                flex-direction: column;
                position: absolute;
                top: calc(100% + 8px);
                left: 0;
                right: 0;
                background: rgba(15, 15, 17, 0.95);
                backdrop-filter: blur(20px);
                -webkit-backdrop-filter: blur(20px);
                border: 1px solid rgba(255, 255, 255, 0.08);
                border-radius: 16px;
                padding: 8px;
                box-shadow: 0 15px 35px -5px rgba(0, 0, 0, 0.7);
                z-index: 100;
                gap: 4px;
                animation: slideDown 0.25s cubic-bezier(0.16, 1, 0.3, 1);
                overflow-x: hidden;
            }

            .nav-tabs.open {
                display: flex;
            }

            .nav-tab {
                width: 100%;
                justify-content: flex-start;
                padding: 10px 16px;
                border-radius: 10px;
                background: transparent;
                border: 1px solid transparent;
            }

            .nav-tab.active {
                background: rgba(255, 255, 255, 0.06);
                border-color: rgba(255, 255, 255, 0.12);
                color: #fafafa;
            }
        }

        @media (max-width: 480px) {
            .header h1 {
                font-size: 1.7rem;
            }

            .card-inner {
                padding: 1.25rem 1rem;
            }

            .btn-row {
                flex-direction: column;
            }

            .btn-submit {
                flex: unset;
            }
        }

        @keyframes slideDown {
            from {
                opacity: 0;
                transform: translateY(-8px);
            }

            to {
                opacity: 1;
                transform: translateY(0);
            }
        }
    </style>
</head>

<body>

    <div class="ambient-glow glow-1"></div>
    <div class="ambient-glow glow-2"></div>
    <div id="cursor-glow" class="cursor-glow"></div>
    <div id="copy-toast"></div>

    <div class="page-wrapper">

        <!-- ═══ HEADER ════════════════════════════════════════════════════════ -->
        <header class="header">
            <div class="badge">
                <span class="badge-dot"></span>
                KRIPTOGRAFI
            </div>
            <h1>Proyek PjBL (OBE)</h1>
            <p>kriptografi <span>Tugas 8 PjBL (OBE)</span></p>
        </header>

        <!-- ═══ NAVIGATION WRAPPER (Saves mobile alignment) ══════════════════ -->
        <div class="mobile-nav-wrapper" style="position: relative; width: 100%; max-width: 720px; z-index: 100;">
            <!-- ═══ MOBILE NAVIGATION TOGGLE ════════════════════════════════════ -->
            <div class="mobile-nav-container">
                <button class="mobile-menu-toggle" id="mobileMenuToggle" type="button">
                    <div class="toggle-left">
                        <svg class="hamburger-icon" viewBox="0 0 24 24">
                            <line x1="4" y1="6" x2="20" y2="6" class="line-1"></line>
                            <line x1="4" y1="12" x2="20" y2="12" class="line-2"></line>
                            <line x1="4" y1="18" x2="20" y2="18" class="line-3"></line>
                        </svg>
                        <span id="active-feature-label">Pilih Fitur Kriptografi</span>
                    </div>
                    <svg class="chevron-icon" viewBox="0 0 24 24">
                        <polyline points="6 9 12 15 18 9"></polyline>
                    </svg>
                </button>
            </div>

            <!-- ═══ NAVIGATION TABS ═══════════════════════════════════════════════ -->
            <nav class="nav-tabs" id="navTabs">
                <button
                    class="nav-tab <?= (!isset($post['algoritma']) || $post['algoritma'] === 'hash') ? 'active' : '' ?>"
                    data-target="panel-hash" type="button">
                    <svg class="tab-svg" viewBox="0 0 24 24">
                        <path d="M4 9h16M4 15h16M9 4v16M15 4v16" />
                    </svg>
                    SHA-256
                </button>
                <button
                    class="nav-tab <?= (isset($post['algoritma']) && $post['algoritma'] === 'xor') ? 'active' : '' ?>"
                    data-target="panel-xor" type="button">
                    <svg class="tab-svg" viewBox="0 0 24 24">
                        <path
                            d="M8 9l3 3-3 3m5 0h3M5 20h14a2 2 0 002-2V6a2 2 0 00-2-2H5a2 2 0 00-2 2v12a2 2 0 002 2z" />
                    </svg>
                    XOR Cipher
                </button>
                <button
                    class="nav-tab <?= (isset($post['algoritma']) && $post['algoritma'] === 'caesar') ? 'active' : '' ?>"
                    data-target="panel-caesar" type="button">
                    <svg class="tab-svg" viewBox="0 0 24 24">
                        <path
                            d="M3 5h12M9 3v2m1.048 9.5A18.022 18.022 0 016.412 9m6.088 9h7M11 21l5-10 5 10M12.751 5C11.783 10.77 8.07 15.61 3 18.129" />
                    </svg>
                    Caesar Cipher
                </button>
                <button
                    class="nav-tab <?= (isset($post['algoritma']) && $post['algoritma'] === 'rsa') ? 'active' : '' ?>"
                    data-target="panel-rsa" type="button">
                    <svg class="tab-svg" viewBox="0 0 24 24">
                        <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
                        <path d="M7 11V7a5 5 0 0 1 10 0v4" />
                    </svg>
                    RSA OpenSSL
                </button>
                <button
                    class="nav-tab <?= (isset($post['algoritma']) && $post['algoritma'] === 'signature') ? 'active' : '' ?>"
                    data-target="panel-signature" type="button">
                    <svg class="tab-svg" viewBox="0 0 24 24">
                        <path d="M12 20h9M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z" />
                    </svg>
                    Digital Signature
                </button>
            </nav>
        </div>

        <!-- ═══ MAIN CARD ═════════════════════════════════════════════════════ -->
        <main class="card">
            <div class="card-inner">

                <!-- ════════════════════════════════════════════════════════════
                     PANEL 1 — SHA-256 HASHING
                ════════════════════════════════════════════════════════════ -->
                <section
                    class="algo-panel <?= (!isset($post['algoritma']) || $post['algoritma'] === 'hash') ? 'active' : '' ?>"
                    id="panel-hash">
                    <div class="panel-header">
                        <div class="panel-icon-wrap">
                            <svg viewBox="0 0 24 24">
                                <path d="M4 9h16M4 15h16M9 4v16M15 4v16" />
                            </svg>
                        </div>
                        <h2 class="panel-title">SHA-256 Hashing</h2>
                    </div>
                    <p class="panel-desc"> Fungsi hash satu arah (one-way). dipakai untuk verifikasi integritas data</p>

                    <div class="info-box">
                        <strong>Konsep:</strong> SHA-256 menghasilkan string 64 karakter hex dari input apapun.
                        Ubah 1 karakter saja, seluruh hash berubah total.
                    </div>

                    <form method="POST" action="">
                        <input type="hidden" name="algoritma" value="hash">
                        <div class="form-group">
                            <label class="form-label" for="hash_pesan">Teks Input <span>*</span></label>
                            <textarea id="hash_pesan" name="pesan"
                                placeholder="Ketik teks yang ingin di-hash..."><?= htmlspecialchars($post['pesan'] ?? '') ?></textarea>
                        </div>
                        <div class="btn-row">
                            <button type="submit" class="btn-submit">
                                <svg style="width:15px;height:15px;stroke:currentColor;stroke-width:2.2;fill:none;"
                                    viewBox="0 0 24 24">
                                    <path d="M4 9h16M4 15h16M9 4v16M15 4v16" />
                                </svg>
                                Generate SHA-256
                            </button>
                            <button type="reset" class="btn-reset">Reset</button>
                        </div>
                    </form>

                    <?php if (isset($post['algoritma']) && $post['algoritma'] === 'hash'): ?>
                        <div class="result-section">
                            <?php if ($pesan_error): ?>
                                <div class="error-box">
                                    <svg fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24">
                                        <circle cx="12" cy="12" r="10" />
                                        <line x1="12" y1="8" x2="12" y2="12" />
                                        <line x1="12" y1="16" x2="12.01" y2="16" />
                                    </svg>
                                    <span><?= htmlspecialchars($pesan_error) ?></span>
                                </div>
                            <?php endif; ?>
                            <?php if ($pesan_sukses && $hasil_akhir): ?>
                                <div class="success-box">
                                    <svg fill="none" stroke="currentColor" stroke-width="2.5" viewBox="0 0 24 24">
                                        <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14" />
                                        <polyline points="22 4 12 14.01 9 11.01" />
                                    </svg>
                                    <span><?= htmlspecialchars($pesan_sukses) ?></span>
                                </div>
                                <div class="result-header" style="margin-top:1rem;">
                                    <span class="result-label">Hasil SHA-256</span>
                                    <button class="btn-copy" onclick="copyText('hash_out')">Salin</button>
                                </div>
                                <div class="result-box result-box-highlighted" id="hash_out">
                                    <?= htmlspecialchars($hasil_akhir) ?></div>
                                <div class="info-box" style="margin-top:1rem;">
                                    Panjang hash: <?= strlen($hasil_akhir) ?> karakter (256 bit = 32 byte)
                                </div>
                            <?php endif; ?>
                        </div>
                    <?php endif; ?>
                </section>

                <!-- ════════════════════════════════════════════════════════════
                     PANEL 2 — XOR CIPHER
                ════════════════════════════════════════════════════════════ -->
                <section
                    class="algo-panel <?= (isset($post['algoritma']) && $post['algoritma'] === 'xor') ? 'active' : '' ?>"
                    id="panel-xor">
                    <div class="panel-header">
                        <div class="panel-icon-wrap">
                            <svg viewBox="0 0 24 24">
                                <path
                                    d="M8 9l3 3-3 3m5 0h3M5 20h14a2 2 0 002-2V6a2 2 0 00-2-2H5a2 2 0 00-2 2v12a2 2 0 002 2z" />
                            </svg>
                        </div>
                        <h2 class="panel-title">XOR Cipher</h2>
                    </div>
                    <p class="panel-desc">Operasi XOR bitwise bersifat involusi: kunci yang sama dipakai untuk enkripsi
                        maupun dekripsi</p>

                    <div class="info-box">
                        <strong>Enkripsi:</strong> <code>bin2hex(pesan XOR kunci)</code> &rarr; output hex<br>
                        <strong>Dekripsi:</strong> <code>hex2bin(hex) XOR kunci</code> &rarr; plaintext<br>
                    </div>

                    <form method="POST" action="">
                        <input type="hidden" name="algoritma" value="xor">
                        <div class="mode-selector">
                            <input type="radio" id="xor_enc" name="mode" value="enkripsi" <?= (!isset($post['mode']) || $post['mode'] === 'enkripsi' || ($post['algoritma'] ?? '') !== 'xor') ? 'checked' : '' ?>>
                            <label for="xor_enc">Enkripsi</label>
                            <input type="radio" id="xor_dec" name="mode" value="dekripsi" <?= (isset($post['mode']) && $post['mode'] === 'dekripsi' && ($post['algoritma'] ?? '') === 'xor') ? 'checked' : '' ?>>
                            <label for="xor_dec">Dekripsi</label>
                        </div>

                        <div class="form-row">
                            <div class="form-group" style="margin-bottom:0;">
                                <label class="form-label" for="xor_pesan">Pesan <span>*</span> <small>(hex untuk
                                        dekripsi)</small></label>
                                <textarea id="xor_pesan" name="pesan"
                                    placeholder="Enkripsi: teks biasa | Dekripsi: hex string"><?= htmlspecialchars(($post['algoritma'] ?? '') === 'xor' ? ($post['pesan'] ?? '') : '') ?></textarea>
                            </div>
                            <div class="form-group" style="margin-bottom:0;">
                                <label class="form-label" for="xor_kunci">Kunci <span>*</span></label>
                                <input type="text" id="xor_kunci" name="kunci"
                                    value="<?= htmlspecialchars(($post['algoritma'] ?? '') === 'xor' ? ($post['kunci'] ?? '') : '') ?>"
                                    class="form-input" placeholder="Contoh: rahasia">
                            </div>
                        </div>

                        <div class="btn-row">
                            <button type="submit" class="btn-submit">
                                <svg style="width:15px;height:15px;stroke:currentColor;stroke-width:2.2;fill:none;"
                                    viewBox="0 0 24 24">
                                    <path
                                        d="M8 9l3 3-3 3m5 0h3M5 20h14a2 2 0 002-2V6a2 2 0 00-2-2H5a2 2 0 00-2 2v12a2 2 0 002 2z" />
                                </svg>
                                Proses XOR
                            </button>
                            <button type="reset" class="btn-reset">Reset</button>
                        </div>
                    </form>

                    <?php if (isset($post['algoritma']) && $post['algoritma'] === 'xor'): ?>
                        <div class="result-section">
                            <?php if ($pesan_error): ?>
                                <div class="error-box">
                                    <svg fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24">
                                        <circle cx="12" cy="12" r="10" />
                                        <line x1="12" y1="8" x2="12" y2="12" />
                                        <line x1="12" y1="16" x2="12.01" y2="16" />
                                    </svg>
                                    <span><?= htmlspecialchars($pesan_error) ?></span>
                                </div>
                            <?php endif; ?>
                            <?php if ($pesan_sukses && $hasil_akhir): ?>
                                <div class="success-box">
                                    <svg fill="none" stroke="currentColor" stroke-width="2.5" viewBox="0 0 24 24">
                                        <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14" />
                                        <polyline points="22 4 12 14.01 9 11.01" />
                                    </svg>
                                    <span><?= htmlspecialchars($pesan_sukses) ?></span>
                                </div>
                                <div class="result-header" style="margin-top:1rem;">
                                    <span class="result-label">Hasil XOR
                                        (<?= strtoupper(htmlspecialchars($post['mode'])) ?>)</span>
                                    <button class="btn-copy" onclick="copyText('xor_out')">Salin</button>
                                </div>
                                <div class="result-box" id="xor_out"><?= htmlspecialchars($hasil_akhir) ?></div>
                            <?php endif; ?>
                        </div>
                    <?php endif; ?>
                </section>

                <!-- ════════════════════════════════════════════════════════════
                     PANEL 3 — CAESAR CIPHER
                ════════════════════════════════════════════════════════════ -->
                <section
                    class="algo-panel <?= (isset($post['algoritma']) && $post['algoritma'] === 'caesar') ? 'active' : '' ?>"
                    id="panel-caesar">
                    <div class="panel-header">
                        <div class="panel-icon-wrap">
                            <svg viewBox="0 0 24 24">
                                <path
                                    d="M3 5h12M9 3v2m1.048 9.5A18.022 18.022 0 016.412 9m6.088 9h7M11 21l5-10 5 10M12.751 5C11.783 10.77 8.07 15.61 3 18.129" />
                            </svg>
                        </div>
                        <h2 class="panel-title">Caesar Cipher</h2>
                    </div>
                    <p class="panel-desc">Setiap huruf digeser sebesar N posisi dalam alfabet (mod 26).</p>

                    <div class="info-box">
                        <strong>Enkripsi:</strong> <code>(ord(c) - 65 + shift) mod 26 + 65</code><br>
                        <strong>Dekripsi:</strong> Geser negatif (balik arah) dengan shift yang sama.<br>
                        <strong>Prinsip:</strong> Huruf besar/kecil ditangani terpisah. Non-huruf tidak digeser.
                    </div>

                    <form method="POST" action="">
                        <input type="hidden" name="algoritma" value="caesar">
                        <div class="mode-selector">
                            <input type="radio" id="cs_enc" name="mode" value="enkripsi" <?= (!isset($post['mode']) || $post['mode'] === 'enkripsi' || ($post['algoritma'] ?? '') !== 'caesar') ? 'checked' : '' ?>>
                            <label for="cs_enc">Enkripsi</label>
                            <input type="radio" id="cs_dec" name="mode" value="dekripsi" <?= (isset($post['mode']) && $post['mode'] === 'dekripsi' && ($post['algoritma'] ?? '') === 'caesar') ? 'checked' : '' ?>>
                            <label for="cs_dec">Dekripsi</label>
                        </div>

                        <div class="form-row">
                            <div class="form-group" style="margin-bottom:0;">
                                <label class="form-label" for="cs_pesan">Pesan <span>*</span></label>
                                <textarea id="cs_pesan" name="pesan"
                                    placeholder="Contoh: Hello World"><?= htmlspecialchars(($post['algoritma'] ?? '') === 'caesar' ? ($post['pesan'] ?? '') : '') ?></textarea>
                            </div>
                            <div class="form-group" style="margin-bottom:0;">
                                <label class="form-label" for="cs_kunci">Shift (Kunci Integer) <span>*</span></label>
                                <input type="number" id="cs_kunci" name="kunci"
                                    value="<?= htmlspecialchars(($post['algoritma'] ?? '') === 'caesar' ? ($post['kunci'] ?? '3') : '3') ?>"
                                    class="form-input" placeholder="3" min="-25" max="25">
                            </div>
                        </div>

                        <div class="btn-row">
                            <button type="submit" class="btn-submit">
                                <svg style="width:15px;height:15px;stroke:currentColor;stroke-width:2.2;fill:none;"
                                    viewBox="0 0 24 24">
                                    <path
                                        d="M3 5h12M9 3v2m1.048 9.5A18.022 18.022 0 016.412 9m6.088 9h7M11 21l5-10 5 10M12.751 5C11.783 10.77 8.07 15.61 3 18.129" />
                                </svg>
                                Proses Caesar
                            </button>
                            <button type="reset" class="btn-reset">Reset</button>
                        </div>
                    </form>

                    <?php if (isset($post['algoritma']) && $post['algoritma'] === 'caesar'): ?>
                        <div class="result-section">
                            <?php if ($pesan_error): ?>
                                <div class="error-box">
                                    <svg fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24">
                                        <circle cx="12" cy="12" r="10" />
                                        <line x1="12" y1="8" x2="12" y2="12" />
                                        <line x1="12" y1="16" x2="12.01" y2="16" />
                                    </svg>
                                    <span><?= htmlspecialchars($pesan_error) ?></span>
                                </div>
                            <?php endif; ?>
                            <?php if ($pesan_sukses && $hasil_akhir !== ''): ?>
                                <div class="success-box">
                                    <svg fill="none" stroke="currentColor" stroke-width="2.5" viewBox="0 0 24 24">
                                        <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14" />
                                        <polyline points="22 4 12 14.01 9 11.01" />
                                    </svg>
                                    <span><?= htmlspecialchars($pesan_sukses) ?></span>
                                </div>
                                <div class="result-header" style="margin-top:1rem;">
                                    <span class="result-label">Hasil Caesar
                                        (<?= strtoupper(htmlspecialchars($post['mode'])) ?>)</span>
                                    <button class="btn-copy" onclick="copyText('caesar_out')">Salin</button>
                                </div>
                                <div class="result-box" id="caesar_out"><?= htmlspecialchars($hasil_akhir) ?></div>
                            <?php endif; ?>
                        </div>
                    <?php endif; ?>
                </section>

                <!-- ════════════════════════════════════════════════════════════
                     PANEL 4 — RSA OPENSSL
                ════════════════════════════════════════════════════════════ -->
                <section
                    class="algo-panel <?= (isset($post['algoritma']) && $post['algoritma'] === 'rsa') ? 'active' : '' ?>"
                    id="panel-rsa">
                    <div class="panel-header">
                        <div class="panel-icon-wrap">
                            <svg viewBox="0 0 24 24">
                                <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
                                <path d="M7 11V7a5 5 0 0 1 10 0v4" />
                            </svg>
                        </div>
                        <h2 class="panel-title">RSA OpenSSL</h2>
                    </div>
                    <p class="panel-desc">Kriptografi asimetris: Public Key untuk enkripsi, Private Key untuk dekripsi.
                    </p>

                    <div class="info-box">
                        <strong>1. Generate:</strong> Bangkitkan keypair RSA 2048-bit.<br>
                        <strong>2. Enkripsi:</strong> Gunakan Public Key &rarr; output Base64.<br>
                        <strong>3. Dekripsi:</strong> Gunakan Private Key &larr; input Base64.<br>
                        <strong>Prinsip:</strong> Berbasis kesulitan memfaktorkan bilangan prima raksasa.
                    </div>

                    <form method="POST" action="">
                        <input type="hidden" name="algoritma" value="rsa">
                        <div class="mode-selector">
                            <input type="radio" id="rsa_gen" name="mode" value="generate" <?= (!isset($post['mode']) || $post['mode'] === 'generate' || ($post['algoritma'] ?? '') !== 'rsa') ? 'checked' : '' ?>>
                            <label for="rsa_gen">Generate Keypair</label>
                            <input type="radio" id="rsa_enc" name="mode" value="enkripsi" <?= (isset($post['mode']) && $post['mode'] === 'enkripsi' && ($post['algoritma'] ?? '') === 'rsa') ? 'checked' : '' ?>>
                            <label for="rsa_enc">Enkripsi</label>
                            <input type="radio" id="rsa_dec" name="mode" value="dekripsi" <?= (isset($post['mode']) && $post['mode'] === 'dekripsi' && ($post['algoritma'] ?? '') === 'rsa') ? 'checked' : '' ?>>
                            <label for="rsa_dec">Dekripsi</label>
                        </div>

                        <div class="form-group" id="rsa_pesan_group">
                            <label class="form-label" for="rsa_pesan">Pesan <span>*</span> <small
                                    id="rsa_pesan_hint">(teks untuk enkripsi / Base64 untuk dekripsi)</small></label>
                            <textarea id="rsa_pesan" name="pesan"
                                placeholder="Teks plaintext atau ciphertext Base64..."><?= htmlspecialchars(($post['algoritma'] ?? '') === 'rsa' ? ($post['pesan'] ?? '') : '') ?></textarea>
                        </div>

                        <div class="form-group" id="rsa_kunci_group">
                            <label class="form-label" for="rsa_kunci">Kunci PEM <span>*</span> <small
                                    id="rsa_kunci_hint">(Public Key untuk enkripsi / Private Key untuk
                                    dekripsi)</small></label>
                            <textarea id="rsa_kunci" name="kunci" class="key-textarea"
                                placeholder="Paste -----BEGIN PUBLIC KEY----- atau -----BEGIN RSA PRIVATE KEY----- di sini..."><?= htmlspecialchars(($post['algoritma'] ?? '') === 'rsa' ? ($post['kunci'] ?? '') : '') ?></textarea>
                        </div>

                        <div class="btn-row">
                            <button type="submit" class="btn-submit" id="rsa_btn">
                                <svg style="width:15px;height:15px;stroke:currentColor;stroke-width:2.2;fill:none;"
                                    viewBox="0 0 24 24">
                                    <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
                                    <path d="M7 11V7a5 5 0 0 1 10 0v4" />
                                </svg>
                                Generate Keypair RSA 2048-bit
                            </button>
                            <button type="reset" class="btn-reset">Reset</button>
                        </div>
                    </form>

                    <?php if (isset($post['algoritma']) && $post['algoritma'] === 'rsa'): ?>
                        <div class="result-section">
                            <?php if ($pesan_error): ?>
                                <div class="error-box">
                                    <svg fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24">
                                        <circle cx="12" cy="12" r="10" />
                                        <line x1="12" y1="8" x2="12" y2="12" />
                                        <line x1="12" y1="16" x2="12.01" y2="16" />
                                    </svg>
                                    <span><?= htmlspecialchars($pesan_error) ?></span>
                                </div>
                            <?php endif; ?>
                            <?php if ($pesan_sukses): ?>
                                <div class="success-box">
                                    <svg fill="none" stroke="currentColor" stroke-width="2.5" viewBox="0 0 24 24">
                                        <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14" />
                                        <polyline points="22 4 12 14.01 9 11.01" />
                                    </svg>
                                    <span><?= htmlspecialchars($pesan_sukses) ?></span>
                                </div>
                            <?php endif; ?>
                            <?php if (!empty($data_tambahan['public']) && !empty($data_tambahan['private'])): ?>
                                <div class="result-header" style="margin-top:1rem;">
                                    <span class="result-label">Public Key (Untuk Enkripsi)</span>
                                    <button class="btn-copy" onclick="copyText('rsa_pub_out')">Salin Public Key</button>
                                </div>
                                <div class="result-box" id="rsa_pub_out"><?= htmlspecialchars($data_tambahan['public']) ?></div>
                                <div style="height:.9rem;"></div>
                                <div class="result-header">
                                    <span class="result-label">Private Key (Rahasia — Untuk Dekripsi)</span>
                                    <button class="btn-copy" onclick="copyText('rsa_priv_out')">Salin Private Key</button>
                                </div>
                                <div class="result-box" id="rsa_priv_out"><?= htmlspecialchars($data_tambahan['private']) ?>
                                </div>
                            <?php elseif ($hasil_akhir): ?>
                                <div class="result-header" style="margin-top:1rem;">
                                    <span class="result-label">Hasil RSA
                                        (<?= strtoupper(htmlspecialchars($post['mode'])) ?>)</span>
                                    <button class="btn-copy" onclick="copyText('rsa_out')">Salin</button>
                                </div>
                                <div class="result-box" id="rsa_out"><?= htmlspecialchars($hasil_akhir) ?></div>
                            <?php endif; ?>
                        </div>
                    <?php endif; ?>
                </section>

                <!-- ════════════════════════════════════════════════════════════
                     PANEL 5 — DIGITAL SIGNATURE
                ════════════════════════════════════════════════════════════ -->
                <section
                    class="algo-panel <?= (isset($post['algoritma']) && $post['algoritma'] === 'signature') ? 'active' : '' ?>"
                    id="panel-signature">
                    <div class="panel-header">
                        <div class="panel-icon-wrap">
                            <svg viewBox="0 0 24 24">
                                <path d="M12 20h9M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z" />
                            </svg>
                        </div>
                        <h2 class="panel-title">Digital Signature</h2>
                    </div>
                    <p class="panel-desc">Tandatangani dokumen dengan Private Key, verifikasi dengan Public Key.
                        Menjamin non-repudiation dan integritas data.</p>

                    <div class="info-box">
                        <strong>Sign:</strong> Private Key + dokumen &rarr; Tanda Tangan Digital (Base64)<br>
                        <strong>Verify:</strong> Public Key + dokumen + tanda tangan &rarr; SAH / PALSU<br>
                        <strong>Algoritma:</strong> RSA + SHA-256 via <code>openssl_sign()</code> /
                        <code>openssl_verify()</code>
                    </div>

                    <form method="POST" action="">
                        <input type="hidden" name="algoritma" value="signature">
                        <div class="mode-selector">
                            <input type="radio" id="ds_gen" name="mode" value="generate" <?= (!isset($post['mode']) || $post['mode'] === 'generate' || ($post['algoritma'] ?? '') !== 'signature') ? 'checked' : '' ?>>
                            <label for="ds_gen">Generate Keypair</label>
                            <input type="radio" id="ds_sign" name="mode" value="sign" <?= (isset($post['mode']) && $post['mode'] === 'sign' && ($post['algoritma'] ?? '') === 'signature') ? 'checked' : '' ?>>
                            <label for="ds_sign">Tanda Tangani (Sign)</label>
                            <input type="radio" id="ds_verify" name="mode" value="verify" <?= (isset($post['mode']) && $post['mode'] === 'verify' && ($post['algoritma'] ?? '') === 'signature') ? 'checked' : '' ?>>
                            <label for="ds_verify">Verifikasi (Verify)</label>
                        </div>

                        <div class="form-group">
                            <label class="form-label" for="ds_pesan">Isi Dokumen <span>*</span></label>
                            <textarea id="ds_pesan" name="pesan"
                                placeholder="Contoh: Transfer ke Budi: Rp 5.000.000 pada 25 Mei 2026"><?= htmlspecialchars(($post['algoritma'] ?? '') === 'signature' ? ($post['pesan'] ?? '') : '') ?></textarea>
                        </div>

                        <div class="form-group">
                            <label class="form-label" for="ds_kunci" id="ds_kunci_label">
                                Private Key (PEM) <span>*</span> <small>— untuk signing</small>
                            </label>
                            <textarea id="ds_kunci" name="kunci" class="key-textarea"
                                placeholder="Paste -----BEGIN RSA PRIVATE KEY----- di sini..."><?= htmlspecialchars(($post['algoritma'] ?? '') === 'signature' ? ($post['kunci'] ?? '') : '') ?></textarea>
                        </div>

                        <div class="form-group" id="ds_sig_group"
                            style="<?= (isset($post['mode']) && $post['mode'] === 'verify' && ($post['algoritma'] ?? '') === 'signature') ? '' : 'display:none;' ?>">
                            <label class="form-label" for="ds_kunci2">Tanda Tangan Digital (Base64)
                                <span>*</span></label>
                            <textarea id="ds_kunci2" name="kunci2" class="key-textarea"
                                placeholder="Paste hasil signing (Base64) di sini..."><?= htmlspecialchars(($post['algoritma'] ?? '') === 'signature' ? ($post['kunci2'] ?? '') : '') ?></textarea>
                        </div>

                        <div class="btn-row">
                            <button type="submit" class="btn-submit" id="ds_btn">
                                <svg style="width:15px;height:15px;stroke:currentColor;stroke-width:2.2;fill:none;"
                                    viewBox="0 0 24 24">
                                    <path d="M12 20h9M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z" />
                                </svg>
                                Tanda Tangani Dokumen
                            </button>
                            <button type="reset" class="btn-reset">Reset</button>
                        </div>
                    </form>

                    <?php if (isset($post['algoritma']) && $post['algoritma'] === 'signature'): ?>
                        <div class="result-section">
                            <?php if ($pesan_error && ($post['mode'] ?? '') !== 'verify'): ?>
                                <div class="error-box">
                                    <svg fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24">
                                        <circle cx="12" cy="12" r="10" />
                                        <line x1="12" y1="8" x2="12" y2="12" />
                                        <line x1="12" y1="16" x2="12.01" y2="16" />
                                    </svg>
                                    <span><?= htmlspecialchars($pesan_error) ?></span>
                                </div>
                            <?php endif; ?>

                            <?php if ($pesan_sukses && ($post['mode'] ?? '') === 'generate'): ?>
                                <div class="success-box">
                                    <svg fill="none" stroke="currentColor" stroke-width="2.5" viewBox="0 0 24 24">
                                        <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14" />
                                        <polyline points="22 4 12 14.01 9 11.01" />
                                    </svg>
                                    <span><?= htmlspecialchars($pesan_sukses) ?></span>
                                </div>
                            <?php endif; ?>

                            <?php if (($post['mode'] ?? '') === 'generate' && !empty($data_tambahan['public']) && !empty($data_tambahan['private'])): ?>
                                <div class="result-header" style="margin-top:1rem;">
                                    <span class="result-label">Public Key (Untuk Verifikasi Signature)</span>
                                    <button class="btn-copy" onclick="copyText('ds_pub_out')">Salin Public Key</button>
                                </div>
                                <div class="result-box" id="ds_pub_out"><?= htmlspecialchars($data_tambahan['public']) ?></div>
                                <div style="height:.9rem;"></div>
                                <div class="result-header">
                                    <span class="result-label">Private Key (Rahasia — Untuk Signing)</span>
                                    <button class="btn-copy" onclick="copyText('ds_priv_out')">Salin Private Key</button>
                                </div>
                                <div class="result-box" id="ds_priv_out"><?= htmlspecialchars($data_tambahan['private']) ?>
                                </div>
                            <?php elseif (($post['mode'] ?? '') === 'verify' && $hasil_akhir): ?>
                                <div class="status-badge-wrap">
                                    <?php if ($hasil_akhir === 'VALID'): ?>
                                        <div class="status-badge status-valid">
                                            <svg fill="none" stroke="currentColor" stroke-width="2.5" viewBox="0 0 24 24">
                                                <path stroke-linecap="round" stroke-linejoin="round" d="M5 13l4 4L19 7" />
                                            </svg>
                                            Dokumen Sah & Asli
                                        </div>
                                    <?php else: ?>
                                        <div class="status-badge status-invalid">
                                            <svg fill="none" stroke="currentColor" stroke-width="2.5" viewBox="0 0 24 24">
                                                <path stroke-linecap="round" stroke-linejoin="round" d="M6 18L18 6M6 6l12 12" />
                                            </svg>
                                            Dokumen Palsu / Dimodifikasi
                                        </div>
                                    <?php endif; ?>
                                </div>
                                <?php if ($hasil_akhir === 'VALID'): ?>
                                    <div class="success-box">
                                        <svg fill="none" stroke="currentColor" stroke-width="2.5" viewBox="0 0 24 24">
                                            <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14" />
                                            <polyline points="22 4 12 14.01 9 11.01" />
                                        </svg>
                                        <span><?= htmlspecialchars($pesan_sukses) ?></span>
                                    </div>
                                <?php else: ?>
                                    <div class="error-box">
                                        <svg fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24">
                                            <circle cx="12" cy="12" r="10" />
                                            <line x1="12" y1="8" x2="12" y2="12" />
                                            <line x1="12" y1="16" x2="12.01" y2="16" />
                                        </svg>
                                        <span><?= htmlspecialchars($pesan_error) ?></span>
                                    </div>
                                <?php endif; ?>

                            <?php elseif ($pesan_sukses && $hasil_akhir && ($post['mode'] ?? '') === 'sign'): ?>
                                <div class="success-box">
                                    <svg fill="none" stroke="currentColor" stroke-width="2.5" viewBox="0 0 24 24">
                                        <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14" />
                                        <polyline points="22 4 12 14.01 9 11.01" />
                                    </svg>
                                    <span><?= htmlspecialchars($pesan_sukses) ?></span>
                                </div>
                                <div class="result-header" style="margin-top:1rem;">
                                    <span class="result-label">Tanda Tangan Digital (Base64)</span>
                                    <button class="btn-copy" onclick="copyText('ds_out')">Salin</button>
                                </div>
                                <div class="result-box" id="ds_out"><?= htmlspecialchars($hasil_akhir) ?></div>
                            <?php endif; ?>
                        </div>
                    <?php endif; ?>
                </section>

            </div>
        </main>

        <!-- ═══ FOOTER ═══════════════════════════════════════════════════════ -->
        <footer class="footer">
            <div class="footer-line"></div>

            <!-- Social Media Buttons (gambar 3) -->
            <div class="footer-socials">
                <a href="https://github.com/xzdmasz" target="_blank" rel="noopener noreferrer" class="social-btn"
                    title="GitHub">
                    <svg viewBox="0 0 24 24">
                        <path
                            d="M9 19c-5 1.5-5-2.5-7-3m14 6v-3.87a3.37 3.37 0 0 0-.94-2.61c3.14-.35 6.44-1.54 6.44-7A5.44 5.44 0 0 0 20 4.77 5.07 5.07 0 0 0 19.91 1S18.73.65 16 2.48a13.38 13.38 0 0 0-7 0C6.27.65 5.09 1 5.09 1A5.07 5.07 0 0 0 5 4.77a5.44 5.44 0 0 0-1.5 3.78c0 5.42 3.3 6.61 6.44 7A3.37 3.37 0 0 0 9 18.13V22" />
                    </svg>
                </a>
                <a href="https://www.linkedin.com/in/alpateeh" target="_blank" rel="noopener noreferrer"
                    class="social-btn" title="LinkedIn">
                    <svg viewBox="0 0 24 24">
                        <path
                            d="M16 8a6 6 0 0 1 6 6v7h-4v-7a2 2 0 0 0-2-2 2 2 0 0 0-2 2v7h-4v-7a6 6 0 0 1 6-6zM2 9h4v12H2z" />
                        <circle cx="4" cy="4" r="2" />
                    </svg>
                </a>
                <a href="https://www.instagram.com/dimasfateh_?igsh=MWd0Nmhmdmdnanoxbw%3D%3D" target="_blank"
                    rel="noopener noreferrer" class="social-btn" title="Instagram">
                    <svg viewBox="0 0 24 24">
                        <rect x="2" y="2" width="20" height="20" rx="5" ry="5" />
                        <path d="M16 11.37A4 4 0 1 1 12.63 8 4 4 0 0 1 16 11.37zM17.5 6.5h.01" />
                    </svg>
                </a>
            </div>

            <div class="footer-name">MOHAMMAD DIMAS AL FATEH</div>
            <div class="footer-sub">Tugas 8 PJBL &mdash; Kriptografi &mdash; Sucipto, M.Kom</div>
            <div class="footer-copy">&copy; 2026 MOHAMMAD DIMAS AL FATEH. ALL RIGHTS RESERVED.</div>
        </footer>

    </div><!-- /.page-wrapper -->

    <!-- ═══ JAVASCRIPT ════════════════════════════════════════════════════════ -->
    <script>
        // Cegah pop-up konfirmasi saat refresh
        if (window.history.replaceState) {
            window.history.replaceState(null, null, window.location.href);
        }

        // Cursor glow - GPU accelerated with translate3d
        const cursorGlow = document.getElementById('cursor-glow');
        if (cursorGlow) {
            document.addEventListener('mousemove', (e) => {
                requestAnimationFrame(() => {
                    cursorGlow.style.transform = `translate3d(${e.clientX}px, ${e.clientY}px, 0) translate(-50%, -50%)`;
                });
            });
        }

        // ── Tab Navigation ──────────────────────────────────────────────────
        const tabs = document.querySelectorAll('.nav-tab');
        const panels = document.querySelectorAll('.algo-panel');
        const mobileMenuToggle = document.getElementById('mobileMenuToggle');
        const navTabs = document.getElementById('navTabs');
        const activeLabel = document.getElementById('active-feature-label');

        function updateActiveLabel() {
            const activeTab = document.querySelector('.nav-tab.active');
            if (activeTab && activeLabel) {
                activeLabel.textContent = activeTab.textContent.trim();
            }
        }

        tabs.forEach(tab => {
            tab.addEventListener('click', function () {
                tabs.forEach(t => t.classList.remove('active'));
                this.classList.add('active');
                panels.forEach(p => p.classList.toggle('active', p.id === this.dataset.target));

                // Update mobile UI
                updateActiveLabel();
                if (navTabs) navTabs.classList.remove('open');
                if (mobileMenuToggle) mobileMenuToggle.classList.remove('menu-open');
            });
        });

        // Initialize active label
        updateActiveLabel();

        // ── Mobile Menu Toggle ──────────────────────────────────────────────
        if (mobileMenuToggle && navTabs) {
            mobileMenuToggle.addEventListener('click', function (e) {
                e.stopPropagation();
                const isOpen = navTabs.classList.toggle('open');
                mobileMenuToggle.classList.toggle('menu-open', isOpen);
            });

            // Close mobile menu when clicking outside
            document.addEventListener('click', function (e) {
                if (!mobileMenuToggle.contains(e.target) && !navTabs.contains(e.target)) {
                    navTabs.classList.remove('open');
                    mobileMenuToggle.classList.remove('menu-open');
                }
            });
        }

        // ── RSA: toggle fields by mode ──────────────────────────────────────
        function updateRsaUI() {
            const active = document.querySelector('#panel-rsa input[name="mode"]:checked');
            if (!active) return;
            const mode = active.value;
            const pesanGroup = document.getElementById('rsa_pesan_group');
            const kunciGroup = document.getElementById('rsa_kunci_group');
            const rsaBtn = document.getElementById('rsa_btn');
            const kunciHint = document.getElementById('rsa_kunci_hint');
            const pesanHint = document.getElementById('rsa_pesan_hint');

            if (mode === 'generate') {
                pesanGroup.style.display = 'none';
                kunciGroup.style.display = 'none';
                rsaBtn.childNodes[rsaBtn.childNodes.length - 1].textContent = ' Generate Keypair RSA 2048-bit';
            } else if (mode === 'enkripsi') {
                pesanGroup.style.display = '';
                kunciGroup.style.display = '';
                if (pesanHint) pesanHint.textContent = '(teks plaintext yang akan dienkripsi)';
                if (kunciHint) kunciHint.textContent = '(Public Key — -----BEGIN PUBLIC KEY-----)';
                rsaBtn.childNodes[rsaBtn.childNodes.length - 1].textContent = ' Enkripsi dengan Public Key';
            } else {
                pesanGroup.style.display = '';
                kunciGroup.style.display = '';
                if (pesanHint) pesanHint.textContent = '(ciphertext Base64 hasil enkripsi)';
                if (kunciHint) kunciHint.textContent = '(Private Key — -----BEGIN RSA PRIVATE KEY-----)';
                rsaBtn.childNodes[rsaBtn.childNodes.length - 1].textContent = ' Dekripsi dengan Private Key';
            }
        }

        document.querySelectorAll('#panel-rsa input[type=radio]').forEach(r => r.addEventListener('change', updateRsaUI));
        updateRsaUI();

        // ── Digital Signature: toggle field ─────────────────────────────────
        function updateDsUI() {
            const active = document.querySelector('#panel-signature input[name="mode"]:checked');
            if (!active) return;
            const mode = active.value;
            const sigGroup = document.getElementById('ds_sig_group');
            const kunciLabel = document.getElementById('ds_kunci_label');
            const dsBtn = document.getElementById('ds_btn');
            const pesanGroup = document.getElementById('ds_pesan').parentNode;
            const kunciGroup = document.getElementById('ds_kunci').parentNode;

            if (mode === 'generate') {
                pesanGroup.style.display = 'none';
                kunciGroup.style.display = 'none';
                sigGroup.style.display = 'none';
                dsBtn.childNodes[dsBtn.childNodes.length - 1].textContent = ' Generate Keypair RSA 2048-bit';
            } else if (mode === 'verify') {
                pesanGroup.style.display = '';
                kunciGroup.style.display = '';
                sigGroup.style.display = '';
                kunciLabel.innerHTML = 'Public Key (PEM) <span style="color:#ef4444">*</span> <small style="text-transform:none;font-weight:400;color:#3f3f46;">— untuk verifikasi</small>';
                document.getElementById('ds_kunci').placeholder = 'Paste -----BEGIN PUBLIC KEY----- di sini...';
                dsBtn.childNodes[dsBtn.childNodes.length - 1].textContent = ' Verifikasi Dokumen';
            } else {
                pesanGroup.style.display = '';
                kunciGroup.style.display = '';
                sigGroup.style.display = 'none';
                kunciLabel.innerHTML = 'Private Key (PEM) <span style="color:#ef4444">*</span> <small style="text-transform:none;font-weight:400;color:#3f3f46;">— untuk signing</small>';
                document.getElementById('ds_kunci').placeholder = 'Paste -----BEGIN RSA PRIVATE KEY----- di sini...';
                dsBtn.childNodes[dsBtn.childNodes.length - 1].textContent = ' Tanda Tangani Dokumen';
            }
        }

        document.querySelectorAll('#panel-signature input[type=radio]').forEach(r => r.addEventListener('change', updateDsUI));
        updateDsUI();

        // ── Copy to Clipboard ────────────────────────────────────────────────
        function copyText(id) {
            const el = document.getElementById(id);
            if (!el) return;
            const text = el.innerText || el.textContent;
            navigator.clipboard.writeText(text).then(() => showToast('Disalin ke clipboard')).catch(() => {
                const ta = document.createElement('textarea');
                ta.value = text; ta.style.cssText = 'position:fixed;opacity:0;';
                document.body.appendChild(ta); ta.select();
                try { document.execCommand('copy'); showToast('Disalin!'); }
                catch (e) { alert('Gagal menyalin, salin manual.'); }
                document.body.removeChild(ta);
            });
        }

        function showToast(msg) {
            const t = document.getElementById('copy-toast');
            t.textContent = msg; t.classList.add('show');
            setTimeout(() => t.classList.remove('show'), 2200);
        }

        // Auto-scroll ke hasil
        const result = document.querySelector('.algo-panel.active .result-section');
        if (result) setTimeout(() => result.scrollIntoView({ behavior: 'smooth', block: 'nearest' }), 150);

        // ── Canvas 2D Beams Background Effect (Ported from React BeamsBackground Component) ──
        (function () {
            const canvas = document.createElement('canvas');
            canvas.id = 'beams-canvas';
            canvas.style.cssText = 'position:fixed;top:0;left:0;width:100%;height:100%;z-index:-1;pointer-events:none;background-color:#09090b;filter:blur(45px);transform:translate3d(0,0,0);backface-visibility:hidden;';
            document.body.appendChild(canvas);

            const ctx = canvas.getContext('2d');
            if (!ctx) return;

            let beams = [];
            const isMobile = window.innerWidth <= 768;
            const MINIMUM_BEAMS = isMobile ? 6 : 15;
            const totalBeams = Math.floor(MINIMUM_BEAMS * 1.2);
            let animationFrameId = null;

            function createBeam(width, height) {
                const angle = -35 + Math.random() * 10;
                return {
                    x: Math.random() * width * 1.5 - width * 0.25,
                    y: Math.random() * height * 1.5 - height * 0.25,
                    width: 30 + Math.random() * 60,
                    length: height * 2.5,
                    angle: angle,
                    speed: 0.4 + Math.random() * 0.8,
                    opacity: 0.12 + Math.random() * 0.16,
                    hue: 190 + Math.random() * 70,
                    pulse: Math.random() * Math.PI * 2,
                    pulseSpeed: 0.01 + Math.random() * 0.02,
                };
            }

            function resetBeam(beam, index, totalBeams) {
                const column = index % 3;
                const spacing = canvas.width / (window.devicePixelRatio || 1) / 3;

                beam.y = (canvas.height / (window.devicePixelRatio || 1)) + 100;
                beam.x = column * spacing + spacing / 2 + (Math.random() - 0.5) * spacing * 0.5;
                beam.width = 80 + Math.random() * 80;
                beam.speed = 0.3 + Math.random() * 0.4;
                beam.hue = 190 + (index * 70) / totalBeams;
                beam.opacity = 0.15 + Math.random() * 0.1;
                return beam;
            }

            function drawBeam(beam) {
                ctx.save();
                ctx.translate(beam.x, beam.y);
                ctx.rotate((beam.angle * Math.PI) / 180);

                const pulsingOpacity = beam.opacity * (0.8 + Math.sin(beam.pulse) * 0.2);

                const gradient = ctx.createLinearGradient(0, 0, 0, beam.length);

                gradient.addColorStop(0, `hsla(${beam.hue}, 85%, 65%, 0)`);
                gradient.addColorStop(0.1, `hsla(${beam.hue}, 85%, 65%, ${pulsingOpacity * 0.5})`);
                gradient.addColorStop(0.4, `hsla(${beam.hue}, 85%, 65%, ${pulsingOpacity})`);
                gradient.addColorStop(0.6, `hsla(${beam.hue}, 85%, 65%, ${pulsingOpacity})`);
                gradient.addColorStop(0.9, `hsla(${beam.hue}, 85%, 65%, ${pulsingOpacity * 0.5})`);
                gradient.addColorStop(1, `hsla(${beam.hue}, 85%, 65%, 0)`);

                ctx.fillStyle = gradient;
                ctx.fillRect(-beam.width / 2, 0, beam.width, beam.length);
                ctx.restore();
            }

            function updateCanvasSize() {
                const dpr = window.devicePixelRatio || 1;
                const width = window.innerWidth;
                const height = window.innerHeight;
                canvas.width = width * dpr;
                canvas.height = height * dpr;
                canvas.style.width = `${width}px`;
                canvas.style.height = `${height}px`;
                ctx.scale(dpr, dpr);

                beams = Array.from({ length: totalBeams }, (_, i) => createBeam(width, height));
            }

            function animate() {
                if (document.hidden) {
                    animationFrameId = requestAnimationFrame(animate);
                    return;
                }
                const dpr = window.devicePixelRatio || 1;
                const width = canvas.width / dpr;
                const height = canvas.height / dpr;

                ctx.clearRect(0, 0, width, height);

                beams.forEach((beam, index) => {
                    beam.y -= beam.speed;
                    beam.pulse += beam.pulseSpeed;

                    if (beam.y + beam.length < -100) {
                        resetBeam(beam, index, totalBeams);
                    }

                    drawBeam(beam);
                });

                animationFrameId = requestAnimationFrame(animate);
            }

            updateCanvasSize();
            window.addEventListener('resize', updateCanvasSize);
            animate();
        })();
    </script>
</body>

</html>