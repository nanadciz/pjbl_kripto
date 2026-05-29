<?php
$alat = isset($_GET['alat']) && $_GET['alat'] !== 'home' ? $_GET['alat'] : 'caesar';
$hasil_output = "";
$status_sukses = null;

function caesarCipher($text, $key, $action) {
    $result = ""; $key = (int)$key % 26;
    if ($action === 'decrypt') $key = 26 - $key;
    for ($i = 0; $i < strlen($text); $i++) {
        $ch = $text[$i];
        if (ctype_upper($ch))      $result .= chr((ord($ch) + $key - 65) % 26 + 65);
        elseif (ctype_lower($ch))  $result .= chr((ord($ch) + $key - 97) % 26 + 97);
        else                       $result .= $ch;
    }
    return $result;
}

function xorCipher($text, $key, $action) {
    if ($key === '') return "Error: Kunci tidak boleh kosong!";
    if ($action === 'decrypt') {
        $text = @hex2bin($text);
        if ($text === false) return "Error: Format Hex tidak valid!";
    }
    $result = ""; $keyLen = strlen($key);
    for ($i = 0; $i < strlen($text); $i++) $result .= $text[$i] ^ $key[$i % $keyLen];
    return $action === 'encrypt' ? bin2hex($result) : $result;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    switch ($alat) {
        case 'caesar':
            $hasil_output = caesarCipher($_POST['text_input'] ?? '', $_POST['key_input'] ?? 0, $_POST['action'] ?? 'encrypt');
            $status_sukses = true; break;
        case 'xor':
            $hasil_output = xorCipher($_POST['text_input'] ?? '', $_POST['key_input'] ?? '', $_POST['action'] ?? 'encrypt');
            $status_sukses = !str_starts_with($hasil_output, 'Error'); break;
        case 'sha256':
            $hasil_output = hash('sha256', $_POST['text_input'] ?? '');
            $status_sukses = true; break;
        case 'rsa':
            $sub = $_POST['sub_action'] ?? '';
            if ($sub === 'generate_keys') {
                $res = openssl_pkey_new(["digest_alg"=>"sha256","private_key_bits"=>2048,"private_key_type"=>OPENSSL_KEYTYPE_RSA]);
                openssl_pkey_export($res, $priv);
                $hasil_output = "--- PRIVATE KEY ---\n$priv\n--- PUBLIC KEY ---\n" . openssl_pkey_get_details($res)["key"];
                $status_sukses = true;
            } elseif ($sub === 'encrypt') {
                $ok = openssl_public_encrypt($_POST['text_input'] ?? '', $enc, $_POST['public_key'] ?? '');
                $hasil_output = $ok ? base64_encode($enc) : "Enkripsi gagal. Cek format Public Key.";
                $status_sukses = $ok;
            } elseif ($sub === 'decrypt') {
                $ok = openssl_private_decrypt(base64_decode($_POST['text_input'] ?? ''), $dec, $_POST['private_key'] ?? '');
                $hasil_output = $ok ? $dec : "Dekripsi gagal. Cek Private Key.";
                $status_sukses = $ok;
            } break;
        case 'digital_signature':
            $sub = $_POST['sub_action'] ?? '';
            if ($sub === 'sign') {
                $ok = openssl_sign($_POST['document'] ?? '', $sig, $_POST['private_key'] ?? '', OPENSSL_ALGO_SHA256);
                $hasil_output = $ok ? base64_encode($sig) : "Gagal. Cek Private Key!";
                $status_sukses = $ok;
            } elseif ($sub === 'verify') {
                $step = openssl_verify($_POST['document'] ?? '', base64_decode($_POST['signature'] ?? ''), $_POST['public_key'] ?? '', OPENSSL_ALGO_SHA256);
                $hasil_output = $step === 1 ? "✅ TANDA TANGAN SAH! Dokumen asli dan belum dimodifikasi." : ($step === 0 ? "❌ TIDAK SAH! Dokumen diubah atau kunci tidak cocok." : "Error saat verifikasi.");
                $status_sukses = $step === 1;
            } break;
    }
}

$nav = ['caesar'=>'Caesar','xor'=>'XOR','sha256'=>'SHA-256','rsa'=>'RSA','digital_signature'=>'Signature'];
?>
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AloCrypto — PjBL</title>
    <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700&display=swap" rel="stylesheet">
    <style>
        body {
    font-family: 'Plus Jakarta Sans', sans-serif;
    min-height: 100vh;
    color: #3d1520;

    /* Background gradasi hijau */
    background:
        radial-gradient(circle at top left, rgba(170, 255, 180, 0.5), transparent 35%),
        radial-gradient(circle at bottom right, rgba(120, 220, 160, 0.4), transparent 35%),
        linear-gradient(135deg, #f6fff5 0%, #d9f7df 45%, #b7efc5 100%);

    position: relative;
    overflow-x: hidden;
}

/* Efek blur hijau */
body::before {
    content: "";
    position: fixed;
    width: 400px;
    height: 400px;
    background: rgba(120, 255, 170, 0.25);
    border-radius: 50%;
    filter: blur(90px);
    top: -100px;
    left: -120px;
    z-index: -1;
}

body::after {
    content: "";
    position: fixed;
    width: 350px;
    height: 350px;
    background: rgba(80, 200, 140, 0.25);
    border-radius: 50%;
    filter: blur(90px);
    bottom: -100px;
    right: -100px;
    z-index: -1;
}


@keyframes swim {
    from {
        transform: translateX(0px) rotate(0deg);
    }
    to {
        transform: translateX(25px) rotate(6deg);
    }
}
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body { font-family: 'Plus Jakarta Sans', sans-serif; background: #fff5f5; color: #3d1520; min-height: 100vh; }

        header { background: #fff; border-bottom: 1px solid #f5d0d8; padding: 14px 24px; display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 12px; position: sticky; top: 0; z-index: 10; }
        .logo { font-size: 1.1rem; font-weight: 700; color: #c0395a; display: flex; align-items: center; gap: 8px; }
        .logo span { font-weight: 400; font-size: 0.8rem; color: #c8909a; }

        nav { display: flex; flex-wrap: wrap; gap: 6px; }
        nav a { padding: 6px 14px; border-radius: 8px; font-size: 0.82rem; font-weight: 500; text-decoration: none; color: #a05060; background: #fdeef0; border: 1px solid transparent; transition: .15s; }
        nav a:hover { background: #e0e7ff; color: #c0395a; }
        nav a.on { background: #d94f72; color: #fff; }

        main { max-width: 800px; margin: 0 auto; padding: 32px 20px 60px; }

        .card { background: #fff; border: 1px solid #f5d0d8; border-radius: 16px; padding: 28px; box-shadow: 0 2px 8px rgba(0,0,0,.05); }
        .card + .card { margin-top: 16px; }

        h2 { font-size: 1.3rem; font-weight: 700; color: #3d1520; margin-bottom: 4px; }
        .sub { font-size: 0.8rem; color: #c8909a; margin-bottom: 20px; }

        .split { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
        @media(max-width:600px){ .split { grid-template-columns: 1fr; } header { flex-direction: column; } }

        .field { margin-bottom: 14px; }
        label { display: block; font-size: 0.78rem; font-weight: 600; color: #8a4050; margin-bottom: 5px; }
        input, textarea, select {
            width: 100%; padding: 9px 12px; border: 1.5px solid #f5d0d8; border-radius: 9px;
            font-family: inherit; font-size: 0.85rem; color: #3d1520; background: #fffafa;
            outline: none; transition: border-color .15s; resize: vertical;
        }
        input:focus, textarea:focus, select:focus { border-color: #e87090; background: #fff; }
        input[type=number] { -moz-appearance: textfield; }

        .grid2 { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
        @media(max-width:480px){ .grid2 { grid-template-columns: 1fr; } }

        button { width: 100%; padding: 10px; border: none; border-radius: 9px; font-family: inherit; font-size: 0.85rem; font-weight: 600; cursor: pointer; transition: .15s; }
        .btn-primary { background: #d94f72; color: #fff; }
        .btn-primary:hover { background: #b8304f; }
        .btn-sm { width: auto; padding: 8px 18px; font-size: 0.8rem; }
        .btn-violet { background: #c0566e; color: #fff; }
        .btn-violet:hover { background: #a8435a; }
        .btn-green { background: #e07060; color: #fff; }
        .btn-green:hover { background: #c85a50; }
        .btn-amber { background: #e08060; color: #fff; }
        .btn-amber:hover { background: #c86840; }
        .btn-teal { background: #d06878; color: #fff; }
        .btn-teal:hover { background: #b85060; }

        .section-label { font-size: 0.75rem; font-weight: 700; color: #c0395a; text-transform: uppercase; letter-spacing: .06em; margin-bottom: 10px; }

        .result { margin-top: 24px; border-radius: 12px; padding: 20px; border: 1.5px solid; }
        .result.ok  { background: #fff0f0; border-color: #f9a8b8; }
        .result.err { background: #fff8f0; border-color: #f4a070; }
        .result-label { font-size: 0.75rem; font-weight: 700; margin-bottom: 10px; color: #8a4050; text-transform: uppercase; letter-spacing: .06em; }
        pre { font-family: 'Courier New', monospace; font-size: 0.8rem; background: rgba(0,0,0,.04); padding: 12px; border-radius: 8px; white-space: pre-wrap; word-break: break-all; color: #3d1520; user-select: all; }
        .tip { font-size: 0.7rem; color: #c8909a; margin-top: 8px; }

        footer { text-align: center; padding: 20px; font-size: 0.75rem; color: #c8909a; border-top: 1px solid #f5d0d8; }
    </style>
</head>
<body>
    <header>
    <div class="logo">🔐 AloCrypto <span>PjBL Kriptografi</span></div>
    <nav>
        <?php foreach ($nav as $k => $v): ?>
            <a href="?alat=<?= $k ?>" class="<?= $alat===$k?'on':'' ?>"><?= $v ?></a>
        <?php endforeach; ?>
    </nav>
</header>

<main>
<?php switch ($alat):

case 'caesar': ?>
<div class="card">
    <h2>🏛️ Caesar Cipher</h2>
    <p class="sub">Enkripsi klasik berbasis pergeseran abjad.</p>
    <form method="POST">
        <div class="field"><label>Input Teks</label><textarea name="text_input" rows="3" required><?= isset($_POST['text_input'])&&$alat==='caesar'?htmlspecialchars($_POST['text_input']):'' ?></textarea></div>
        <div class="grid2">
            <div class="field"><label>Kunci Pergeseran</label><input type="number" name="key_input" min="0" value="<?= isset($_POST['key_input'])&&$alat==='caesar'?(int)$_POST['key_input']:3 ?>" required></div>
            <div class="field"><label>Operasi</label>
                <select name="action">
                    <option value="encrypt" <?= (($_POST['action']??'')==='encrypt')?'selected':'' ?>>🔒 Enkripsi</option>
                    <option value="decrypt" <?= (($_POST['action']??'')==='decrypt')?'selected':'' ?>>🔓 Dekripsi</option>
                </select>
            </div>
        </div>
        <button class="btn-primary">Proses</button>
    </form>
</div>

<?php break; case 'xor': ?>
<div class="card">
    <h2>⚡ XOR Cipher</h2>
    <p class="sub">Operasi bitwise XOR. Output enkripsi dalam format Hexadecimal.</p>
    <form method="POST">
        <div class="field"><label>Input Teks</label><textarea name="text_input" rows="3" required><?= isset($_POST['text_input'])&&$alat==='xor'?htmlspecialchars($_POST['text_input']):'' ?></textarea></div>
        <div class="grid2">
            <div class="field"><label>Kunci</label><input type="text" name="key_input" value="<?= isset($_POST['key_input'])&&$alat==='xor'?htmlspecialchars($_POST['key_input']):'' ?>" required></div>
            <div class="field"><label>Operasi</label>
                <select name="action">
                    <option value="encrypt" <?= (($_POST['action']??'')==='encrypt')?'selected':'' ?>>🔒 Enkripsi (→ Hex)</option>
                    <option value="decrypt" <?= (($_POST['action']??'')==='decrypt')?'selected':'' ?>>🔓 Dekripsi (Hex →)</option>
                </select>
            </div>
        </div>
        <button class="btn-primary">Proses</button>
    </form>
</div>

<?php break; case 'sha256': ?>
<div class="card">
    <h2>🔍 SHA-256 Hash</h2>
    <p class="sub">Fungsi hash satu arah — tidak bisa dikembalikan ke teks asli.</p>
    <form method="POST">
        <div class="field"><label>Input Teks</label><textarea name="text_input" rows="4" required><?= isset($_POST['text_input'])&&$alat==='sha256'?htmlspecialchars($_POST['text_input']):'' ?></textarea></div>
        <button class="btn-primary">Generate Hash</button>
    </form>
</div>

<?php break; case 'rsa': ?>
<div class="card">
    <h2>🔑 RSA Generator & Encrypt</h2>
    <p class="sub">Kriptografi asimetris. Generate kunci dulu, lalu pakai untuk enkripsi/dekripsi.</p>

    <div class="section-label">1. Generate Kunci RSA 2048-bit</div>
    <form method="POST" style="margin-bottom:24px">
        <input type="hidden" name="sub_action" value="generate_keys">
        <button class="btn-violet btn-sm" style="width:auto">⚙️ Buat Private & Public Key</button>
    </form>

    <div class="section-label">2. Enkripsi / Dekripsi</div>
    <div class="split">
        <div>
            <p style="font-size:.8rem;font-weight:600;color:#c0395a;margin-bottom:10px">🔒 Enkripsi (Public Key)</p>
            <form method="POST">
                <input type="hidden" name="sub_action" value="encrypt">
                <div class="field"><label>Pesan</label><textarea name="text_input" rows="2" required></textarea></div>
                <div class="field"><label>Public Key</label><textarea name="public_key" rows="4" placeholder="-----BEGIN PUBLIC KEY-----" required></textarea></div>
                <button class="btn-primary">Enkripsi</button>
            </form>
        </div>
        <div>
            <p style="font-size:.8rem;font-weight:600;color:#059669;margin-bottom:10px">🔓 Dekripsi (Private Key)</p>
            <form method="POST">
                <input type="hidden" name="sub_action" value="decrypt">
                <div class="field"><label>Ciphertext (Base64)</label><textarea name="text_input" rows="2" required></textarea></div>
                <div class="field"><label>Private Key</label><textarea name="private_key" rows="4" placeholder="-----BEGIN PRIVATE KEY-----" required></textarea></div>
                <button class="btn-green">Dekripsi</button>
            </form>
        </div>
    </div>
</div>

<?php break; case 'digital_signature': ?>
<div class="card">
    <h2>✒️ Digital Signature</h2>
    <p class="sub">Sign & verifikasi dokumen. Belum punya kunci? Buat dulu di menu RSA.</p>
    <div class="split">
        <div>
            <p style="font-size:.8rem;font-weight:600;color:#d97706;margin-bottom:10px">✍️ Sign Dokumen</p>
            <form method="POST">
                <input type="hidden" name="sub_action" value="sign">
                <div class="field"><label>Isi Dokumen</label><input type="text" name="document" placeholder="Teks dokumen..." required></div>
                <div class="field"><label>Private Key</label><textarea name="private_key" rows="4" placeholder="-----BEGIN PRIVATE KEY-----" required></textarea></div>
                <button class="btn-amber">Generate Signature</button>
            </form>
        </div>
        <div>
            <p style="font-size:.8rem;font-weight:600;color:#0d9488;margin-bottom:10px">✅ Verifikasi</p>
            <form method="POST">
                <input type="hidden" name="sub_action" value="verify">
                <div class="field"><label>Dokumen</label><input type="text" name="document" required></div>
                <div class="field"><label>Signature (Base64)</label><input type="text" name="signature" required></div>
                <div class="field"><label>Public Key</label><textarea name="public_key" rows="3" placeholder="-----BEGIN PUBLIC KEY-----" required></textarea></div>
                <button class="btn-teal">Verifikasi</button>
            </form>
        </div>
    </div>
</div>

<?php break; endswitch; ?>

<?php if (!empty($hasil_output)): ?>
<div class="result <?= $status_sukses ? 'ok' : 'err' ?>">
    <div class="result-label"><?= $status_sukses ? '✅ Hasil' : '⚠️ Error' ?></div>
    <pre><?= htmlspecialchars($hasil_output) ?></pre>
    <p class="tip">Klik 3× di kotak hasil untuk pilih semua teks, lalu Ctrl+C untuk salin.</p>
</div>
<?php endif; ?>
</main>

<footer>&copy; 2026 AloCrypto — Proyek Praktis UTS Kriptografi PjBL</footer>
</body>
</html>