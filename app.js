// ===== Helper: buffer <-> string/utf8 =====
const enc = new TextEncoder();
const dec = new TextDecoder();

function concatArrayBuffers(...parts) {
  const total = parts.reduce((n, p) => n + p.byteLength, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { out.set(new Uint8Array(p), off); off += p.byteLength; }
  return out.buffer;
}

function be32(n){ const b = new ArrayBuffer(4); new DataView(b).setUint32(0, n, false); return b; }
function be16(n){ const b = new ArrayBuffer(2); new DataView(b).setUint16(0, n, false); return b; }

function bufToHex(buf){ return [...new Uint8Array(buf)].map(b=>b.toString(16).padStart(2,'0')).join(''); }

// ===== KDF: PBKDF2-SHA256 =====
async function deriveKey(password, salt, iterations=250000){
  const baseKey = await crypto.subtle.importKey(
    'raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt','decrypt']
  );
}

// ===== Enkripsi =====
async function encryptFile(file, password){
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(password, salt);

  const plain = await file.arrayBuffer();
  const ct = await crypto.subtle.encrypt({ name:'AES-GCM', iv, tagLength:128 }, key, plain);

  // Header format:
  // MAGIC(4)='IMG1' | VER(1)=1 | SALT_LEN(1)=16 | SALT(16) | ITER(4) | IV_LEN(1)=12 | IV(12) | NAME_LEN(2) | NAME(utf8) | CT
  const MAGIC = enc.encode('IMG1');
  const ver = new Uint8Array([1]).buffer;
  const saltLen = new Uint8Array([salt.byteLength]).buffer;
  const iter = be32(250000);
  const ivLen = new Uint8Array([iv.byteLength]).buffer;
  const nameBytes = enc.encode(file.name);
  const nameLen = be16(nameBytes.byteLength);

  const out = concatArrayBuffers(
    MAGIC.buffer, ver, saltLen, salt.buffer, iter, ivLen, iv.buffer, nameLen, nameBytes.buffer, ct
  );

  return new Blob([out], { type: 'application/octet-stream' });
}

// ===== Dekripsi =====
async function decryptBlob(blob, password){
  const buf = await blob.arrayBuffer();
  const view = new DataView(buf);
  let off = 0;

  // MAGIC
  const magic = new Uint8Array(buf.slice(off, off+4)); off += 4;
  if (dec.decode(magic) !== 'IMG1') throw new Error('Format salah (magic)');

  const ver = view.getUint8(off); off += 1;
  if (ver !== 1) throw new Error('Versi tidak didukung');

  const saltLen = view.getUint8(off); off += 1;
  const salt = new Uint8Array(buf.slice(off, off+saltLen)); off += saltLen;

  const iterations = view.getUint32(off, false); off += 4;

  const ivLen = view.getUint8(off); off += 1;
  const iv = new Uint8Array(buf.slice(off, off+ivLen)); off += ivLen;

  const nameLen = view.getUint16(off, false); off += 2;
  const nameBytes = new Uint8Array(buf.slice(off, off+nameLen)); off += nameLen;
  const fileName = dec.decode(nameBytes);

  const ct = buf.slice(off);

  const key = await deriveKey(password, salt, iterations);
  const plain = await crypto.subtle.decrypt({ name:'AES-GCM', iv, tagLength:128 }, key, ct);
  return { name: fileName || 'restored.bin', data: new Blob([plain]) };
}

// ===== UI bindings =====
const encFile = document.getElementById('encFile');
const encPass = document.getElementById('encPass');
const btnEncrypt = document.getElementById('btnEncrypt');
const encStatus = document.getElementById('encStatus');
const preview = document.getElementById('preview');

const decFile = document.getElementById('decFile');
const decPass = document.getElementById('decPass');
const btnDecrypt = document.getElementById('btnDecrypt');
const decStatus = document.getElementById('decStatus');
const restored = document.getElementById('restored');

encFile.addEventListener('change', () => {
  const f = encFile.files?.[0];
  if (!f) return (preview.src = '');
  const url = URL.createObjectURL(f);
  preview.src = url;
});

btnEncrypt.addEventListener('click', async () => {
  try {
    const f = encFile.files?.[0];
    const pw = encPass.value;
    if (!f) return encStatus.textContent = 'Pilih gambar dulu.';
    if (!pw || pw.length < 8) return encStatus.textContent = 'Password minimal 8 karakter.';

    btnEncrypt.disabled = true; encStatus.textContent = 'Mengenkripsi...';
    const blob = await encryptFile(f, pw);

    const a = document.createElement('a');
    a.download = f.name + '.enc';
    a.href = URL.createObjectURL(blob);
    a.click();

    encStatus.textContent = 'Selesai. File terunduh.';
  } catch (e){
    console.error(e);
    encStatus.textContent = 'Gagal enkripsi: ' + e.message;
  } finally { btnEncrypt.disabled = false; }
});

btnDecrypt.addEventListener('click', async () => {
  try {
    const f = decFile.files?.[0];
    const pw = decPass.value;
    if (!f) return decStatus.textContent = 'Pilih file .enc dulu.';
    if (!pw) return decStatus.textContent = 'Masukkan password.';

    btnDecrypt.disabled = true; decStatus.textContent = 'Mendekripsi...';
    const { name, data } = await decryptBlob(f, pw);

    const a = document.createElement('a');
    a.download = name.replace(/\.enc$/,'');
    a.href = URL.createObjectURL(data);
    a.click();

    // Tampilkan hasil jika berupa gambar
    if (name.match(/\.(png|jpe?g|gif|webp|bmp|svg)$/i)) {
      restored.src = URL.createObjectURL(data);
    }

    decStatus.textContent = 'Berhasil didekripsi.';
  } catch (e){
    console.error(e);
    decStatus.textContent = 'Gagal dekripsi: ' + e.message + (e.name==='OperationError' ? ' (Password salah atau data rusak)' : '');
  } finally { btnDecrypt.disabled = false; }
});