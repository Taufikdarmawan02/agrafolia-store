
// --- KEAMANAN APLIKASI (XSS Escaping, URL Sanitization, Hashing & Rate Limit) ---
function escapeHtml(value) {
  if (value === null || value === undefined) return '';
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function sanitizeImageUrl(url) {
  const fallback = 'https://images.unsplash.com/photo-1466692476868-aef1dfb1e735?auto=format&fit=crop&w=600&q=80';
  if (!url || typeof url !== 'string') return fallback;
  const trimmed = url.trim();
  if (trimmed.startsWith('data:image/jpeg;base64,') || trimmed.startsWith('data:image/png;base64,') || trimmed.startsWith('data:image/webp;base64,')) {
    return trimmed;
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      return trimmed;
    }
  } catch (_) {
    // Abaikan URL tidak valid
  }
  return fallback;
}

function hashSecret(plainText) {
  const input = 'KN_SALT_2026::' + String(plainText || '');
  let h1 = 0x811c9dc5;
  let h2 = 0x01000193;
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    h1 ^= code;
    h1 = Math.imul(h1, 0x01000193);
    h2 ^= code + i;
    h2 = Math.imul(h2, 0x85ebca6b);
  }
  return 'sec_' + (h1 >>> 0).toString(16).padStart(8, '0') + (h2 >>> 0).toString(16).padStart(8, '0');
}

function verifySecret(plainText, storedHashOrPlain) {
  if (!storedHashOrPlain) return false;
  if (String(storedHashOrPlain).startsWith('sec_')) {
    return hashSecret(plainText) === storedHashOrPlain;
  }
  // Kompatibilitas akun awal plain text jika ada
  return String(plainText) === String(storedHashOrPlain);
}

function checkLoginRateLimit(scopeKey) {
  const raw = sessionStorage.getItem('kn_rl_' + scopeKey);
  const state = raw ? JSON.parse(raw) : { fails: 0, lockedUntil: 0 };
  const now = Date.now();
  if (state.lockedUntil && now < state.lockedUntil) {
    const secLeft = Math.ceil((state.lockedUntil - now) / 1000);
    return { allowed: false, secondsLeft: secLeft };
  }
  if (state.lockedUntil && now >= state.lockedUntil) {
    sessionStorage.removeItem('kn_rl_' + scopeKey);
  }
  return { allowed: true, secondsLeft: 0 };
}

function recordFailedLogin(scopeKey) {
  const raw = sessionStorage.getItem('kn_rl_' + scopeKey);
  const state = raw ? JSON.parse(raw) : { fails: 0, lockedUntil: 0 };
  state.fails += 1;
  if (state.fails >= 5) {
    state.lockedUntil = Date.now() + 30000; // Kunci 30 detik setelah 5 kali gagal
    state.fails = 0;
  }
  sessionStorage.setItem('kn_rl_' + scopeKey, JSON.stringify(state));
}

function clearFailedLogin(scopeKey) {
  sessionStorage.removeItem('kn_rl_' + scopeKey);
}

// Konfigurasi Awal Pengaturan Toko
const DEFAULT_SETTINGS = {
  storeName: 'Kebun Nusantara',
  ownerName: 'H. Ahmad Subagyo',
  storeWa: '6281299998888',
  logoImage: '',
  minDeliveryQty: 40,
  maxDeliveryQty: 200,
  adminPassHash: 'sec_0'
};

// Data Awal Bibit Tanaman (Satuan Kotak)
const DEFAULT_PRODUCTS = [
  {
    id: 'PRD-01',
    name: 'Bibit Durian Musang King Kaki 3',
    category: 'Buah',
    height: '70 - 90 cm (Okulasi)',
    price: 350000,
    stock: 150,
    image: 'https://images.unsplash.com/photo-1592924357228-91a4daadcfea?auto=format&fit=crop&w=600&q=80',
    desc: 'Unggul cepat berbuah (3-4 tahun), daging tebal kuning keemasan, siap suplai kebun.'
  },
  {
    id: 'PRD-02',
    name: 'Bibit Alpukat Aligator Jumbo',
    category: 'Buah',
    height: '60 - 80 cm (Sambung Pucuk)',
    price: 250000,
    stock: 220,
    image: 'https://images.unsplash.com/photo-1523049673857-eb18f1d7b578?auto=format&fit=crop&w=600&q=80',
    desc: 'Ukuran buah bisa mencapai 1 kg lebih, tekstur lembut pulen tanpa serat.'
  },
  {
    id: 'PRD-03',
    name: 'Bibit Mangga Kiojay Thailand',
    category: 'Buah',
    height: '65 - 85 cm (Okulasi)',
    price: 220000,
    stock: 95,
    image: 'https://images.unsplash.com/photo-1553279768-865429fa0078?auto=format&fit=crop&w=600&q=80',
    desc: 'Cocok untuk perkebunan maupun tabulampot, buah besar manis renyah.'
  },
  {
    id: 'PRD-04',
    name: 'Monstera Deliciosa King',
    category: 'Hias',
    height: '40 - 50 cm (4-5 Daun)',
    price: 450000,
    stock: 60,
    image: 'https://images.unsplash.com/photo-1614594975525-e45190c55d0b?auto=format&fit=crop&w=600&q=80',
    desc: 'Tanaman hias indoor populer dengan daun berlubang estetik, perawatan mudah.'
  },
  {
    id: 'PRD-05',
    name: 'Aglaonema Red Anjamani',
    category: 'Hias',
    height: '25 - 35 cm (Rimbun)',
    price: 300000,
    stock: 110,
    image: 'https://images.unsplash.com/photo-1632207691143-643e2a9a9361?auto=format&fit=crop&w=600&q=80',
    desc: 'Warna daun merah cerah merona, sangat cantik untuk lanskap taman maupun teras.'
  },
  {
    id: 'PRD-06',
    name: 'Bibit Pohon Pule / Penghijauan',
    category: 'Peneduh',
    height: '120 - 150 cm',
    price: 400000,
    stock: 80,
    image: 'https://images.unsplash.com/photo-1502082553048-f009c37129b9?auto=format&fit=crop&w=600&q=80',
    desc: 'Pohon peneduh untuk proyek penghijauan kawasan, jalan raya, atau taman.'
  }
];


DEFAULT_SETTINGS.adminPassHash = hashSecret('1234');

const DEFAULT_BUYERS = [
  {
    username: 'budi',
    passwordHash: hashSecret('123'),
    fullName: 'Budi Santoso (PT Agro Makmur)',
    phone: '6281234567890',
    address: 'Jl. Melati No. 14, Kec. Lowokwaru, Kota Malang'
  }
];

const DEFAULT_BUYERS_EXTRA = [
  {
    username: 'budi',
    passwordHash: hashSecret('123'),
    fullName: 'Budi Santoso (PT Agro Makmur)',
    phone: '6281234567890',
    address: 'Jl. Melati No. 14, Kec. Lowokwaru, Kota Malang'
  },
  {
    username: 'siti',
    passwordHash: hashSecret('123'),
    fullName: 'Siti Aminah',
    phone: '6285798765432',
    address: 'Jl. Mawar No. 8, Sidoarjo'
  }
];

function getTodayISO() {
  const d = new Date();
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, '0');
  const day = String(d.getDate()).padStart(2, '0');
  return `${y}-${m}-${day}`;
}

const DEFAULT_ORDERS = [
  {
    id: 'BIBIT-101',
    buyerUsername: 'budi',
    customerName: 'Budi Santoso (PT Agro Makmur)',
    phone: '6281234567890',
    address: 'Jl. Melati No. 14, Kec. Lowokwaru, Kota Malang',
    deliveryMethod: 'Diantar Armada Toko',
    courier: 'Armada Toko',
    resi: 'ARMADA-01',
    items: [
      { id: 'PRD-01', name: 'Bibit Durian Musang King Kaki 3', qty: 50, price: 350000 }
    ],
    totalQty: 50,
    total: 17500000,
    status: 'Dikirim',
    stockDeducted: false,
    orderDate: getTodayISO(),
    createdAt: 'Hari ini, 09:15'
  },
  {
    id: 'BIBIT-102',
    buyerUsername: 'siti',
    customerName: 'Siti Aminah',
    phone: '6285798765432',
    address: 'Ambil Langsung di Kebun Toko',
    deliveryMethod: 'Ambil di Tempat',
    courier: 'Ambil di Tempat',
    resi: '',
    items: [
      { id: 'PRD-04', name: 'Monstera Deliciosa King', qty: 5, price: 450000 }
    ],
    totalQty: 5,
    total: 2250000,
    status: 'Menunggu Pembayaran',
    stockDeducted: false,
    orderDate: getTodayISO(),
    createdAt: 'Hari ini, 14:30'
  }
];

const DEFAULT_WA_LOGS = [
  {
    time: '09:40',
    orderId: 'BIBIT-101',
    to: '6281234567890 (Budi Santoso)',
    status: 'Dikirim',
    message: 'Kabar baik Kak Budi Santoso! Bibit pesanan #BIBIT-101 (50 kotak) sedang dalam perjalanan via Diantar Armada Toko (No. Surat Jalan: ARMADA-01). Pastikan tim siap saat armada tiba!'
  }
];

function initStore() {
  if (!localStorage.getItem('kn_settings_v6')) {
    localStorage.setItem('kn_settings_v6', JSON.stringify(DEFAULT_SETTINGS));
  }
  if (!localStorage.getItem('kn_buyers_v6')) {
    localStorage.setItem('kn_buyers_v6', JSON.stringify(DEFAULT_BUYERS_EXTRA));
  }
  if (!localStorage.getItem('kn_products_v6')) {
    localStorage.setItem('kn_products_v6', JSON.stringify(DEFAULT_PRODUCTS));
  }
  if (!localStorage.getItem('kn_orders_v6')) {
    localStorage.setItem('kn_orders_v6', JSON.stringify(DEFAULT_ORDERS));
  }
  if (!localStorage.getItem('kn_wa_logs_v6')) {
    localStorage.setItem('kn_wa_logs_v6', JSON.stringify(DEFAULT_WA_LOGS));
  }
}

function getSettings() {
  initStore();
  return JSON.parse(localStorage.getItem('kn_settings_v6'));
}

function saveSettings(settings) {
  localStorage.setItem('kn_settings_v6', JSON.stringify(settings));
}

function getProducts() {
  initStore();
  return JSON.parse(localStorage.getItem('kn_products_v6'));
}

function saveProducts(products) {
  localStorage.setItem('kn_products_v6', JSON.stringify(products));
}

function getOrders() {
  initStore();
  return JSON.parse(localStorage.getItem('kn_orders_v6'));
}

function saveOrders(orders) {
  localStorage.setItem('kn_orders_v6', JSON.stringify(orders));
}

function getWaLogs() {
  initStore();
  return JSON.parse(localStorage.getItem('kn_wa_logs_v6'));
}

function saveWaLogs(logs) {
  localStorage.setItem('kn_wa_logs_v6', JSON.stringify(logs));
}

function resetDemoData() {
  if (!confirm('Reset semua data ke pengaturan awal demo?')) return;
  localStorage.setItem('kn_settings_v6', JSON.stringify(DEFAULT_SETTINGS));
  localStorage.setItem('kn_products_v6', JSON.stringify(DEFAULT_PRODUCTS));
  localStorage.setItem('kn_orders_v6', JSON.stringify(DEFAULT_ORDERS));
  localStorage.setItem('kn_wa_logs_v6', JSON.stringify(DEFAULT_WA_LOGS));
  location.reload();
}

function formatRupiah(num) {
  return 'Rp ' + Number(num).toLocaleString('id-ID');
}

function formatNumber(num) {
  return Number(num).toLocaleString('id-ID');
}

function normalizePhone(phone) {
  let cleaned = String(phone).replace(/\D/g, '');
  if (cleaned.startsWith('0')) {
    cleaned = '62' + cleaned.substring(1);
  }
  return cleaned;
}


function getBuyers() {
  initStore();
  return JSON.parse(localStorage.getItem('kn_buyers_v6'));
}

function saveBuyers(buyers) {
  localStorage.setItem('kn_buyers_v6', JSON.stringify(buyers));
}

function getCurrentBuyer() {
  const raw = sessionStorage.getItem('kn_current_buyer');
  return raw ? JSON.parse(raw) : null;
}

function setCurrentBuyer(buyer) {
  if (buyer) {
    sessionStorage.setItem('kn_current_buyer', JSON.stringify(buyer));
  } else {
    sessionStorage.removeItem('kn_current_buyer');
  }
}


function getSavedCart() {
  const raw = localStorage.getItem('kn_cart_v8');
  return raw ? JSON.parse(raw) : [];
}

function saveCartToStorage(cartArr) {
  localStorage.setItem('kn_cart_v8', JSON.stringify(cartArr));
}


function getFulfillmentStatusByQty(totalQty, settingsObj) {
  const s = settingsObj || getSettings();
  const minQty = Number(s.minDeliveryQty) || 40;
  const maxQty = Number(s.maxDeliveryQty) || 200;
  const qty = Number(totalQty) || 0;
  if (qty >= minQty && qty <= maxQty) {
    return 'Dikirim';
  }
  return 'Siap Diambil';
}

function getEffectiveOrderStatus(order, settingsObj) {
  if (!order) return 'Menunggu Pembayaran';
  const rawStatus = order.status || 'Menunggu Pembayaran';
  if (rawStatus === 'Dikirim' || rawStatus === 'Siap Diambil') {
    return getFulfillmentStatusByQty(order.totalQty, settingsObj);
  }
  return rawStatus;
}

function getOrderStatusBadgeClass(status) {
  if (status === 'Diproses') return 'bg-blue-100 text-blue-800';
  if (status === 'Siap Diambil') return 'bg-teal-100 text-teal-800';
  if (status === 'Dikirim') return 'bg-emerald-100 text-emerald-800';
  if (status === 'Selesai') return 'bg-stone-200 text-stone-800';
  if (status === 'Dibatalkan') return 'bg-red-100 text-red-800';
  return 'bg-amber-100 text-amber-800';
}


function isValidJpgLogoData(url) {
  if (!url || typeof url !== 'string') return false;
  const t = url.trim();
  return t.startsWith('data:image/jpeg;base64,') || t.startsWith('data:image/jpg;base64,');
}

function renderBrandLogoContainer(containerEl, settingsObj, options = {}) {
  if (!containerEl) return;
  const s = settingsObj || getSettings();
  const logoSrc = s && isValidJpgLogoData(s.logoImage) ? s.logoImage.trim() : '';
  const storeLabel = escapeHtml(s?.storeName || 'Logo Toko');

  if (logoSrc) {
    const imgCls = options.imgClass || 'w-full h-full object-cover';
    containerEl.innerHTML = `<img src="${logoSrc}" alt="Logo ${storeLabel}" class="${imgCls}">`;
  } else {
    const iconCls = options.iconClass || 'fa-solid fa-seedling';
    containerEl.innerHTML = `<i class="${iconCls}"></i>`;
  }
}


// --- INTEGRASI CLOUD FIRESTORE (SINKRONISASI ANTAR PERANGKAT / HP) ---
const FIREBASE_CONFIG = {
  apiKey: "AIzaSyBXCaVNW1ZvntxZz48N0zUGm5jq-SB4-0E",
  authDomain: "agrafolia-store.firebaseapp.com",
  projectId: "agrafolia-store",
  storageBucket: "agrafolia-store.firebasestorage.app",
  messagingSenderId: "294863637770",
  appId: "1:294863637770:web:ea65455a37bb30a6483ef3",
  measurementId: "G-40BQKZXTVR"
};

let db = null;
let isFirestoreConfigured = false;
let firestoreListenersAttached = false;

function initFirebaseFirestore() {
  if (!window.firebase || !FIREBASE_CONFIG || !FIREBASE_CONFIG.apiKey || FIREBASE_CONFIG.apiKey === "API_KEY_ANDA") {
    isFirestoreConfigured = false;
    return null;
  }
  try {
    if (!firebase.apps.length) {
      firebase.initializeApp(FIREBASE_CONFIG);
    }
    if (typeof firebase.analytics === "function") {
      try { firebase.analytics(); } catch (_) {}
    }
    db = firebase.firestore();
    isFirestoreConfigured = true;
    return db;
  } catch (err) {
    console.warn("Inisialisasi Firebase Firestore gagal:", err);
    isFirestoreConfigured = false;
    return null;
  }
}

function getFirestoreInstance() {
  if (!db) {
    return initFirebaseFirestore();
  }
  return db;
}

async function syncSettingsCloud(settingsObj) {
  const s = settingsObj || getSettings();
  saveSettings(s);
  const firestore = getFirestoreInstance();
  if (!firestore) return;
  try {
    await firestore.collection("settings").doc("store_config").set(s, { merge: true });
  } catch (err) {
    console.warn("Gagal menyinkronkan settings ke Firestore:", err);
  }
}

async function syncBuyerCloud(buyerObj) {
  if (!buyerObj || !buyerObj.username) return;
  const firestore = getFirestoreInstance();
  if (!firestore) return;
  try {
    const cleanId = String(buyerObj.username).trim().toLowerCase();
    await firestore.collection("buyers").doc(cleanId).set(buyerObj, { merge: true });
  } catch (err) {
    console.warn("Gagal menyinkronkan akun pembeli ke Firestore:", err);
  }
}

async function deleteBuyerCloud(username) {
  if (!username) return;
  const firestore = getFirestoreInstance();
  if (!firestore) return;
  try {
    await firestore.collection("buyers").doc(String(username).trim().toLowerCase()).delete();
  } catch (err) {
    console.warn("Gagal menghapus akun pembeli di Firestore:", err);
  }
}

async function syncOrderCloud(orderObj) {
  if (!orderObj || !orderObj.id) return;
  const firestore = getFirestoreInstance();
  if (!firestore) return;
  try {
    await firestore.collection("orders").doc(String(orderObj.id).trim()).set(orderObj, { merge: true });
  } catch (err) {
    console.warn("Gagal menyinkronkan pesanan ke Firestore:", err);
  }
}

async function syncProductCloud(productObj) {
  if (!productObj || !productObj.id) return;
  const firestore = getFirestoreInstance();
  if (!firestore) return;
  try {
    await firestore.collection("products").doc(String(productObj.id).trim()).set(productObj, { merge: true });
  } catch (err) {
    console.warn("Gagal menyinkronkan produk ke Firestore:", err);
  }
}

async function deleteProductCloud(productId) {
  if (!productId) return;
  const firestore = getFirestoreInstance();
  if (!firestore) return;
  try {
    await firestore.collection("products").doc(String(productId).trim()).delete();
  } catch (err) {
    console.warn("Gagal menghapus produk di Firestore:", err);
  }
}

async function syncWaLogCloud(logObj) {
  if (!logObj) return;
  const firestore = getFirestoreInstance();
  if (!firestore) return;
  try {
    const docId = `${Date.now()}_${String(logObj.orderId || "LOG")}`;
    await firestore.collection("wa_logs").doc(docId).set(logObj, { merge: true });
  } catch (err) {
    console.warn("Gagal menyinkronkan log WA ke Firestore:", err);
  }
}

async function pullFirestoreSnapshotOnce() {
  const firestore = getFirestoreInstance();
  if (!firestore) return false;
  try {
    const configDoc = await firestore.collection("settings").doc("store_config").get();
    if (configDoc.exists) {
      const localS = getSettings();
      const remoteS = configDoc.data() || {};
      saveSettings({
        ...localS,
        ...remoteS,
        adminPassHash: remoteS.adminPassHash || localS.adminPassHash || hashSecret('1234')
      });
    }

    const buyersSnap = await firestore.collection("buyers").get();
    if (!buyersSnap.empty) {
      saveBuyers(buyersSnap.docs.map(d => d.data()));
    }

    const productsSnap = await firestore.collection("products").get();
    if (!productsSnap.empty) {
      saveProducts(productsSnap.docs.map(d => d.data()));
    }

    const ordersSnap = await firestore.collection("orders").get();
    if (!ordersSnap.empty) {
      saveOrders(ordersSnap.docs.map(d => d.data()));
    }
    return true;
  } catch (err) {
    console.warn("Gagal menarik data awal Firestore:", err);
    return false;
  }
}

function subscribeFirestoreRealtime(onDataChange) {
  const firestore = getFirestoreInstance();
  if (!firestore || firestoreListenersAttached) return;
  firestoreListenersAttached = true;

  firestore.collection("settings").doc("store_config").onSnapshot((doc) => {
    if (doc.exists) {
      saveSettings({ ...getSettings(), ...doc.data() });
      if (typeof onDataChange === "function") onDataChange("settings");
    }
  }, (err) => console.warn("Listener settings error:", err));

  firestore.collection("buyers").onSnapshot((snap) => {
    if (!snap.empty) {
      saveBuyers(snap.docs.map(d => d.data()));
      if (typeof onDataChange === "function") onDataChange("buyers");
    }
  }, (err) => console.warn("Listener buyers error:", err));

  firestore.collection("products").onSnapshot((snap) => {
    if (!snap.empty) {
      saveProducts(snap.docs.map(d => d.data()));
      if (typeof onDataChange === "function") onDataChange("products");
    }
  }, (err) => console.warn("Listener products error:", err));

  firestore.collection("orders").onSnapshot((snap) => {
    if (!snap.empty) {
      saveOrders(snap.docs.map(d => d.data()));
      if (typeof onDataChange === "function") onDataChange("orders");
    }
  }, (err) => console.warn("Listener orders error:", err));
}


function isFirebaseConnected() {
  return Boolean(isFirestoreConfigured && getFirestoreInstance());
}


function getDefaultPurchaseUrl() {
  try {
    const loc = window.location;
    if (loc && loc.origin && loc.origin !== 'null' && !loc.protocol.startsWith('file')) {
      const basePath = loc.pathname.replace(/\/(admin|auth)\.html$/i, '/index.html').replace(/\/$/, '/index.html');
      return loc.origin + basePath;
    }
  } catch (_) {}
  return 'https://agrafolia-store.github.io/index.html';
}

function renderQrCodeToElement(containerId, targetUrl, size = 210) {
  const el = document.getElementById(containerId);
  if (!el) return;
  const cleanUrl = (targetUrl || '').trim() || getDefaultPurchaseUrl();
  const quietZone = Math.max(24, Math.round(size * 0.14)); // Pinggiran putih lebar ~14%
  const totalSize = size + quietZone * 2;
  el.innerHTML = '';
  el.style.backgroundColor = '#ffffff';

  if (window.QRCode) {
    const tempHolder = document.createElement('div');
    new QRCode(tempHolder, {
      text: cleanUrl,
      width: size,
      height: size,
      colorDark: '#000000',
      colorLight: '#ffffff',
      correctLevel: QRCode.CorrectLevel.M
    });

    const finalizeCanvas = () => {
      const srcCanvas = tempHolder.querySelector('canvas');
      const srcImg = tempHolder.querySelector('img');
      const outCanvas = document.createElement('canvas');
      outCanvas.width = totalSize;
      outCanvas.height = totalSize;
      outCanvas.style.width = totalSize + 'px';
      outCanvas.style.height = totalSize + 'px';
      outCanvas.style.maxWidth = '100%';
      outCanvas.style.height = 'auto';
      outCanvas.style.imageRendering = 'pixelated';

      const ctx = outCanvas.getContext('2d');
      ctx.imageSmoothingEnabled = false;
      ctx.fillStyle = '#ffffff';
      ctx.fillRect(0, 0, totalSize, totalSize);

      if (srcCanvas) {
        ctx.drawImage(srcCanvas, quietZone, quietZone, size, size);
      } else if (srcImg && srcImg.complete && srcImg.naturalWidth > 0) {
        ctx.drawImage(srcImg, quietZone, quietZone, size, size);
      }
      el.innerHTML = '';
      el.appendChild(outCanvas);
    };

    if (tempHolder.querySelector('canvas')) {
      finalizeCanvas();
    } else {
      setTimeout(finalizeCanvas, 60);
    }
  } else {
    const img = document.createElement('img');
    img.src = 'https://api.qrserver.com/v1/create-qr-code/?size=' + totalSize + 'x' + totalSize + '&margin=24&color=000000&bgcolor=ffffff&ecc=M&data=' + encodeURIComponent(cleanUrl);
    img.alt = 'QR Code Link Pembelian';
    img.className = 'w-full h-full object-contain bg-white p-4';
    el.appendChild(img);
  }
}

function downloadQrCodePng(containerId, filename) {
  const el = document.getElementById(containerId);
  if (!el) return;
  const canvas = el.querySelector('canvas');
  const img = el.querySelector('img');
  let dataUrl = '';
  if (canvas) {
    // Ekspor ulang dengan bingkai putih ekstra agar tetap aman saat dicetak atau dikirim
    const pad = 28;
    const exportCanvas = document.createElement('canvas');
    exportCanvas.width = canvas.width + pad * 2;
    exportCanvas.height = canvas.height + pad * 2;
    const ctx = exportCanvas.getContext('2d');
    ctx.imageSmoothingEnabled = false;
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, exportCanvas.width, exportCanvas.height);
    ctx.drawImage(canvas, pad, pad);
    dataUrl = exportCanvas.toDataURL('image/png');
  } else if (img && img.src) {
    dataUrl = img.src;
  }
  if (!dataUrl) {
    alert('QR Code belum siap diunduh.');
    return;
  }
  const a = document.createElement('a');
  a.href = dataUrl;
  a.download = filename || 'barcode-link-pembelian-agrafolia.png';
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
}


function printBarcodeCard(containerId, storeTitle, urlText) {
  const el = document.getElementById(containerId);
  if (!el) return;
  const canvas = el.querySelector('canvas');
  const img = el.querySelector('img');
  let dataUrl = '';
  if (canvas) {
    dataUrl = canvas.toDataURL('image/png');
  } else if (img && img.src) {
    dataUrl = img.src;
  }
  if (!dataUrl) {
    alert('Barcode belum siap dicetak.');
    return;
  }

  const safeTitle = escapeHtml(storeTitle || 'Agrafolia');
  const safeUrl = escapeHtml(urlText || getDefaultPurchaseUrl());
  const printWin = window.open('', '_blank', 'width=480,height=640');
  if (!printWin) {
    alert('Izinkan pop-up browser terlebih dahulu untuk mencetak barcode.');
    return;
  }

  printWin.document.write(`<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8">
  <title>Cetak Barcode - ${safeTitle}</title>
  <style>
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 24px;
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #ffffff;
      color: #111827;
      display: flex;
      justify-content: center;
      align-items: center;
      min-height: 100vh;
    }
    .card {
      width: 320px;
      border: 2px solid #1b3b18;
      border-radius: 16px;
      padding: 20px;
      text-align: center;
      background: #ffffff;
    }
    .brand {
      font-size: 18px;
      font-weight: 800;
      color: #1b3b18;
      margin-bottom: 4px;
    }
    .subtitle {
      font-size: 12px;
      color: #4b5563;
      margin-bottom: 16px;
    }
    .qr-box {
      display: inline-flex;
      justify-content: center;
      align-items: center;
      padding: 14px;
      background: #ffffff;
      border: 1px solid #e5e7eb;
      border-radius: 12px;
      margin-bottom: 14px;
    }
    .qr-box img {
      display: block;
      width: 210px;
      height: 210px;
      image-rendering: pixelated;
    }
    .cta {
      font-size: 13px;
      font-weight: 700;
      color: #111827;
      margin-bottom: 6px;
    }
    .url {
      font-size: 10px;
      color: #6b7280;
      word-break: break-all;
      font-family: monospace;
    }
    @media print {
      body { padding: 0; min-height: auto; }
      .card { border: 1.5px solid #000000; }
    }
  </style>
</head>
<body>
  <div class="card">
    <div class="brand">${safeTitle}</div>
    <div class="subtitle">Katalog &amp; Pemesanan Bibit Tanaman</div>
    <div class="qr-box">
      <img id="qr-print-img" src="${dataUrl}" alt="Barcode Pembelian ${safeTitle}">
    </div>
    <div class="cta">Scan Barcode untuk Masuk Link Pembelian</div>
    <div class="url">${safeUrl}</div>
  </div>
  <script>
    const imgEl = document.getElementById('qr-print-img');
    function triggerPrint() {
      setTimeout(() => {
        window.print();
      }, 150);
    }
    if (imgEl.complete) {
      triggerPrint();
    } else {
      imgEl.onload = triggerPrint;
      imgEl.onerror = triggerPrint;
    }
  </script>
</body>
</html>`);
  printWin.document.close();
}
