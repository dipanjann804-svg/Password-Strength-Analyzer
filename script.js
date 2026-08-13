

const LC = "abcdefghijklmnopqrstuvwxyz";
const UC = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIG = "0123456789";
const PUNC = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";

const HISTORY_KEY = "vc_pw_history_hashes";
const HISTORY_MAX = 25;

const strengthColors = ["#ff5b6a", "#ff5b6a", "#ffc857", "#4fe0a8", "#5fd0ff"];
const strengthNames = ["Weak", "Weak", "Okay", "Strong", "Very Strong"];


const COMMON_PASSWORDS = [
  "123456","123456789","qwerty","password","12345","qwerty123","1q2w3e",
  "12345678","111111","1234567890","1234567","123123","000000","iloveyou",
  "1234","1q2w3e4r5t","dragon","monkey","letmein","football","abc123",
  "welcome","admin","login","master","hello","freedom","whatever","qazwsx",
  "trustno1","password1","password123","passw0rd","sunshine","princess",
  "flower","superman","batman","shadow","michael","jennifer","hunter",
  "654321","666666","121212","admin123","qwertyuiop","1qaz2wsx","zaq12wsx",
  "asdfghjkl","letmein123","charlie","donald","liverpool","chelsea","arsenal",
  "starwars","internet","access","secret","summer","winter","spring",
  "autumn","ninja","pokemon","baseball","basketball","soccer","hockey",
  "cheese","google","yahoo","facebook","instagram","twitter","apple",
  "iloveyou1","p@ssw0rd","p@ssword","changeme","default","guest","test",
  "temp123","new123","aaaaaa","abcdef","abcdefg","asdf1234","zxcvbnm",
  "666999","121213","q1w2e3r4","1qaz2wsx3edc","000000000","987654321"
];


async function sha256Hex(text) {
  const enc = new TextEncoder().encode(text);
  const buf = await crypto.subtle.digest("SHA-256", enc);
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, "0")).join("");
}


function secureRandomIndex(max) {
  const range = 256 - (256 % max);
  const arr = new Uint8Array(1);
  let x;
  do {
    crypto.getRandomValues(arr);
    x = arr[0];
  } while (x >= range);
  return x % max;
}

function getHistory() {
  try {
    return JSON.parse(localStorage.getItem(HISTORY_KEY)) || [];
  } catch (e) {
    return [];
  }
}
function saveHistory(list) {
  try {
    localStorage.setItem(HISTORY_KEY, JSON.stringify(list.slice(-HISTORY_MAX)));
  } catch (e) { /* storage unavailable - fail silently */ }
}

function hasWeakPattern(pw) {
  if (/(.)\1{3,}/.test(pw)) return true; 
  const lower = pw.toLowerCase();
  const sequences = [
    "abcdefghijklmnopqrstuvwxyz",
    "0123456789",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm"
  ];
  for (const seq of sequences) {
    for (let i = 0; i <= seq.length - 4; i++) {
      const chunk = seq.slice(i, i + 4);
      const rev = chunk.split("").reverse().join("");
      if (lower.includes(chunk) || lower.includes(rev)) return true;
    }
  }
  return false;
}

function isCommonPassword(pw) {
  const lower = pw.toLowerCase();
  if (COMMON_PASSWORDS.includes(lower)) return true;
  // strip trailing digits/symbols, e.g. "password123" -> "password"
  const stripped = lower.replace(/[0-9!@#$%^&*]+$/, "");
  return stripped.length >= 4 && COMMON_PASSWORDS.includes(stripped);
}

// ---------- entropy / crack-time estimate ----------
function poolSizeFor(pw) {
  let size = 0;
  if (/[a-z]/.test(pw)) size += 26;
  if (/[A-Z]/.test(pw)) size += 26;
  if (/[0-9]/.test(pw)) size += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) size += 32;
  return size || 1;
}

function humanizeSeconds(seconds) {
  if (!isFinite(seconds)) return "effectively never";
  const units = [
    ["century", 60 * 60 * 24 * 365 * 100],
    ["year", 60 * 60 * 24 * 365],
    ["day", 60 * 60 * 24],
    ["hour", 60 * 60],
    ["minute", 60],
    ["second", 1]
  ];
  if (seconds < 1) return "instantly";
  for (const [name, secs] of units) {
    if (seconds >= secs) {
      const val = seconds / secs;
      const rounded = val >= 100 ? Math.round(val).toLocaleString() : val.toFixed(1);
      return `${rounded} ${name}${val >= 1.5 ? "s" : ""}`;
    }
  }
  return "instantly";
}

function estimateCrackTime(pw) {
  if (!pw) return "—";
  const pool = poolSizeFor(pw);
  const combinations = Math.pow(pool, pw.length);
  // Assume a fast offline attack: 10 billion guesses/sec (typical GPU rig
  // cracking a weakly-hashed or unsalted password).
  const guessesPerSecond = 1e10;
  const avgGuesses = combinations / 2;
  const seconds = avgGuesses / guessesPerSecond;
  return humanizeSeconds(seconds);
}

// ---------- scoring ----------
function analyzeChecks(pw, historyHashes, currentHash) {
  const checks = {
    len: pw.length >= 12,
    lc: /[a-z]/.test(pw),
    uc: /[A-Z]/.test(pw),
    dig: /[0-9]/.test(pw),
    sym: /[^a-zA-Z0-9]/.test(pw),
    pattern: !hasWeakPattern(pw),
    common: !isCommonPassword(pw),
    reuse: !currentHash || !historyHashes.includes(currentHash)
  };
  return checks;
}

function scoreFromChecks(pw, checks) {
  if (!pw) return 0;
  if (!checks.common) return 1;
  let score = [checks.len, checks.lc, checks.uc, checks.dig, checks.sym].filter(Boolean).length;
  if (!checks.pattern) score = Math.max(1, score - 2);
  if (!checks.reuse) score = Math.max(1, score - 1);
  return Math.max(1, Math.min(5, score));
}

// ---------- password generation (used for suggestions) ----------
function generateStrongPassword(length) {
  const activeSets = [LC, UC, DIG, PUNC];
  let pool = activeSets.join("");
  let chars = activeSets.map(set => set[secureRandomIndex(set.length)]);
  while (chars.length < length) {
    chars.push(pool[secureRandomIndex(pool.length)]);
  }
  for (let i = chars.length - 1; i > 0; i--) {
    const j = secureRandomIndex(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join("");
}

// ============================================================
// DOM wiring
// ============================================================

const checkInput = document.getElementById('checkInput');
const checkToggleBtn = document.getElementById('checkToggleBtn');
const checkEyeIcon = document.getElementById('checkEyeIcon');
const checkStrengthFill = document.getElementById('checkStrengthFill');
const checkStrengthLabel = document.getElementById('checkStrengthLabel');
const criteriaList = document.getElementById('criteria');
const crackTimeEl = document.getElementById('crackTime');
const commonAlert = document.getElementById('commonAlert');
const reuseAlert = document.getElementById('reuseAlert');
const suggestBtn = document.getElementById('suggestBtn');
const markUsedBtn = document.getElementById('markUsedBtn');
const clearHistoryBtn = document.getElementById('clearHistoryBtn');
const suggestionsEl = document.getElementById('suggestions');
const toast = document.getElementById('toast');

let checkRevealed = false;
let currentHash = null; // hash of whatever is currently in the input

function setCheckEyeIcon() {
  checkToggleBtn.innerHTML = checkRevealed
    ? '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M3 3l18 18"/><path d="M10.6 5.1A10.9 10.9 0 0 1 12 5c7 0 10.5 7 10.5 7a13.4 13.4 0 0 1-3.1 3.9M6.6 6.6C3.6 8.5 1.5 12 1.5 12s3.5 7 10.5 7a10.6 10.6 0 0 0 4.4-.9"/><path d="M9.9 9.9a3 3 0 0 0 4.2 4.2"/></svg>'
    : '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M1.5 12S5 5 12 5s10.5 7 10.5 7-3.5 7-10.5 7S1.5 12 1.5 12Z"/><circle cx="12" cy="12" r="3"/></svg>';
  checkToggleBtn.title = checkRevealed ? 'Hide password' : 'Show password';
  checkToggleBtn.setAttribute('aria-label', checkToggleBtn.title);
  checkInput.type = checkRevealed ? 'text' : 'password';
}

function showToast(msg) {
  toast.textContent = msg;
  toast.classList.add('show');
  setTimeout(() => toast.classList.remove('show'), 1600);
}

function resetUI() {
  checkStrengthFill.style.width = '0%';
  checkStrengthFill.style.background = 'var(--ink-dim)';
  checkStrengthLabel.textContent = '—';
  checkStrengthLabel.style.color = 'var(--ink-dim)';
  criteriaList.querySelectorAll('li').forEach(li => li.classList.remove('met'));
  crackTimeEl.textContent = '—';
  commonAlert.classList.remove('show');
  reuseAlert.classList.remove('show');
  suggestionsEl.innerHTML = '';
  currentHash = null;
}

function renderChecks(checks) {
  criteriaList.querySelectorAll('li').forEach(li => {
    li.classList.toggle('met', !!checks[li.dataset.key]);
  });
  commonAlert.classList.toggle('show', !checks.common);
  reuseAlert.classList.toggle('show', !checks.reuse);
}

function renderScore(score) {
  const idx = Math.max(0, score - 1);
  checkStrengthFill.style.width = ((score / 5) * 100) + '%';
  checkStrengthFill.style.background = strengthColors[idx];
  checkStrengthLabel.textContent = score === 0 ? '—' : strengthNames[idx];
  checkStrengthLabel.style.color = strengthColors[idx];
}

async function runAnalysis() {
  const value = checkInput.value;
  if (!value) {
    resetUI();
    return;
  }
  currentHash = await sha256Hex(value);
  const history = getHistory();
  const checks = analyzeChecks(value, history, currentHash);
  const score = scoreFromChecks(value, checks);
  renderChecks(checks);
  renderScore(score);
  crackTimeEl.textContent = estimateCrackTime(value);
}

function renderSuggestions() {
  const baseLen = Math.max(16, Math.min(24, checkInput.value.length || 16));
  suggestionsEl.innerHTML = '';
  for (let i = 0; i < 3; i++) {
    const pw = generateStrongPassword(baseLen);
    const row = document.createElement('div');
    row.className = 'suggestion-item';
    const pwSpan = document.createElement('span');
    pwSpan.className = 'pw';
    pwSpan.textContent = pw;
    const hint = document.createElement('span');
    hint.className = 'copy-hint';
    hint.textContent = 'Copy';
    row.appendChild(pwSpan);
    row.appendChild(hint);
    row.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(pw);
        showToast('Copied to clipboard');
      } catch (e) {
        showToast('Copy failed — select manually');
      }
    });
    suggestionsEl.appendChild(row);
  }
}

checkInput.addEventListener('input', runAnalysis);

checkToggleBtn.addEventListener('click', () => {
  checkRevealed = !checkRevealed;
  setCheckEyeIcon();
  checkInput.focus();
});

suggestBtn.addEventListener('click', renderSuggestions);

markUsedBtn.addEventListener('click', async () => {
  const value = checkInput.value;
  if (!value) return;
  const hash = await sha256Hex(value);
  const history = getHistory();
  if (!history.includes(hash)) {
    history.push(hash);
    saveHistory(history);
    showToast('Saved to your password history');
  } else {
    showToast('Already in your history');
  }
  runAnalysis();
});

clearHistoryBtn.addEventListener('click', () => {
  localStorage.removeItem(HISTORY_KEY);
  showToast('Password history cleared');
  runAnalysis();
});

setCheckEyeIcon();
resetUI();

// ============================================================
// Decorative animated network background
// ============================================================
(function () {
  const canvas = document.getElementById('network');
  const ctx = canvas.getContext('2d');
  const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  if (reduceMotion) return;

  let w, h, nodes;
  const LINK_DIST = 150;
  const NODE_COUNT_DIVISOR = 18000; // higher = fewer nodes

  function viewportSize() {
    if (window.visualViewport) {
      return { w: window.visualViewport.width, h: window.visualViewport.height };
    }
    return { w: window.innerWidth, h: window.innerHeight };
  }

  let lastW = 0, lastH = 0;
  const RESIZE_THRESHOLD_W = 40;
  const RESIZE_THRESHOLD_H = 120;

  function resize() {
    const size = viewportSize();
    w = canvas.width = size.w;
    h = canvas.height = size.h;
    canvas.style.width = size.w + 'px';
    canvas.style.height = size.h + 'px';

    const isRealResize =
      !nodes ||
      Math.abs(size.w - lastW) > RESIZE_THRESHOLD_W ||
      Math.abs(size.h - lastH) > RESIZE_THRESHOLD_H;

    if (isRealResize) {
      lastW = size.w;
      lastH = size.h;
      const count = Math.min(90, Math.max(30, Math.floor((w * h) / NODE_COUNT_DIVISOR)));
      nodes = new Array(count).fill(0).map(() => ({
        x: Math.random() * w,
        y: Math.random() * h,
        vx: (Math.random() - 0.5) * 0.25,
        vy: (Math.random() - 0.5) * 0.25,
        r: Math.random() * 1.6 + 1.2
      }));
    } else {
      nodes.forEach(n => {
        n.x = Math.min(n.x, w);
        n.y = Math.min(n.y, h);
      });
    }
  }

  let resizeQueued = false;
  function queueResize() {
    if (resizeQueued) return;
    resizeQueued = true;
    requestAnimationFrame(() => {
      resize();
      resizeQueued = false;
    });
  }

  window.addEventListener('resize', queueResize);
  window.addEventListener('orientationchange', queueResize);
  if (window.visualViewport) {
    window.visualViewport.addEventListener('resize', queueResize);
    window.visualViewport.addEventListener('scroll', queueResize);
  }
  resize();

  function step() {
    ctx.clearRect(0, 0, w, h);

    nodes.forEach(n => {
      n.x += n.vx;
      n.y += n.vy;
      if (n.x < 0 || n.x > w) n.vx *= -1;
      if (n.y < 0 || n.y > h) n.vy *= -1;
    });


    for (let i = 0; i < nodes.length; i++) {
      for (let j = i + 1; j < nodes.length; j++) {
        const a = nodes[i], b = nodes[j];
        const dx = a.x - b.x, dy = a.y - b.y;
        const dist = Math.sqrt(dx * dx + dy * dy);
        if (dist < LINK_DIST) {
          const alpha = (1 - dist / LINK_DIST) * 0.35;
          ctx.strokeStyle = `rgba(95, 208, 255, ${alpha})`;
          ctx.lineWidth = 1;
          ctx.beginPath();
          ctx.moveTo(a.x, a.y);
          ctx.lineTo(b.x, b.y);
          ctx.stroke();
        }
      }
    }


    nodes.forEach(n => {
      const grad = ctx.createRadialGradient(n.x, n.y, 0, n.x, n.y, n.r * 6);
      grad.addColorStop(0, 'rgba(10, 232, 91, 0.9)');
      grad.addColorStop(1, 'rgba(19, 86, 106, 0)');
      ctx.fillStyle = grad;
      ctx.beginPath();
      ctx.arc(n.x, n.y, n.r * 6, 0, Math.PI * 2);
      ctx.fill();

      ctx.fillStyle = 'rgba(61, 114, 101, 0.95)';
      ctx.beginPath();
      ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
      ctx.fill();
    });

    requestAnimationFrame(step);
  }
  requestAnimationFrame(step);
})();