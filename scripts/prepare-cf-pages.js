const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
const SRC_PUBLIC = path.join(ROOT, 'public');
const OUT_DIR = path.join(ROOT, 'dist-pages');

function rmDir(dir) {
  if (fs.existsSync(dir)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function copyFiltered(src, dest) {
  fs.mkdirSync(dest, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    const srcPath = path.join(src, entry.name);
    const destPath = path.join(dest, entry.name);
    const rel = path.relative(SRC_PUBLIC, srcPath).replace(/\\/g, '/');

    // Exclude >24 MiB installers (Cloudflare Pages 25 MiB per-file limit — Zovio.apk ~17 MB is included!)
    if (!entry.isDirectory() && fs.statSync(srcPath).size > 24 * 1024 * 1024) {
      console.log('Skipping >24 MiB binary for CF Pages:', rel);
      continue;
    }
    if (entry.name === '.assetsignore') continue;

    if (entry.isDirectory()) {
      copyFiltered(srcPath, destPath);
    } else {
      fs.copyFileSync(srcPath, destPath);
    }
  }
}

rmDir(OUT_DIR);
copyFiltered(SRC_PUBLIC, OUT_DIR);
fs.copyFileSync(path.join(ROOT, 'cloudflare', 'pages-worker.js'), path.join(OUT_DIR, '_worker.js'));
fs.copyFileSync(path.join(ROOT, 'cloudflare', 'pages-routes.json'), path.join(OUT_DIR, '_routes.json'));

let count = 0;
let maxBytes = 0;
let maxFile = '';
function audit(dir) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, e.name);
    if (e.isDirectory()) audit(full);
    else {
      const sz = fs.statSync(full).size;
      count++;
      if (sz > maxBytes) { maxBytes = sz; maxFile = path.relative(OUT_DIR, full); }
    }
  }
}
audit(OUT_DIR);
console.log(`Prepared dist-pages: ${count} files (largest: ${maxFile} ${(maxBytes / 1024).toFixed(1)} KiB)`);
