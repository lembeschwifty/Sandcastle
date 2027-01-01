/* Minimal QR encoder: byte mode, error correction L, versions 1 to 5
   (up to 106 bytes), which covers any pairing link. Zero dependencies.
   qrMatrix(text) returns rows of booleans, or null if text is too long. */
"use strict";

function qrMatrix(text) {
  const CAP = [[19, 7], [34, 10], [55, 15], [80, 20], [108, 26]];
  const bytes = Array.from(new TextEncoder().encode(text));
  const version = CAP.findIndex(([data]) => bytes.length + 2 <= data) + 1;
  if (!version) return null;
  const [dataLen, eccLen] = CAP[version - 1];
  const size = 17 + 4 * version;

  // data codewords: mode 0100, 8-bit length, bytes, terminator, padding
  const nibbles = [4, bytes.length >> 4, bytes.length & 15];
  bytes.forEach((b) => nibbles.push(b >> 4, b & 15));
  nibbles.push(0);
  const words = [];
  for (let i = 0; i < nibbles.length; i += 2) words.push(nibbles[i] << 4 | nibbles[i + 1]);
  for (let pad = 0xec; words.length < dataLen; pad ^= 0xec ^ 0x11) words.push(pad);

  // Reed-Solomon over GF(256), polynomial 0x11d
  const mul = (a, b) => {
    let r = 0;
    for (let i = 7; i >= 0; i--) r = (r << 1) ^ ((r >> 7) * 0x11d) ^ (((b >> i) & 1) * a);
    return r;
  };
  const gen = new Array(eccLen).fill(0);
  gen[eccLen - 1] = 1;
  for (let i = 0, root = 1; i < eccLen; i++, root = mul(root, 2)) {
    for (let j = 0; j < eccLen; j++) gen[j] = mul(gen[j], root) ^ (gen[j + 1] || 0);
  }
  const ecc = new Array(eccLen).fill(0);
  words.forEach((w) => {
    const f = w ^ ecc.shift();
    ecc.push(0);
    gen.forEach((g, i) => { ecc[i] ^= mul(g, f); });
  });
  const all = words.concat(ecc);

  // fixed patterns
  const grid = Array.from({ length: size }, () => new Array(size).fill(false));
  const fixed = Array.from({ length: size }, () => new Array(size).fill(false));
  const set = (x, y, on) => {
    if (x < 0 || y < 0 || x >= size || y >= size) return;
    grid[y][x] = !!on; fixed[y][x] = true;
  };
  for (let i = 0; i < size; i++) { set(6, i, i % 2 === 0); set(i, 6, i % 2 === 0); }
  [[3, 3], [size - 4, 3], [3, size - 4]].forEach(([cx, cy]) => {
    for (let dy = -4; dy <= 4; dy++) for (let dx = -4; dx <= 4; dx++) {
      const d = Math.max(Math.abs(dx), Math.abs(dy));
      set(cx + dx, cy + dy, d !== 2 && d !== 4);
    }
  });
  if (version > 1) {
    for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++) {
      set(size - 7 + dx, size - 7 + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
    }
  }
  const format = (mask) => {
    const data = 1 << 3 | mask;
    let rem = data;
    for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >> 9) * 0x537);
    const bits = (data << 10 | rem) ^ 0x5412;
    const bit = (i) => (bits >> i) & 1;
    for (let i = 0; i < 6; i++) set(8, i, bit(i));
    set(8, 7, bit(6)); set(8, 8, bit(7)); set(7, 8, bit(8));
    for (let i = 9; i < 15; i++) set(14 - i, 8, bit(i));
    for (let i = 0; i < 8; i++) set(size - 1 - i, 8, bit(i));
    for (let i = 8; i < 15; i++) set(8, size - 15 + i, bit(i));
    set(8, size - 8, true);
  };
  format(0);

  // data, in the two-column zigzag from the bottom right
  let n = 0;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let v = 0; v < size; v++) for (let j = 0; j < 2; j++) {
      const x = right - j;
      const y = ((right + 1) & 2) === 0 ? size - 1 - v : v;
      if (!fixed[y][x] && n < all.length * 8) {
        grid[y][x] = ((all[n >> 3] >> (7 - (n & 7))) & 1) === 1;
        n++;
      }
    }
  }

  // choose the mask with the fewest long runs and solid 2x2 blocks
  const masks = [
    (x, y) => (x + y) % 2, (x, y) => y % 2, (x) => x % 3, (x, y) => (x + y) % 3,
    (x, y) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2,
    (x, y) => x * y % 2 + x * y % 3, (x, y) => (x * y % 2 + x * y % 3) % 2,
    (x, y) => ((x + y) % 2 + x * y % 3) % 2,
  ];
  const flip = (m) => {
    for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) {
      if (!fixed[y][x] && masks[m](x, y) === 0) grid[y][x] = !grid[y][x];
    }
  };
  const penalty = () => {
    let score = 0;
    for (let a = 0; a < size; a++) {
      let runX = 1, runY = 1;
      for (let b = 1; b < size; b++) {
        runX = grid[a][b] === grid[a][b - 1] ? runX + 1 : 1;
        runY = grid[b][a] === grid[b - 1][a] ? runY + 1 : 1;
        score += (runX === 5 ? 3 : runX > 5 ? 1 : 0) + (runY === 5 ? 3 : runY > 5 ? 1 : 0);
        if (a && grid[a][b] === grid[a][b - 1] && grid[a][b] === grid[a - 1][b]
            && grid[a][b] === grid[a - 1][b - 1]) score += 3;
      }
    }
    return score;
  };
  let best = 0, bestScore = Infinity;
  for (let m = 0; m < 8; m++) {
    flip(m); format(m);
    const s = penalty();
    if (s < bestScore) { best = m; bestScore = s; }
    flip(m);
  }
  flip(best); format(best);
  return grid;
}

if (typeof module !== "undefined") module.exports = { qrMatrix };
