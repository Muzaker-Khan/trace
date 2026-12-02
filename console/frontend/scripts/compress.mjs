// Runs after `vite build`: writes a Brotli and a gzip copy beside every script
// and stylesheet in dist/assets. The backend serves the smallest copy the
// browser accepts, so nothing is compressed at request time and no
// compression library is needed.
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { brotliCompressSync, constants, gzipSync } from "node:zlib";

const dir = join(import.meta.dirname, "..", "dist", "assets");
let raw = 0;
let br = 0;
for (const name of readdirSync(dir)) {
  if (!/\.(js|css)$/.test(name)) continue;
  const data = readFileSync(join(dir, name));
  const brotli = brotliCompressSync(data, { params: { [constants.BROTLI_PARAM_QUALITY]: 11 } });
  writeFileSync(join(dir, `${name}.br`), brotli);
  writeFileSync(join(dir, `${name}.gz`), gzipSync(data, { level: 9 }));
  raw += data.length;
  br += brotli.length;
}
console.log(`compressed assets: ${(raw / 1024).toFixed(0)} kB -> ${(br / 1024).toFixed(0)} kB (brotli)`);
