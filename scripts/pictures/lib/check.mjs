/**
 * Check a README's pictures against Caido's limits, the same way `caido-dev build`
 * embeds them: each image as WebP of at most 100 KiB (quality lowered as needed),
 * at most 40 million pixels in (all frames of a GIF), README at most 2 MiB after.
 *
 *   node check.mjs [README.md]
 */
import fs from "node:fs";
import path from "node:path";
import sharp from "sharp";

const MAX_IMAGE = 100 * 1024;
const MAX_README = 2 * 1024 * 1024;
const MAX_PIXELS = 40_000_000;

const readme = process.argv[2] ?? "README.md";
const text = fs.readFileSync(readme, "utf8");
const root = path.dirname(readme);
const urls = [...text.matchAll(/!\[[^\]]*\]\(([^)\s]+)/g), ...text.matchAll(/<img[^>]+src="([^"]+)"/g)]
  .map((m) => m[1])
  .filter((u) => !/^[a-z]+:/i.test(u));

let failed = false;
let size = Buffer.byteLength(text);
for (const url of [...new Set(urls)]) {
  const input = fs.readFileSync(path.join(root, url));
  const meta = await sharp(input, { animated: true, limitInputPixels: false }).metadata();
  const pixels = meta.width * (meta.pageHeight ?? meta.height) * (meta.pages ?? 1);
  let line = `${url}: ${(pixels / 1e6).toFixed(1)}M pixels`;
  if (pixels > MAX_PIXELS) {
    console.log(`${line}  FAIL: over ${MAX_PIXELS / 1e6}M pixels`);
    failed = true;
    continue;
  }
  let bytes;
  let quality;
  for (quality of [80, 70, 60, 50, 40, 30, 20]) {
    bytes = (await sharp(input, { animated: true, limitInputPixels: MAX_PIXELS })
      .resize({ width: 1600, height: 1600, fit: "inside", withoutEnlargement: true })
      .webp({ quality, effort: 6 }).toBuffer()).length;
    if (bytes <= MAX_IMAGE) break;
  }
  line += `, ${(bytes / 1024) | 0} KB as WebP at quality ${quality}`;
  if (bytes > MAX_IMAGE) { line += "  FAIL: over 100 KB"; failed = true; }
  else if (quality <= 40) line += "  (blurry: consider a smaller picture)";
  console.log(line);
  size += Math.ceil(bytes / 3) * 4;
}
console.log(`README after embedding: about ${(size / 1024) | 0} KB of ${MAX_README / 1024} KB${size > MAX_README ? "  FAIL" : ""}`);
if (failed || size > MAX_README) process.exit(1);
