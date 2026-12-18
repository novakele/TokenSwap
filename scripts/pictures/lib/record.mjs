/**
 * README pictures: numbered marks for stills, and GIFs with a cursor and captions.
 * Copied into each plugin's scripts/pictures/lib/. Change it here first, then copy it again.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import ffmpeg from "ffmpeg-static";
import sharp from "sharp";

/** Caido's README limit for a GIF, all frames together. */
export const MAX_GIF_PIXELS = 40_000_000;
const ORANGE = "#ff6a2b"; // marks
const AMBER = "#e2a046"; // captions and clicks

const CURSOR = `(() => {
  if (document.getElementById("__cursor")) return;
  const d = document.createElement("div");
  d.id = "__cursor";
  d.innerHTML = '<svg width="26" height="26" viewBox="0 0 24 24"><path d="M4 2l15 12h-7l4 8-3 1.5-4-8-5 5z" fill="#fff" stroke="#111" stroke-width="1.5"/></svg>';
  d.style.cssText = "position:fixed;z-index:2147483647;pointer-events:none;left:600px;top:400px;transition:left .35s,top .35s";
  document.body.append(d);
  addEventListener("mousemove", (e) => { d.style.left = e.clientX - 4 + "px"; d.style.top = e.clientY - 2 + "px"; }, true);
  addEventListener("mousedown", (e) => {
    const r = document.createElement("div");
    r.style.cssText = "position:fixed;z-index:2147483646;pointer-events:none;border:3px solid ${AMBER};border-radius:50%;width:34px;height:34px;left:" + (e.clientX - 17) + "px;top:" + (e.clientY - 17) + "px";
    document.body.append(r);
    setTimeout(() => r.remove(), 450);
  }, true);
})()`;

/**
 * Record `page` into the GIF `file`. Call start(), act, then stop().
 * Screenshots are taken about 10 times a second; identical ones are merged and
 * short in-between frames dropped, so a GIF stays under the pixel limit.
 */
export function recorder(page, file) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "readme-gif-"));
  const frames = [];
  let on = true;
  let loop;
  return {
    async start() {
      await page.evaluate(CURSOR);
      loop = (async () => {
        while (on) {
          const t = Date.now();
          const f = path.join(dir, `${String(frames.length).padStart(4, "0")}.png`);
          try { await page.screenshot({ path: f }); frames.push([f, t]); } catch { /* page busy */ }
          await new Promise((r) => setTimeout(r, Math.max(0, 100 - (Date.now() - t))));
        }
      })();
    },
    /** A step written at the bottom of the screen; empty text hides it. */
    async caption(text) {
      await page.evaluate(([text, color]) => {
        let c = document.getElementById("__caption");
        if (!c) {
          c = document.createElement("div");
          c.id = "__caption";
          c.style.cssText = `position:fixed;z-index:2147483645;pointer-events:none;bottom:7px;left:50%;transform:translateX(-50%);background:${color};color:#111;font:600 17px Inter,sans-serif;padding:9px 18px;border-radius:6px;box-shadow:0 3px 14px #0009;white-space:nowrap`;
          document.body.append(c);
        }
        c.style.display = text ? "block" : "none";
        c.textContent = text;
      }, [text, AMBER]);
    },
    /** Write the GIF, `width` pixels wide, optionally cropped to {x, y, w, h} first. */
    async stop({ width = 1000, crop } = {}) {
      on = false;
      await loop;
      const end = Date.now();
      const kept = [];
      let last;
      for (const [f, t] of frames) {
        const pixels = await sharp(f).raw().toBuffer();
        if (last && pixels.equals(last)) continue;
        last = pixels;
        kept.push([f, t]);
      }
      // Frames shown for less than 180 ms are motion in between: drop them.
      for (let i = kept.length - 2; i > 0; i--) if (kept[i + 1][1] - kept[i][1] < 180) kept.splice(i, 1);
      let list = "";
      kept.forEach(([f, t], i) => {
        const next = kept[i + 1]?.[1] ?? Math.max(end, t + 2500);
        list += `file '${f}'\nduration ${((next - t) / 1000).toFixed(3)}\n`;
      });
      list += `file '${kept.at(-1)[0]}'\n`;
      fs.writeFileSync(path.join(dir, "list.txt"), list);
      const cropFilter = crop ? `crop=${crop.w}:${crop.h}:${crop.x}:${crop.y},` : "";
      execFileSync(ffmpeg, [
        "-y", "-v", "error", "-f", "concat", "-safe", "0", "-i", path.join(dir, "list.txt"), "-fps_mode", "vfr",
        "-vf", `${cropFilter}scale=${width}:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=128:stats_mode=diff[p];[b][p]paletteuse=dither=none:diff_mode=rectangle`,
        file,
      ]);
      fs.rmSync(dir, { recursive: true, force: true });
      const meta = await sharp(file, { animated: true, limitInputPixels: false }).metadata();
      const total = meta.width * (meta.pageHeight ?? meta.height) * (meta.pages ?? 1);
      const note = total > MAX_GIF_PIXELS ? "  TOO MANY PIXELS: shorten it or make it narrower" : "";
      console.log(`${path.basename(file)}: ${meta.pages} frames, ${(total / 1e6).toFixed(1)}M pixels, ${(fs.statSync(file).size / 1024) | 0} KB${note}`);
    },
  };
}

/** Numbered orange outline around `locator`, for stills. side: where the number sits. */
export async function mark(page, locator, number, side = "left") {
  const box = await locator.boundingBox();
  await page.evaluate(([box, number, side, color]) => {
    const d = document.createElement("div");
    d.className = "__mark";
    d.style.cssText = `position:fixed;z-index:2147483640;pointer-events:none;box-sizing:border-box;border:3px solid ${color};border-radius:8px;left:${box.x - 6}px;top:${box.y - 6}px;width:${box.width + 12}px;height:${box.height + 12}px`;
    if (number) {
      const n = document.createElement("div");
      n.textContent = number;
      n.style.cssText = `position:absolute;${side === "left" ? "left" : "right"}:-16px;top:-16px;width:28px;height:28px;border-radius:50%;background:${color};color:#111;font:700 16px/28px Inter,sans-serif;text-align:center`;
      d.append(n);
    }
    document.body.append(d);
  }, [box, number, side, ORANGE]);
}

export const unmark = (page) => page.evaluate(() => document.querySelectorAll(".__mark").forEach((e) => e.remove()));

/** Move the mouse to the middle of `locator`, slowly enough to follow in a GIF. */
export async function move(page, locator) {
  const box = await locator.boundingBox();
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
  await page.waitForTimeout(550);
}

export async function click(page, locator) {
  await move(page, locator);
  await locator.click();
  await page.waitForTimeout(350);
}
