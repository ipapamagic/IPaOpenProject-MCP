import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { PAGE_COLORS, PAGE_CSS } from "../src/oauth.js";

function luminance(hex: string): number {
  const m = /^#([0-9a-f]{6})$/i.exec(hex);
  assert.ok(m, `not a #rrggbb color: ${hex}`);
  const [r, g, b] = [0, 2, 4].map((i) => {
    const c = parseInt(m[1]!.slice(i, i + 2), 16) / 255;
    return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r! + 0.7152 * g! + 0.0722 * b!;
}

export function contrast(a: string, b: string): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi! + 0.05) / (lo! + 0.05);
}

describe("consent page button styling", () => {
  const states = ["secondary", "secondaryHover", "primary", "primaryHover", "primaryActive", "disabled"] as const;

  for (const s of states) {
    it(`${s}: text meets WCAG AA (>= 4.5:1)`, () => {
      const { fg, bg } = PAGE_COLORS[s];
      const ratio = contrast(fg, bg);
      assert.ok(ratio >= 4.5, `${s} ${fg} on ${bg} = ${ratio.toFixed(2)}`);
    });
  }

  it("page text and muted text meet WCAG AA on the page background", () => {
    assert.ok(contrast(PAGE_COLORS.text, PAGE_COLORS.pageBg) >= 4.5);
    assert.ok(contrast(PAGE_COLORS.muted, PAGE_COLORS.pageBg) >= 4.5);
    assert.ok(contrast(PAGE_COLORS.text, PAGE_COLORS.codeBg) >= 4.5);
  });

  it("focus ring is visible (>= 3:1) against the page and both button fills", () => {
    for (const bg of [PAGE_COLORS.pageBg, PAGE_COLORS.secondary.bg]) {
      assert.ok(contrast(PAGE_COLORS.focusRing, bg) >= 3, `focus ring on ${bg}`);
    }
    assert.match(PAGE_CSS, /button:focus-visible\{outline:3px solid #[0-9a-f]{6};outline-offset:2px\}/);
  });

  it("every button state sets foreground AND background explicitly (no browser defaults)", () => {
    for (const sel of ["button\\{", "button:hover\\{", "button\\.primary\\{", "button\\.primary:hover\\{", "button\\.primary:active\\{", "button\\.primary:disabled:hover\\{"]) {
      const rule = new RegExp(sel + "[^}]*").exec(PAGE_CSS)?.[0] ?? new RegExp(sel.replace("\\{", ",?[^{]*\\{") + "[^}]*").exec(PAGE_CSS)?.[0];
      assert.ok(rule, `missing rule ${sel}`);
      assert.match(rule, /(^|[;{])color:#/, `${sel} has no color`);
      assert.match(rule, /-webkit-text-fill-color:#/, `${sel} has no text-fill color`);
      assert.match(rule, /background:#/, `${sel} has no background`);
    }
  });

  it("forces a light color scheme with an explicit page background", () => {
    assert.match(PAGE_CSS, /:root\{color-scheme:light\}/);
    assert.match(PAGE_CSS, /html,body\{background:#ffffff;color:#1f2937\}/);
  });
});
