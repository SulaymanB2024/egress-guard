// Copy docs/design/tokens.css into the stylesheets that carry it, leaving each one's own rules alone.
// Run after every token edit: node scripts/copy-design-tokens.mjs. Tests fail when a copy drifts.
import {copyFileSync, readFileSync, writeFileSync} from "node:fs";
const root = new URL("..", import.meta.url), at = f => new URL(f, root);
const tokens = readFileSync(at("docs/design/tokens.css"), "utf8"), body = tokens.slice(tokens.indexOf(":root {"));
const LAST = /@media \(forced-colors: active\)[^\n]*\n|@media \(pointer: coarse\)[^\n]*\n(?!@media)/;
for (const [file, whole] of [["browser/ui.css", false], ["src/egress_guard/web/app.css", true], ["macos/control-center/dashboard/app.css", true]]) {
  const css = readFileSync(at(file), "utf8"), start = css.indexOf(":root {"), end = css.slice(start).match(LAST);
  if (start < 0 || !end) throw new Error(`${file}: no token block found`);
  writeFileSync(at(file), (whole ? "" : css.slice(0, start)) + (whole ? tokens : body) + css.slice(start + end.index + end[0].length));
  console.log(`copied into ${file}`);
}
// The Mac dashboard serves only its own folder, so it carries copies of the insect, the company logos and their names.
for (const file of ["bugs.js", "core/marks.js", "core/companies.js"]) {
  const to = `macos/control-center/dashboard/${file.split("/").pop()}`;
  copyFileSync(at(`browser/${file}`), at(to));
  console.log(`copied browser/${file} to ${to}`);
}
