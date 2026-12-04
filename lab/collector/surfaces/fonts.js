// Installed fonts by measurement: a font is present when text set in it differs in size from the same text in
// each generic fallback. All spans are laid out first and read in one pass, so this costs one layout.
const CANDIDATES = [
  // macOS
  "American Typewriter", "Andale Mono", "Apple Chancery", "Apple Color Emoji", "Apple SD Gothic Neo", "AppleGothic", "Arial Hebrew",
  "Avenir", "Avenir Next", "Avenir Next Condensed", "Baskerville", "Big Caslon", "Bodoni 72", "Bradley Hand", "Chalkboard",
  "Chalkboard SE", "Chalkduster", "Charter", "Cochin", "Copperplate", "Didot", "DIN Alternate", "DIN Condensed", "Euphemia UCAS",
  "Futura", "Geneva", "Gill Sans", "Helvetica", "Helvetica Neue", "Herculanum", "Hoefler Text", "Iowan Old Style", "Kohinoor Devanagari",
  "Lucida Grande", "Luminari", "Marker Felt", "Menlo", "Monaco", "Noteworthy", "Optima", "Palatino", "Papyrus", "Phosphate",
  "PingFang SC", "Rockwell", "Savoye LET", "SignPainter", "Skia", "Snell Roundhand", "SF Pro", "SF Mono", "New York", "Superclarendon",
  "Thonburi", "Trattatello", "Zapfino", "Hiragino Sans", "Hiragino Mincho ProN", "STIX Two Text", "Kailasa", "Mishafi",
  // Windows
  "Arial", "Arial Black", "Arial Narrow", "Bahnschrift", "Calibri", "Cambria", "Cambria Math", "Candara", "Cascadia Code", "Comic Sans MS",
  "Consolas", "Constantia", "Corbel", "Courier New", "Ebrima", "Franklin Gothic Medium", "Gabriola", "Gadugi", "Georgia", "HoloLens MDL2 Assets",
  "Impact", "Ink Free", "Javanese Text", "Leelawadee UI", "Lucida Console", "Lucida Sans Unicode", "Malgun Gothic", "Marlett",
  "Microsoft Himalaya", "Microsoft JhengHei", "Microsoft New Tai Lue", "Microsoft PhagsPa", "Microsoft Sans Serif", "Microsoft Tai Le",
  "Microsoft YaHei", "Microsoft Yi Baiti", "MingLiU-ExtB", "Mongolian Baiti", "MS Gothic", "MV Boli", "Myanmar Text", "Nirmala UI",
  "Palatino Linotype", "Segoe Fluent Icons", "Segoe MDL2 Assets", "Segoe Print", "Segoe Script", "Segoe UI", "Segoe UI Emoji",
  "Segoe UI Historic", "Segoe UI Symbol", "SimSun", "Sitka Text", "Sylfaen", "Symbol", "Tahoma", "Times New Roman", "Trebuchet MS",
  "Verdana", "Webdings", "Wingdings", "Yu Gothic", "Aptos",
  // Linux and open fonts
  "Cantarell", "DejaVu Sans", "DejaVu Sans Mono", "DejaVu Serif", "Droid Sans", "Droid Sans Mono", "FreeMono", "FreeSans", "FreeSerif",
  "Liberation Mono", "Liberation Sans", "Liberation Serif", "Noto Color Emoji", "Noto Sans", "Noto Serif", "Noto Sans CJK SC", "Noto Mono",
  "Ubuntu", "Ubuntu Mono", "Nimbus Roman", "Nimbus Sans", "URW Bookman", "URW Gothic", "C059", "P052", "Z003", "Bitstream Vera Sans",
  "Fira Sans", "Fira Code", "Hack", "Inter", "JetBrains Mono", "Source Code Pro", "Source Sans Pro", "Open Sans", "Roboto", "Roboto Mono",
  "Lato", "Montserrat", "Oswald", "Raleway", "IBM Plex Sans", "IBM Plex Mono", "Jost", "Poppins",
  // Office, Adobe and other application-installed fonts
  "Agency FB", "Algerian", "Book Antiqua", "Bookman Old Style", "Britannic Bold", "Brush Script MT", "Castellar", "Century", "Century Gothic",
  "Colonna MT", "Copperplate Gothic", "Edwardian Script ITC", "Elephant", "Engravers MT", "Footlight MT Light", "Garamond", "Gigi",
  "Gill Sans MT", "Goudy Old Style", "Haettenschweiler", "Harrington", "Lucida Bright", "Lucida Calligraphy", "Lucida Handwriting",
  "Magneto", "Matura MT Script Capitals", "Mistral", "Monotype Corsiva", "MS Reference Sans Serif", "MS Outlook", "Niagara Solid",
  "Old English Text MT", "Onyx", "Perpetua", "Playbill", "Pristina", "Rage Italic", "Ravie", "Script MT Bold", "Showcard Gothic",
  "Stencil", "Tempus Sans ITC", "Tw Cen MT", "Vivaldi", "Vladimir Script", "Wide Latin", "Minion Pro", "Myriad Pro", "Adobe Caslon Pro",
  "Adobe Garamond Pro", "Source Han Sans", "Kozuka Gothic Pr6N", "Letter Gothic Std", "Trajan Pro", "Hobo Std", "Orator Std",
];
const BASES = ["monospace", "sans-serif", "serif"];
const TEXT = "mmmmmmmmmmlliWW@#ΩЖ漢😀";

export default async function fontsSurface() {
  const host = document.createElement("div");
  host.style.cssText = "position:absolute;left:-9999px;top:-9999px;visibility:hidden";
  const span = (family) => {
    const s = document.createElement("span");
    s.style.cssText = `font-family:${family};font-size:72px;font-style:normal;font-weight:normal;letter-spacing:normal;line-height:normal;white-space:nowrap`;
    s.textContent = TEXT;
    host.append(s);
    return s;
  };
  const bases = BASES.map((base) => span(base));
  const tested = CANDIDATES.map((font) => BASES.map((base) => span(`'${font}',${base}`)));
  document.body.append(host);
  const size = (s) => `${s.offsetWidth}x${s.offsetHeight}`;
  const baseSizes = bases.map(size);
  const installed = CANDIDATES.filter((_, i) => tested[i].some((s, b) => size(s) !== baseSizes[b]));
  host.remove();
  return {installed, fallbackSizes: baseSizes, candidates: CANDIDATES.length};
}
