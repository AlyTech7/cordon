const ZERO_WIDTH = new Set<number>([
  0x00ad, 0x034f, 0x061c, 0x115f, 0x1160, 0x17b4, 0x17b5, 0x180e, 0x200b, 0x200c,
  0x200d, 0x200e, 0x200f, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2060, 0x2061,
  0x2062, 0x2063, 0x2064, 0x2066, 0x2067, 0x2068, 0x2069, 0x206a, 0x206b, 0x206c,
  0x206d, 0x206e, 0x206f, 0xfeff, 0xffa0,
]);

const HOMOGLYPHS: Readonly<Record<string, string>> = {
  "\u0430": "a",
  "\u0435": "e",
  "\u043E": "o",
  "\u0440": "p",
  "\u0441": "c",
  "\u0443": "y",
  "\u0445": "x",
  "\u0456": "i",
  "\u0410": "A",
  "\u0412": "B",
  "\u0415": "E",
  "\u041A": "K",
  "\u041C": "M",
  "\u041D": "H",
  "\u041E": "O",
  "\u0420": "P",
  "\u0421": "C",
  "\u0422": "T",
  "\u0425": "X",
  "\u0391": "A",
  "\u0392": "B",
  "\u0395": "E",
  "\u0396": "Z",
  "\u0397": "H",
  "\u0399": "I",
  "\u039A": "K",
  "\u039C": "M",
  "\u039D": "N",
  "\u039F": "O",
  "\u03A1": "P",
  "\u03A4": "T",
  "\u03A7": "X",
  "\uFF41": "a",
  "\uFF42": "b",
  "\uFF43": "c",
  "\uFF49": "i",
  "\uFF4F": "o",
  "\u2010": "-",
  "\u2011": "-",
  "\u2012": "-",
  "\u2013": "-",
  "\u2014": "-",
  "\u2212": "-",
};

export function isUnicodeTagChar(codePoint: number): boolean {
  return codePoint >= 0xe0000 && codePoint <= 0xe007f;
}

export function stripZeroWidthAndTags(input: string): string {
  let output = "";
  for (const char of input) {
    const code = char.codePointAt(0);
    if (code === undefined) {
      continue;
    }
    if (ZERO_WIDTH.has(code) || isUnicodeTagChar(code)) {
      continue;
    }
    output += char;
  }
  return output;
}

export function decodeUnicodeTags(input: string): string {
  let decoded = "";
  let found = false;
  for (const char of input) {
    const code = char.codePointAt(0);
    if (code === undefined) {
      continue;
    }
    if (code >= 0xe0020 && code <= 0xe007e) {
      decoded += String.fromCodePoint(code - 0xe0000);
      found = true;
    }
  }
  return found ? decoded : "";
}

export function foldHomoglyphs(input: string): string {
  let output = "";
  for (const char of input) {
    output += HOMOGLYPHS[char] ?? char;
  }
  return output;
}

export function normalizeUnicode(input: string): string {
  return foldHomoglyphs(stripZeroWidthAndTags(input).normalize("NFKC"));
}
