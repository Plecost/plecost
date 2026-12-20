export type Span = {text: string; fg?: string; bold?: boolean; dim?: boolean; italic?: boolean};

// Light-theme mapping of the 8 basic ANSI colors (white/gray stays readable on a light background).
const FG: Record<number, string> = {
  30: '#24292f', 31: '#cf222e', 32: '#1a7f37', 33: '#9a6700',
  34: '#0550ae', 35: '#8250df', 36: '#0a7d8c', 37: '#6e7781',
};

// Parses SGR sequences (ESC[...m) of one line into styled spans. Text is never altered.
export function parseLine(line: string): Span[] {
  const spans: Span[] = [];
  let st: Omit<Span, 'text'> = {};
  const re = /\x1b\[([0-9;]*)m/g;
  let last = 0;
  let m: RegExpExecArray | null;
  const push = (text: string) => {
    if (text) spans.push({text, ...st});
  };
  while ((m = re.exec(line))) {
    push(line.slice(last, m.index));
    last = re.lastIndex;
    for (const c of (m[1] || '0').split(';').map(Number)) {
      if (c === 0) st = {};
      else if (c === 1) st = {...st, bold: true};
      else if (c === 2) st = {...st, dim: true};
      else if (c === 3) st = {...st, italic: true};
      else if (c === 22) st = {...st, bold: false, dim: false};
      else if (c === 23) st = {...st, italic: false};
      else if (c === 39) st = {...st, fg: undefined};
      else if (FG[c]) st = {...st, fg: FG[c]};
    }
  }
  push(line.slice(last));
  return spans;
}
