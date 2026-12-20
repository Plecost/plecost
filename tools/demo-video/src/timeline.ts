import {scan, explain, sarif} from './captures';

export const FPS = 30;
const f = (s: number) => Math.round(s * FPS);

export type Row =
  | {kind: 'cmd'; text: string; start: number; cps: number}
  | {kind: 'out'; text: string; at: number};

const rows: Row[] = [];
let t = 0; // current time in frames

const lines = (s: string) => s.split('\n');

function command(text: string, cps: number, leadIn: number) {
  t += f(leadIn);
  rows.push({kind: 'cmd', text, start: t, cps});
  t += Math.ceil((text.length / cps) * FPS) + f(0.4); // typing, then Enter
}

function output(ls: string[], linesPerSec: number) {
  ls.forEach((text, i) => rows.push({kind: 'out', text, at: t + Math.round((i / linesPerSec) * FPS)}));
  t += Math.round((ls.length / linesPerSec) * FPS);
}

const HEAD = 34;
// The tail starts at a component heading so no group is cut mid-way.
const strip = (l: string) => l.replace(/\x1b\[[0-9;]*m/g, '');
const TAIL_FROM = lines(scan).findIndex((l) => strip(l).startsWith('loginizer 1.6.3'));

// 1) compact scan: real output, beginning and end, with a visible cut in the middle
const scanLines = lines(scan);
command('plecost scan http://localhost:18766 --force --quiet', 14, 1);
t += f(2.2); // the scan takes a few seconds
output(scanLines.slice(0, HEAD), 30);
t += f(4.5); // pause on the summary and the detected components
rows.push({kind: 'out', text: '...', at: t});
t += f(0.5);
output(scanLines.slice(TAIL_FROM), 25);
t += f(3.5);

// 2) explain one finding
command('plecost explain PC-WSH-100', 14, 0.6);
t += f(0.3);
output(lines(explain), 25);
t += f(5);

// 3) CI gate
command('plecost scan http://localhost:18766 --force --format sarif -o plecost.sarif --fail-on high > /dev/null; echo "exit code: $?"', 28, 0.6);
t += f(3);
output(lines(sarif), 25);
t += f(4.5);

export const ROWS = rows;
export const TOTAL_FRAMES = t + f(0.5);
