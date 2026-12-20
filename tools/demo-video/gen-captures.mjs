// Embeds the real captured terminal output (captures/*.ansi) into src/captures.ts.
import {readFileSync, writeFileSync} from 'node:fs';
const out = ['scan', 'explain', 'sarif'].map((n, i) => {
  const t = readFileSync(`captures/${'abc'[i]}.ansi`, 'utf8').replace(/\n$/, '');
  return `export const ${n} = ${JSON.stringify(t)};\n`;
});
writeFileSync('src/captures.ts', out.join(''));
