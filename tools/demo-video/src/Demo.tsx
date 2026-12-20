import {AbsoluteFill, useCurrentFrame} from 'remotion';
import {parseLine} from './ansi';
import {ROWS, FPS} from './timeline';

const FONT = 'Menlo, "SF Mono", Monaco, monospace';
const LH = 19;
const MAX_ROWS = 30;
const VIEW_H = MAX_ROWS * LH;

const Spans: React.FC<{text: string}> = ({text}) => (
  <>
    {parseLine(text).map((s, i) => (
      <span key={i} style={{lineHeight: LH + 'px', color: s.fg, fontWeight: s.bold ? 700 : 400, fontStyle: s.italic ? 'italic' : 'normal', opacity: s.dim ? 0.55 : 1}}>
        {s.text}
      </span>
    ))}
  </>
);

export const Demo: React.FC = () => {
  const frame = useCurrentFrame();
  const visible = ROWS.filter((r) => (r.kind === 'cmd' ? r.start <= frame : r.at <= frame));
  const last = visible[visible.length - 1];
  const typing = last?.kind === 'cmd' && last.start + Math.ceil((last.text.length / last.cps) * FPS) > frame;
  const blinkOn = typing || Math.floor(frame / (FPS / 2)) % 2 === 0;

  // physical lines: long commands wrap, so count them for the scroll offset
  const COLS = 100;
  const phys = (r: (typeof ROWS)[number]) => (r.kind === 'cmd' ? Math.ceil((2 + r.text.length + 1) / COLS) : 1);
  const total = visible.reduce((n, r) => n + phys(r), 0);

  const showIdlePrompt = last?.kind === 'out' && (ROWS[ROWS.indexOf(last) + 1]?.kind ?? 'cmd') === 'cmd';
  const shift = Math.max(0, total + (showIdlePrompt ? 1 : 0) - MAX_ROWS);

  const prompt = (
    <span style={{color: '#1a7f37', fontWeight: 700}}>$ </span>
  );
  const cursor = (
    <span style={{display: 'inline-block', width: '0.6em', height: '1.05em', verticalAlign: 'text-bottom', background: blinkOn ? '#24292f' : 'transparent'}} />
  );

  return (
    <AbsoluteFill style={{background: '#eef0f3', alignItems: 'center', justifyContent: 'center'}}>
      <div style={{width: 1000, height: 640, background: '#fbfbfa', borderRadius: 10, border: '1px solid #d0d7de', boxShadow: '0 10px 30px rgba(31,35,40,0.18)', overflow: 'hidden', display: 'flex', flexDirection: 'column'}}>
        <div style={{height: 30, background: '#f0f1f3', borderBottom: '1px solid #d8dce0', display: 'flex', alignItems: 'center', gap: 8, paddingLeft: 14, flex: 'none'}}>
          {['#ff5f57', '#febc2e', '#28c840'].map((c) => (
            <div key={c} style={{width: 12, height: 12, borderRadius: 6, background: c}} />
          ))}
        </div>
        <div style={{height: VIEW_H, overflow: 'hidden', padding: '0 18px', margin: '12px 0', boxSizing: 'content-box', flex: 'none'}}>
          <div style={{fontFamily: FONT, fontSize: 16, lineHeight: LH + 'px', color: '#24292f', fontVariantLigatures: 'none', whiteSpace: 'pre-wrap', wordBreak: 'break-all', transform: `translateY(${-shift * LH}px)`}}>
            {visible.map((r, i) => {
              const isLast = r === last;
              if (r.kind === 'cmd') {
                const n = isLast ? Math.min(r.text.length, Math.floor(((frame - r.start) / FPS) * r.cps)) : r.text.length;
                return (
                  <div key={i}>
                    {prompt}
                    {r.text.slice(0, n)}
                    {isLast && cursor}
                  </div>
                );
              }
              return (
                <div key={i} style={{height: LH, whiteSpace: 'pre', overflow: 'visible'}}>
                  <Spans text={r.text} />
                </div>
              );
            })}
            {showIdlePrompt && (
              <div>
                {prompt}
                {cursor}
              </div>
            )}
          </div>
        </div>
      </div>
    </AbsoluteFill>
  );
};
