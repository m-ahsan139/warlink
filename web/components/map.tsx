// Contour map with a squad on it: solid lines are direct links, the dashed pair goes through the relay.
const ring = (cx: number, cy: number, r: number, s: number) => { let d = ""; for (let i = 0; i <= 60; i++) { const a = i / 60 * Math.PI * 2, k = r * (1 + .16 * Math.sin(a * 3 + s) + .09 * Math.sin(a * 5 + s * 2.3)); d += `${i ? "L" : "M"}${(cx + Math.cos(a) * k * 1.35).toFixed(1)} ${(cy + Math.sin(a) * k).toFixed(1)}`; } return d + "z"; };
const HILLS = [[190, 150, 1], [560, 330, 4], [520, 70, 2.4], [90, 430, 5.2]];
const P = [[150, 118], [430, 86], [600, 236], [470, 412], [206, 372], [318, 232]]; const LINKS = [[0, 1], [0, 4], [0, 5], [1, 2], [1, 5], [2, 5], [2, 3], [3, 5], [4, 5], [1, 4], [0, 2]];
export function SquadMap() {
  return <svg viewBox="0 0 700 500" className="h-full w-full" preserveAspectRatio="xMidYMid slice" role="img" aria-label="Six players linked directly to each other. One pair is linked through a relay.">
    <g fill="none" stroke="#33372a" strokeWidth="1.2">{HILLS.flatMap(([x, y, s]) => [24, 48, 74, 102, 132, 164].map((r) => <path key={`${x}-${r}`} d={ring(x, y, r, s + r / 90)} />))}</g>
    <g stroke="#a9b665" strokeWidth="1.8" fill="none">{LINKS.map(([a, b], i) => <path key={i} className="draw" pathLength={1} style={{ animationDelay: `${.25 + i * .07}s` }} d={`M${P[a]}L${P[b]}`} />)}</g>
    <g className="show" style={{ animationDelay: "1.6s" }}><path d={`M${P[4]}L338 462L${P[3]}`} fill="none" stroke="#d9b36c" strokeWidth="1.8" strokeDasharray="7 6" /><path d="M325 451h26v22h-26z" fill="#14150f" stroke="#d9b36c" strokeWidth="2" /><text className="hidden lg:block" x="360" y="482" fill="#d9b36c" fontSize="16" fontWeight="600">Relay, only when needed</text></g>
    {P.map(([x, y], i) => <g key={i} transform={`translate(${x} ${y})`}><path d="M-15-15H9L15-9V15H-15z" fill="#eceee4" /><path d="M-7-6H7V3H-7zM-3 8H3" stroke="#14150f" strokeWidth="2.4" fill="none" /></g>)}
    <text className="hidden lg:block" x="246" y="80" fill="#c8d38a" fontSize="16" fontWeight="600" transform="rotate(-6 246 80)">Direct link</text>
  </svg>;
}
