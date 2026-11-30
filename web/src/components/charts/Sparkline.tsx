import { Area, AreaChart, ResponsiveContainer } from 'recharts';

export function Sparkline({
  data,
  height = 44,
  color = '#284C73',
}: {
  data: number[];
  height?: number;
  color?: string;
}) {
  const points = data.map((v, i) => ({ i, v }));
  return (
    <ResponsiveContainer width="100%" height={height}>
      <AreaChart data={points} margin={{ top: 2, right: 0, left: 0, bottom: 0 }}>
        <Area dataKey="v" stroke={color} strokeWidth={1.5} fill={color} fillOpacity={0.1} isAnimationActive={false} />
      </AreaChart>
    </ResponsiveContainer>
  );
}
