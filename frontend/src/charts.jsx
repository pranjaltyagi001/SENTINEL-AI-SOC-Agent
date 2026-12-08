import React, { useMemo } from 'react';
import {
  Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from 'recharts';

const severityColors = { Critical: '#ff5d70', High: '#ffad66', Medium: '#f1d36b', Low: '#52e6a3' };

function EmptyChart({ title, text }) {
  return (
    <div className="empty-state">
      <strong>{title}</strong>
      <span>{text}</span>
    </div>
  );
}

export function ActivityChart({ events }) {
  const points = useMemo(() => {
    if (!events.length) return [];
    const now = Date.now();
    const firstHour = now - 7 * 60 * 60 * 1000;
    const recent = events.filter((event) => {
      const timestamp = new Date(event.timestamp).getTime();
      return timestamp >= firstHour && timestamp <= now;
    });
    if (!recent.length) return [];
    return Array.from({ length: 8 }, (_, index) => {
      const start = firstHour + index * 60 * 60 * 1000;
      const end = start + 60 * 60 * 1000;
      return {
        time: new Date(start).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
        events: recent.filter((event) => {
          const timestamp = new Date(event.timestamp).getTime();
          return timestamp >= start && timestamp < end;
        }).length,
      };
    });
  }, [events]);
  if (!points.length) return <EmptyChart title="Awaiting recent event telemetry" text="No stored events were observed in the recent 8-hour window." />;
  return (
    <ResponsiveContainer width="100%" height={190}>
      <AreaChart data={points} margin={{ top: 8, right: 12, bottom: 0, left: -20 }}>
        <defs>
          <linearGradient id="activityFill" x1="0" x2="0" y1="0" y2="1">
            <stop offset="0%" stopColor="#52e6a3" stopOpacity={0.28} />
            <stop offset="95%" stopColor="#52e6a3" stopOpacity={0} />
          </linearGradient>
        </defs>
        <CartesianGrid stroke="#20352c" strokeDasharray="3 5" vertical={false} />
        <XAxis dataKey="time" tick={{ fill: '#8fa99d', fontSize: 10 }} axisLine={false} tickLine={false} />
        <YAxis allowDecimals={false} tick={{ fill: '#8fa99d', fontSize: 10 }} axisLine={false} tickLine={false} />
        <Tooltip contentStyle={{ background: '#101a17', border: '1px solid #315347', borderRadius: 6, color: '#d8e9df' }} />
        <Area type="monotone" dataKey="events" stroke="#52e6a3" strokeWidth={2} fill="url(#activityFill)" />
      </AreaChart>
    </ResponsiveContainer>
  );
}

export function SeverityChart({ data, onSelect }) {
  if (!data.some((item) => Number(item.value) > 0)) {
    return <EmptyChart title="No alerts to classify" text="Severity distribution appears when alerts are recorded." />;
  }
  return (
    <ResponsiveContainer width="100%" height={220}>
      <BarChart data={data} layout="vertical" margin={{ left: 0, right: 14, top: 6, bottom: 2 }} barCategoryGap={12}>
        <CartesianGrid stroke="#20352c" horizontal={false} />
        <XAxis type="number" allowDecimals={false} tick={{ fill: '#81998e', fontSize: 10 }} axisLine={false} tickLine={false} />
        <YAxis type="category" dataKey="name" width={67} tick={{ fill: '#b7c9c0', fontSize: 11 }} axisLine={false} tickLine={false} />
        <Tooltip contentStyle={{ background: '#101a17', border: '1px solid #315347', borderRadius: 6, color: '#d8e9df' }} />
        <Bar dataKey="value" radius={[0, 4, 4, 0]} onClick={(item) => onSelect(item.name)}>
          {data.map((item) => <Cell key={item.name} fill={severityColors[item.name] || '#52e6a3'} />)}
        </Bar>
      </BarChart>
    </ResponsiveContainer>
  );
}
