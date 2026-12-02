// Line icons drawn on a 24-unit grid. Kept as path data here so the console
// loads no icon font or image set from anywhere.

const PATHS = {
  overview: "M4 5h7v6H4zM13 5h7v4h-7zM13 11h7v8h-7zM4 13h7v6H4z",
  incident: "M12 3l9 16H3zM12 10v4M12 17v.5",
  alert: "M6 16V11a6 6 0 0112 0v5l1.500 2H4.500zM10 20.500a2 2 0 004 0",
  findings: "M12 3l7 3v5.500c0 4.300-2.900 7.500-7 9-4.100-1.500-7-4.700-7-9V6zM9 12l2 2 4-4",
  investigate: "M11 4a7 7 0 105 12l4 4M11 8v3l2 2",
  response: "M12 3l7 3v5.500c0 4.300-2.900 7.500-7 9-4.100-1.500-7-4.700-7-9V6zM9 9l6 6M15 9l-6 6",
  engine: "M12 4v4M5 20v-4M19 20v-4M12 8a2 2 0 100 4 2 2 0 000-4zM5 12a2 2 0 100 4 2 2 0 000-4zM19 12a2 2 0 100 4 2 2 0 000-4zM10.500 11.500L6.500 13M13.500 11.500l4 1.500",
  settings: "M4 7h10M18 7h2M4 17h2M10 17h10M16 5v4M8 15v4",
  admin: "M9 11a3.500 3.500 0 100-7 3.500 3.500 0 000 7zM3 20c0-3.300 2.700-6 6-6s6 2.700 6 6M17 11l1.500 1.500L21 9.500",
  search: "M11 4a7 7 0 105 12l4 4",
  refresh: "M20 11a8 8 0 00-14.500-4.500L4 8M4 4v4h4M4 13a8 8 0 0014.500 4.500L20 16M20 20v-4h-4",
  close: "M6 6l12 12M18 6L6 18",
  chevronRight: "M9 6l6 6-6 6",
  chevronDown: "M6 9l6 6 6-6",
  chevronLeft: "M15 6l-6 6 6 6",
  copy: "M9 9h10v11H9zM5 15V4h10",
  check: "M5 12.500l4.500 4.500L19 7.500",
  sun: "M12 8a4 4 0 100 8 4 4 0 000-8zM12 2v2M12 20v2M4 12H2M22 12h-2M5 5l1.500 1.500M17.500 17.500L19 19M5 19l1.500-1.500M17.500 6.500L19 5",
  moon: "M20 14.500A8 8 0 019.500 4 8 8 0 1020 14.500z",
  logout: "M10 4H5v16h5M15 8l4 4-4 4M19 12H9",
  menu: "M4 7h16M4 12h16M4 17h16",
  play: "M7 5l12 7-12 7z",
  stop: "M7 7h10v10H7z",
  plus: "M12 5v14M5 12h14",
  user: "M12 12a4 4 0 100-8 4 4 0 000 8zM4 20c0-4 3.600-6 8-6s8 2 8 6",
  clock: "M12 4a8 8 0 100 16 8 8 0 000-16zM12 8v4l3 2",
  lock: "M7 11V8a5 5 0 0110 0v3M5 11h14v9H5z",
  unlock: "M7 11V8a5 5 0 019.500-2M5 11h14v9H5z",
  filter: "M4 6h16l-6 7v5l-4 2v-7z",
  arrowUp: "M12 19V5M6 11l6-6 6 6",
  external: "M14 5h5v5M19 5l-8 8M11 7H6v11h11v-5",
  dot: "M12 10a2 2 0 100 4 2 2 0 000-4z",
  panel: "M4 5h16v14H4zM9 5v14",
  info: "M12 4a8 8 0 100 16 8 8 0 000-16zM12 11v5M12 8v.5",
} as const;

export type IconName = keyof typeof PATHS;

export function Icon({ name, size = 16, className }: { name: IconName; size?: number; className?: string }) {
  return (
    <svg
      className={className ? `icon ${className}` : "icon"}
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.7}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
    >
      <path d={PATHS[name]} />
    </svg>
  );
}
