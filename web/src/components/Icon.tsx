const paths = {
  lock: <><rect x="4.5" y="10" width="15" height="11" rx="2.5"/><path d="M8 10V7a4 4 0 1 1 8 0v3M12 14v3"/></>,
  unlock: <><rect x="4.5" y="10" width="15" height="11" rx="2.5"/><path d="M8 10V7a4 4 0 0 1 8-1M12 14v3"/></>,
  verify: <><path d="M12 2 3.8 5v6.2C3.8 16 7.6 20 12 22c4.4-2 8.2-6 8.2-10.8V5Z"/><path d="m8.6 11.6 2.4 2.5 4.7-5"/></>,
  keys: <><circle cx="16" cy="8" r="5.6"/><path d="m12 12-9 9v-4l2-2h3v-3l2-2M17 7h.2"/></>,
  users: <><circle cx="9" cy="8" r="3.5"/><path d="M2 20v-1a6 5 0 0 1 6-5h2a6 5 0 0 1 6 5v1M16 4.6a3.5 3.5 0 0 1 0 6.8M18 14a5 5 0 0 1 4 5v1"/></>,
  chip: <><rect x="5" y="5" width="14" height="14" rx="3"/><rect x="9" y="9" width="6" height="6" rx="1"/><path d="M9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3M19 9h3m-3 6h3"/></>,
  info: <><circle cx="12" cy="12" r="9"/><path d="M12 11v5m0-9v.3"/></>,
  menu: <><path d="M3 5.5h18M3 12h18M3 18.5h18"/></>,
  file: <><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8zM14 2v6h6"/></>,
  batch: <><path d="M14 2H9a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h9a2 2 0 0 0 2-2V8zM14 2v6h6M3 7v12a3 3 0 0 0 3 3h10"/></>,
  large: <><path d="m3 13 3-9h12l3 9M6 17h.1m3 0h.1"/><rect x="2" y="13" width="20" height="8" rx="2"/></>,
  arrow: <><path d="M4 12h16m-7-7 7 7-7 7"/></>,
  back: <><path d="M20 12H4m7-7-7 7 7 7"/></>,
  right: <><path d="m9 6 6 6-6 6"/></>,
  down: <><path d="m6 9 6 6 6-6"/></>,
  up: <><path d="m6 15 6-6 6 6"/></>,
  plus: <><path d="M12 4v16M4 12h16"/></>,
  close: <><path d="m6 6 12 12m0-12L6 18"/></>,
  folder: <><path d="M3 18V5a2 2 0 0 1 2-2h4l3 3h6a2 2 0 0 1 2 2v2M5 10h16a1 1 0 0 1 1 1.3l-2.5 7.2A2 2 0 0 1 17.6 20H5a2 2 0 0 1-2-2l1.5-7.3A1 1 0 0 1 5 10Z"/></>,
  check: <><path d="m4 12 5 5L20 6"/></>,
  warning: <><path d="M10.3 4a2 2 0 0 1 3.4 0L22 18a2 2 0 0 1-1.7 3H3.7A2 2 0 0 1 2 18ZM12 9v4m0 4h.1"/></>,
  search: <><circle cx="10.5" cy="10.5" r="7"/><path d="m16 16 5 5"/></>,
  filter: <><path d="M3 7h6m4 0h8M3 17h10m4 0h4"/><circle cx="11" cy="7" r="2"/><circle cx="15" cy="17" r="2"/></>,
  swap: <><path d="M3 7h17m-4-4 4 4-4 4M21 17H4m4-4-4 4 4 4"/></>,
  reset: <><path d="M4 4v6h6M4 10a8.5 8.5 0 1 1 .8 7"/></>,
  qr: <><path d="M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h3v3h4v4M14 21h2M21 14h.1"/></>,
  eye: <><path d="M1.5 12q10.5-16 21 0-10.5 16-21 0Z"/><circle cx="12" cy="12" r="3"/></>,
  addUser: <><circle cx="9" cy="7" r="4"/><path d="M2 21v-2a6 5 0 0 1 6-5h2a6 5 0 0 1 6 5v2m3-15v6m-3-3h6"/></>,
};

export type IconName = keyof typeof paths;

export function Icon({ name }: { name: IconName }) {
  return (
    <svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none"
      stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
      {paths[name]}
    </svg>
  );
}

export function BrandMark() {
  return (
    <svg width="35" height="40" aria-hidden="true" viewBox="0 0 38 42">
      <path fill="#9df6d8" d="M19 1 36 10.5 30 14 19 8 8 14 2 10.5Z"/>
      <path fill="#5ad6b3" d="m2 13.5 6 3.4v11.2l10 5.6v7L2 31.4Z"/>
      <path fill="#82e6c6" d="M36 13.5 30 17v11l-9 5.5v7L36 31Z"/>
      <path fill="#c6ffeb" d="m19 11 8 4.6-8 4.6-8-4.6Z"/>
      <path fill="#69cdb4" d="M11 18.4 17.5 22v8L11 26.4Z"/>
      <path fill="#388b78" d="M27 18.4 20.5 22v8l6.5-3.6Z"/>
    </svg>
  );
}
