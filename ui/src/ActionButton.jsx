import { useEffect, useRef, useState } from "react";

export function Pending({ children, startedAt, size = 14, announce = true }) {
  const [openedAt] = useState(Date.now);
  const [now, setNow] = useState(openedAt);
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);
  const seconds = Math.max(0, Math.floor((now - (Date.parse(startedAt) || openedAt)) / 1000));
  return <span className="pending" role={announce ? "status" : undefined}>
    <span className="spinner" style={{ width: size, height: size }} aria-hidden="true" />
    <span>{children}</span>
    <span className="pending-time" aria-hidden="true">{seconds}s</span>
  </span>;
}

export default function ActionButton({ children, working, startedAt, pending = false, disabled, onClick, ...props }) {
  const [workingNow, setWorkingNow] = useState(false);
  const running = useRef(false);
  const busy = workingNow || pending;
  const run = async (event) => {
    if (running.current || busy || disabled || !onClick) return;
    running.current = true;
    setWorkingNow(true);
    try {
      await onClick(event);
    } finally {
      running.current = false;
      setWorkingNow(false);
    }
  };
  return <button type="button" {...props} onClick={run} disabled={disabled || busy} aria-busy={busy || undefined}>
    {busy ? <Pending key={startedAt} startedAt={startedAt} announce={false}>{working || children}</Pending> : children}
  </button>;
}
