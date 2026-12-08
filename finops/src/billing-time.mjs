const localFormatter = new Intl.DateTimeFormat(undefined, {
  month: 'short', day: 'numeric', year: 'numeric', hour: 'numeric', minute: '2-digit', timeZoneName: 'short',
});

export const browserTimeZone = localFormatter.resolvedOptions().timeZone;

export function localTimestamp(value) {
  const iso = String(value).trim().replace(' ', 'T');
  const hasOffset = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(iso);
  const stamp = new Date(hasOffset ? iso : (iso.includes('T') ? iso : iso + 'T00:00:00') + 'Z');
  return Number.isNaN(stamp.valueOf()) ? value : localFormatter.format(stamp);
}

export function billingWindow(from, through = from) {
  const end = new Date(through + 'T00:00:00Z');
  end.setUTCDate(end.getUTCDate() + 1);
  return `${localTimestamp(from)} until ${localFormatter.format(end)}`;
}
