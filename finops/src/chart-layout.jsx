import React, { useEffect, useRef, useState } from 'react';

const titles = {
  daily: 'Daily spend',
  tenancy: 'Spend by tenancy',
  service: 'Spend by service',
  resource: 'Spend by resource',
  region: 'Spend by region',
  budget: 'Budget forecast',
  compartment: 'Spend by compartment path',
};
const defaultOrder = Object.keys(titles);
const storageKey = 'oci-finops.chart-order.v1';

function readOrder() {
  try {
    const saved = JSON.parse(localStorage.getItem(storageKey));
    if (Array.isArray(saved)) {
      return [...new Set([...saved.filter(key => defaultOrder.includes(key)), ...defaultOrder])];
    }
  } catch {
    // Storage can be disabled or contain old data.
  }
  return defaultOrder;
}

export default function ChartLayout({ cards, loading }) {
  const [order, setOrder] = useState(readOrder);
  const [draft, setDraft] = useState(null);
  const [dragging, setDragging] = useState(null);
  const [dropTarget, setDropTarget] = useState(null);
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');
  const grid = useRef(null);
  const editButton = useRef(null);
  const editToolbar = useRef(null);
  const pointer = useRef(null);
  const restoreFocus = useRef(false);
  const editing = draft !== null;
  const visibleOrder = draft || order;

  useEffect(() => {
    if (!restoreFocus.current) return;
    restoreFocus.current = false;
    (editing ? editToolbar.current?.querySelector('button') : editButton.current)?.focus();
  }, [editing]);

  const move = (source, target) => {
    if (!target || target === source) return;
    const next = draft.filter(key => key !== source);
    const index = draft.indexOf(target);
    next.splice(index, 0, source);
    setDraft(next);
    setNotice(`${titles[source]} moved to position ${index + 1} of ${draft.length}.`);
  };

  const chartAt = event => {
    const card = document.elementFromPoint(event.clientX, event.clientY)?.closest('[data-chart-key]');
    const key = card && grid.current?.contains(card) ? card.dataset.chartKey : null;
    return key === pointer.current?.key ? null : key;
  };

  const endDrag = () => {
    pointer.current = null;
    setDragging(null);
    setDropTarget(null);
  };

  const finishEditing = () => {
    restoreFocus.current = true;
    setDraft(null);
    setError('');
    endDrag();
  };

  const save = () => {
    try {
      localStorage.setItem(storageKey, JSON.stringify(draft));
    } catch {
      setError('This browser could not save the layout. Check that site storage is allowed.');
      return;
    }
    setOrder(draft);
    setNotice('Layout saved in this browser.');
    finishEditing();
  };

  if (!cards) return null;
  return <>
    <div className="layout-toolbar">
      <p className="layout-hint">{editing ? 'Drag charts by their handles or use the arrow buttons.' : notice}</p>
      <button ref={editButton} type="button" className="clear" hidden={editing} onClick={() => {
        restoreFocus.current = true;
        setNotice('');
        setDraft(order);
      }}>Edit layout</button>
      {draft && <div ref={editToolbar} className="layout-actions">
        <button type="button" className="clear" onClick={() => {
          setDraft(defaultOrder);
          setNotice('Default chart order restored. Save to keep it.');
        }}>Reset to default</button>
        <button type="button" className="clear" onClick={() => {
          setNotice('');
          finishEditing();
        }}>Cancel</button>
        <button type="button" className="primary" onClick={save}>Save layout</button>
      </div>}
    </div>
    <span className="layout-announcement" role="status">{notice}</span>
    {error && <p className="error" role="alert">{error}</p>}
    <div ref={grid} className="chart-grid" aria-busy={loading}>
      {visibleOrder.map((key, index) => {
        const { subtitle, content } = cards[key];
        const title = titles[key];
        const state = dragging === key ? ' is-dragging' : dropTarget === key ? ' is-drop-target' : '';
        return <section key={key} data-chart-key={key} className={`panel${state}`}>
          <div className="chart-heading">
            <h2>{title}</h2>
            {draft && <div className="chart-layout-controls">
              <span className="chart-grip" aria-hidden="true" title={`Drag ${title}`}
                onPointerDown={event => {
                  if (!event.isPrimary || event.button !== 0 || pointer.current) return;
                  event.currentTarget.setPointerCapture(event.pointerId);
                  pointer.current = { key, id: event.pointerId };
                  setDragging(key);
                }}
                onPointerMove={event => {
                  if (pointer.current?.id === event.pointerId) setDropTarget(chartAt(event));
                }}
                onPointerUp={event => {
                  if (pointer.current?.id !== event.pointerId) return;
                  move(key, chartAt(event));
                  endDrag();
                }}
                onLostPointerCapture={event => {
                  if (pointer.current?.id === event.pointerId) endDrag();
                }}>⠿</span>
              <button type="button" aria-label={`Move ${title} earlier`} title="Move earlier"
                aria-disabled={index === 0} onClick={() => move(key, draft[index - 1])}>↑</button>
              <button type="button" aria-label={`Move ${title} later`} title="Move later"
                aria-disabled={index === visibleOrder.length - 1} onClick={() => move(key, draft[index + 1])}>↓</button>
            </div>}
          </div>
          <div inert={editing}>
            {subtitle && <p className="muted sub">{subtitle}</p>}
            {content}
          </div>
        </section>;
      })}
    </div>
  </>;
}
