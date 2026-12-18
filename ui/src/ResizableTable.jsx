import { Children, cloneElement, useRef, useState } from "react";
import "./columns.css";

const minimum = 64;
const maximum = 2400;
const clamp = width => Math.round(Math.max(minimum, Math.min(maximum, width)));

function readWidths(key, count) {
  try {
    const widths = JSON.parse(localStorage.getItem(key));
    if (Array.isArray(widths) && widths.length === count &&
        widths.every(n => Number.isInteger(n) && n >= minimum && n <= maximum)) return widths;
  } catch { /* Storage is optional in private browsing. */ }
  return null;
}

function labelOf(node) {
  if (typeof node === "string") return node;
  if (Array.isArray(node)) return node.map(labelOf).join("");
  return node?.props?.["aria-hidden"] ? "" : labelOfChild(node);
}

function labelOfChild(node) {
  return node?.props ? labelOf(node.props.children) : "";
}

export default function ResizableTable({layout, children, ...props}) {
  const parts = Children.toArray(children);
  const head = parts.find(part => part.type === "thead");
  const rows = Children.toArray(head.props.children);
  const cells = Children.toArray(rows[0].props.children);
  const key = "compass.columns.v1." + layout;
  return <ColumnLayout key={key} storageKey={key} parts={parts} head={head} rows={rows} cells={cells} tableProps={props}/>;
}

function ColumnLayout({storageKey, parts, head, rows, cells, tableProps}) {
  const table = useRef(null);
  const drag = useRef(null);
  const [widths, setWidths] = useState(() => readWidths(storageKey, cells.length));
  function measure() {
    return Array.from(table.current.tHead.rows[0].cells, cell => clamp(cell.getBoundingClientRect().width));
  }
  function save(next) {
    setWidths(next);
    try {
      if (next) localStorage.setItem(storageKey, JSON.stringify(next));
      else localStorage.removeItem(storageKey);
    } catch { /* Keep resizing available for this visit. */ }
  }
  function start(event, index) {
    if (event.button !== 0 || drag.current) return;
    event.stopPropagation();
    event.currentTarget.setPointerCapture(event.pointerId);
    drag.current = {pointer:event.pointerId, index, x:event.clientX, initial:measure(), previous:widths};
  }
  function move(event) {
    const state = drag.current;
    if (!state || state.pointer !== event.pointerId) return;
    const next = state.initial.slice();
    next[state.index] = clamp(next[state.index] + event.clientX - state.x);
    state.next = next;
    setWidths(next);
  }
  function finish(event) {
    const state = drag.current;
    if (!state || state.pointer !== event.pointerId) return;
    drag.current = null;
    if (event.type === "pointerup" && state.next) save(state.next);
    else setWidths(state.previous);
  }
  function keyboard(event, index) {
    if (!["ArrowLeft","ArrowRight","Home"].includes(event.key)) return;
    event.preventDefault();
    event.stopPropagation();
    if (event.key === "Home") return save(null);
    const next = measure();
    next[index] = clamp(next[index] + (event.key === "ArrowLeft" ? -1 : 1) * (event.shiftKey ? 40 : 10));
    save(next);
  }
  const headers = cells.map((cell,index) => cloneElement(cell, {}, cell.props.children,
    <span className="column-grip" role="separator" aria-orientation="vertical" tabIndex={0}
      aria-label={"Resize " + (labelOf(cell.props.children).trim() || "column " + (index + 1))}
      aria-valuemin={minimum} aria-valuemax={maximum} aria-valuenow={widths?.[index]}
      title="Drag or use arrow keys to resize. Double-click or press Home to reset this table."
      onPointerDown={event => start(event,index)} onPointerMove={move} onPointerUp={finish}
      onLostPointerCapture={finish} onPointerCancel={finish} onKeyDown={event => keyboard(event,index)}
      onClick={event => event.stopPropagation()} onDoubleClick={() => save(null)}/>
  ));
  const newHead = cloneElement(head, {}, cloneElement(rows[0], {}, headers), rows.slice(1));
  const style = widths ? {width:widths.reduce((sum,n) => sum+n,0), tableLayout:"fixed", minWidth:0} : undefined;
  return <div className="column-viewport">
    <table {...tableProps} ref={table} style={style} data-sized={!!widths}>
      {widths && <colgroup>{widths.map((width,i) => <col key={i} style={{width}}/>)}</colgroup>}
      {parts.map(part => {
        if (part === head) return newHead;
        if (part.type === "colgroup" && widths) return null;
        return part;
      })}
    </table>
  </div>;
}
