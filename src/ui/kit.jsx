import { useEffect, useMemo, useRef, useState } from 'preact/hooks';
import { X, Check, Ban, Moon, Sun } from 'lucide-react';
import { LANG, LANGS, switchLang, tr } from '../i18n.js';

export const cx = (...a) => a.filter(Boolean).join(' ');

export function Logo({ size = 22 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 22 22" aria-hidden="true">
      <rect x="2" y="3" width="18" height="4" rx="2" fill="var(--g5)" />
      <rect x="2" y="9" width="18" height="4" rx="2" fill="var(--blue)" />
      <rect x="2" y="15" width="18" height="4" rx="2" fill="var(--g5)" />
    </svg>
  );
}

export function Button({ kind = '', size = '', icon: I, children, class: c, ...p }) {
  return (
    <button type="button" class={cx('btn', kind, size, !children && 'icon', c)} {...p}>
      {I && <I size={16} />}
      {children}
    </button>
  );
}

// The admin level looks like a corporate console and is light by default, so it keeps its own choice.
export const themeFor = (key, fallback) => {
  try {
    return localStorage.getItem(key) || fallback;
  } catch {
    return fallback;
  }
};
// Shows the language you would switch to, written in that language.
export function LangButton() {
  const to = LANG === 'fr' ? 'en' : 'fr';
  return <Button kind="ghost" class="lang" lang={to} aria-label={to === 'fr' ? 'Passer en français' : 'Switch to English'} title={LANGS[to]} onClick={() => switchLang(to)}>{to.toUpperCase()}</Button>;
}
export function ThemeButton({ store = 'palo.theme' }) {
  const [t, set] = useState(document.documentElement.dataset.theme);
  const flip = () => {
    const n = t === 'dark' ? 'light' : 'dark';
    document.documentElement.dataset.theme = n;
    try {
      localStorage.setItem(store, n);
    } catch { /* private mode */ }
    set(n);
  };
  return <Button kind="ghost" icon={t === 'dark' ? Sun : Moon} onClick={flip} aria-label={t === 'dark' ? tr`Use the light theme` : tr`Use the dark theme`} title="Theme" />;
}

export const Zone = ({ name, color = 'gray' }) => <span class={`zone c-${color}`}>{name}</span>;
export const Tag = ({ name, color = 'gray' }) => <span class={`tag c-${color}`}>{name}</span>;

export function Action({ value }) {
  const ok = ['allow', 'decrypt', 'forward', 'alert'].includes(value);
  return (
    <span class={cx('act', value === 'alert' ? 'warn' : ok ? 'ok' : 'no')}>
      {ok ? <Check size={15} /> : <Ban size={14} />}
      {String(value).replace(/-/g, ' ').replace(/^./, (c) => c.toUpperCase())}
    </span>
  );
}

export function Dialog({ title, onClose, children, footer, small, fixed, tabs }) {
  const ref = useRef();
  useEffect(() => {
    const d = ref.current;
    if (!d.open) d.showModal();
    const cancel = (e) => {
      e.preventDefault();
      onClose();
    };
    d.addEventListener('cancel', cancel);
    return () => d.removeEventListener('cancel', cancel);
  });
  return (
    <dialog ref={ref} class={cx('dlg', small && 'small', fixed)} aria-label={title}>
      <header>
        <h2>{title}</h2>
        <Button kind="ghost" icon={X} onClick={onClose} aria-label={tr`Close`} />
      </header>
      {tabs}
      <div class="body">{children}</div>
      {footer && <footer>{footer}</footer>}
    </dialog>
  );
}

export function Tabs({ items, value, onChange }) {
  return (
    <div class="tabs" role="tablist">
      {items.map((t) => (
        <button key={t.id} type="button" role="tab" aria-selected={value === t.id} onClick={() => onChange(t.id)}>{t.label}</button>
      ))}
    </div>
  );
}

export function Field({ label, hint, error, full, children }) {
  return (
    <label class={cx('field', full && 'full')}>
      {label && <span class="lab">{label}</span>}
      {children}
      {error ? <span class="err">{error}</span> : hint ? <span class="hint">{hint}</span> : null}
    </label>
  );
}

export const Input = ({ value, onChange, bad, ...p }) => <input class={cx('input', bad && 'bad')} value={value ?? ''} onInput={(e) => onChange(e.currentTarget.value)} {...p} />;

export function Select({ value, onChange, options, ...p }) {
  return (
    <select class="select" value={value ?? ''} onChange={(e) => onChange(e.currentTarget.value)} {...p}>
      {options.map((o) => (typeof o === 'string' ? <option key={o} value={o}>{o}</option> : o.group ? (
        <optgroup key={o.group} label={o.group}>{o.items.map((i) => <option key={i.value} value={i.value}>{i.label}</option>)}</optgroup>
      ) : <option key={o.value} value={o.value}>{o.label}</option>))}
    </select>
  );
}

export const CheckBox = ({ value, onChange, label, ...p }) => (
  <label class="check"><input type="checkbox" checked={!!value} onChange={(e) => onChange(e.currentTarget.checked)} {...p} />{label}</label>
);

export const Segmented = ({ value, onChange, options, label }) => (
  <div class="seg" role="group" aria-label={label}>
    {options.map((o) => <button key={o.value} type="button" aria-pressed={value === o.value} onClick={() => onChange(o.value)}>{o.label}</button>)}
  </div>
);

// Multi-value picker. `any` is the empty state when allowed.
export function Members({ label, value, onChange, options, any = false, strict = false, literal, onCreate, single, placeholder, hint }) {
  const [q, setQ] = useState('');
  const [open, setOpen] = useState(false);
  const [at, setAt] = useState(0);
  const box = useRef();
  const chosen = single ? (value ? [value] : []) : value || [];
  const isAny = any && (chosen.includes('any') || (!strict && !chosen.length)); // strict: an empty list is an error, not "any"
  const real = chosen.filter((x) => !(any && x === 'any'));
  const list = useMemo(() => {
    const s = q.trim().toLowerCase();
    const l = options.filter((o) => !real.includes(o.value) && (!s || `${o.value} ${o.note || ''}`.toLowerCase().includes(s))).slice(0, 80);
    if (s && literal && literal(q.trim())) l.unshift({ value: q.trim(), note: 'add this' });
    return l;
  }, [q, options, chosen.join()]);
  const put = (v) => onChange(single ? v[0] || (any ? 'any' : '') : v.length ? v : any && !strict ? ['any'] : []);
  const add = (v) => {
    put(single ? [v] : [...real, v]);
    setQ('');
    setAt(0);
    setOpen(false);
  };
  const key = (e) => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      setOpen(true);
      setAt((n) => Math.max(0, Math.min(list.length - 1, n + (e.key === 'ArrowDown' ? 1 : -1))));
    } else if (e.key === 'Enter' && open && list[at]) {
      e.preventDefault();
      add(list[at].value);
    } else if (e.key === 'Backspace' && !q && real.length) put(real.slice(0, -1));
    else if (e.key === 'Escape' && open) {
      e.preventDefault();
      e.stopPropagation();
      setOpen(false);
    }
  };
  const input = <input value={q} aria-label={label} placeholder={placeholder || (single ? (real.length ? '' : any ? 'any' : 'Select or type') : 'Add')} onFocus={() => setOpen(true)} onClick={() => setOpen(true)} onInput={(e) => { setQ(e.currentTarget.value); setOpen(true); setAt(0); }} onKeyDown={key} />;
  const opts = open && (
    <div class="opts">
      {list.map((o, n) => (
        <button type="button" key={o.value} class={cx(n === at && 'on')} onClick={() => add(o.value)}>
          <span>{o.label || o.value}</span><span class="k">{o.note}</span>
        </button>
      ))}
      {!list.length && <div class="muted" style="padding:6px 8px">{tr`Nothing matches.`}</div>}
      {onCreate && <button type="button" class="new" onClick={() => { setOpen(false); onCreate(q.trim(), add); }}>Create a new object</button>}
    </div>
  );
  const rows = real.map((v) => (
    <span class="m" key={v}><span>{v}</span><button type="button" aria-label={`Remove ${v}`} onClick={() => put(real.filter((x) => x !== v))}><X size={12} /></button></span>
  ));
  return (
    <div class="field" onFocusOut={(e) => !box.current.contains(e.relatedTarget) && setOpen(false)}>
      {(single || !any) && label && <span class="lab">{label}</span>}
      <div class={cx('members', single ? 'one' : 'lbox')} ref={box}>
        {!single && any && <label class="any"><input type="checkbox" checked={isAny} disabled={isAny && !strict} onChange={() => onChange(isAny ? [] : ['any'])} />Any<b>{label}</b></label>}
        <div class="sel">{rows}{single && input}</div>
        {!single && <div class="adder">{input}</div>}
        {opts}
      </div>
      {hint && <span class="hint">{hint}</span>}
    </div>
  );
}
