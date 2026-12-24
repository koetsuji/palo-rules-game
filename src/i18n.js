// English is written in the code, inside tr`...`. A dictionary maps each English text to another
// language; {0}, {1} stand for the parts filled in. `npm test` fails when a text is missing.
let dict = null;
export let LANG = 'en';
export const LANGS = { en: 'English', fr: 'Français' };

export const tr = (parts, ...v) => {
  const key = parts.length === 1 ? parts[0] : parts.reduce((a, s, i) => `${a}{${i - 1}}${s}`);
  const text = dict?.[key] ?? key;
  return v.length ? text.replace(/\{(\d+)\}/g, (_, i) => v[i]) : text;
};

// French puts a thin space before ; : ? ! and inside the quotes. It must not break the line.
export function useDictionary(lang, d) {
  LANG = lang;
  dict = d && Object.fromEntries(Object.entries(d).map(([k, s]) => [k, s.replace(/ ([;:?!»])/g, '\u202f$1').replace(/« /g, '«\u202f')]));
}
export const english = (text) => (dict && Object.keys(dict).find((k) => dict[k] === text)) || text;

const KEY = 'palo.lang';
export const pickLang = () => {
  let saved;
  try { saved = localStorage.getItem(KEY); } catch { /* private window */ }
  return LANGS[saved] ? saved : (navigator.language || '').toLowerCase().startsWith('fr') ? 'fr' : 'en';
};
// Every text is read once at the start, so a page load is the simplest honest switch.
export const switchLang = (lang) => {
  try { localStorage.setItem(KEY, lang); } catch { /* private window */ }
  location.reload();
};
