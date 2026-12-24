import { useEffect, useLayoutEffect, useState } from 'preact/hooks';
import { lazy, Suspense } from 'preact/compat';
import Welcome from './Welcome.jsx';
import { themeFor } from './ui/kit.jsx';

const Admin = lazy(() => import('./admin/Admin.jsx'));
const Beginner = lazy(() => import('./beginner/Beginner.jsx'));

const read = () => location.hash.replace(/^#\/?/, '').split('?')[0].split('/').filter(Boolean);

export default function App() {
  const [path, setPath] = useState(read);
  useEffect(() => {
    const f = () => setPath(read());
    addEventListener('hashchange', f);
    return () => removeEventListener('hashchange', f);
  }, []);
  const [mode, ...rest] = path;
  useLayoutEffect(() => {
    document.documentElement.dataset.theme = mode === 'admin' ? themeFor('palo.theme.admin', 'light') : themeFor('palo.theme', 'dark');
  }, [mode === 'admin']);
  return (
    <Suspense fallback={null}>
      {mode === 'admin' ? <Admin path={rest} /> : mode === 'beginner' ? <Beginner path={rest} /> : <Welcome />}
    </Suspense>
  );
}
