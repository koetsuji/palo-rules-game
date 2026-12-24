import { render } from 'preact'
import { pickLang, useDictionary } from './i18n.js'
import './styles/base.css'

// The dictionary has to be there before any screen is read, so everything else is loaded after it.
const lang = pickLang()
document.documentElement.lang = lang
const words = lang === 'fr' ? import('./i18n/fr.js') : Promise.resolve({})
words.then((d) => useDictionary(lang, d.default))
  .then(() => import('./App.jsx'))
  .then(({ default: App }) => render(<App />, document.getElementById('root')))
