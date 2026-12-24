// Runs the whole suite in French: node --import ./test/fr.js --test
import { useDictionary } from '../src/i18n.js';
import fr from '../src/i18n/fr.js';

useDictionary('fr', fr);
