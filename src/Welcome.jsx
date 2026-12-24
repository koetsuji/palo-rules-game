import { useEffect } from 'preact/hooks';
import { Check } from 'lucide-react';
import { LangButton, Logo, ThemeButton, Zone } from './ui/kit.jsx';
import './styles/welcome.css';
import { tr } from './i18n.js';

const saved = (key, pick) => {
  try {
    return Object.keys(pick(JSON.parse(localStorage.getItem(key))) || {}).length;
  } catch {
    return 0;
  }
};

export default function Welcome() {
  useEffect(() => { document.title = tr`Palo Rules, a firewall you can break`; }, []);
  const b = saved('palo.beginner.v2', (s) => s.done);
  const a = saved('palo.lab.v2', (s) => s.solved);
  return (
    <div class="wl">
      <header><span class="brand"><Logo />Palo Rules</span><span class="wl-act"><LangButton /><ThemeButton /></span></header>
      <main>
        <h1>{tr`A firewall you can break`}</h1>
        <p class="lead">{tr`Answer tickets, write the rules, send traffic through them and see exactly who let it in or stopped it. Pick how you want to talk to it.`}</p>

        <div class="levels">
          <a class="level" href="#/beginner">
            <div class="say">
              <p class="big"><span class="allow">{tr`Allow`}</span>{tr` the web from `}<Zone name={tr`Office`} color="green" />{tr` to `}<Zone name="Internet" color="red" /></p>
            </div>
            <div class="lv">
              <h2>{tr`Beginner`}</h2>
              <p>{tr`Rules are sentences. A packet walks across the map and stops at every question the firewall asks. Eight short tickets, from "everything starts closed" to two firewalls in a row.`}</p>
              <span class="btn primary lg">{b ? tr`Continue, ${b} of 8 closed` : tr`Start as a beginner`}</span>
            </div>
          </a>
          <a class="level" href="#/admin/dashboard">
            <div class="say">
              <table>
                <thead><tr><th>Name</th><th>From</th><th>To</th><th>Application</th><th>Action</th></tr></thead>
                <tbody>
                  <tr><td>Office-to-Internet</td><td><Zone name="Office-Trust" color="green" /></td><td><Zone name="Interco_Vsys" color="gray" /></td><td>ssl</td><td><span class="allow"><Check size={14} />allow</span></td></tr>
                  <tr><td>Corp-Web-Out</td><td><Zone name="Interco_Vsys" color="gray" /></td><td><Zone name="Untrust" color="red" /></td><td>ssl</td><td><span class="allow"><Check size={14} />allow</span></td></tr>
                </tbody>
              </table>
            </div>
            <div class="lv">
              <h2>{tr`Network admin`}</h2>
              <p>{tr`The same request on a real layout: three vsys, zones, objects, NAT, routes, profiles, logs and commit. Eighteen tickets, machines you can sit at, and random incidents when you want more.`}</p>
              <span class="btn primary lg">{a ? tr`Continue, ${a} of 18 closed` : tr`Start as network admin`}</span>
            </div>
          </a>
        </div>
      </main>
      <footer>
        <p>{tr`Looking for the old game? `}<a class="link" href={`${import.meta.env.BASE_URL}legacy/`}>{tr`Play the 2025 version`}</a></p>
        <p>{tr`A free training tool, not affiliated with Palo Alto Networks. `}<a class="link" href="https://github.com/koetsuji/palo-rules-game">{tr`Source on GitHub`}</a></p>
      </footer>
    </div>
  );
}
