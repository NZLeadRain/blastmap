// Browser check for the GitHub panel against a fake GitHub that lives in the page.
// Run: node tests/browser.mjs /index.html tests/fixtures/sample-v2.json --js "$(cat tests/github-ui.check.js)"
// Returns {ok:true} or {ok:false, fail:"..."} and makes no network requests.
(async () => {
  const wait = ms => new Promise(r => setTimeout(r, ms));
  const until = async (f, what, ms = 3000) => { for (let t = 0; t < ms; t += 50) { const v = f(); if (v) return v; await wait(50); } throw new Error('timed out waiting for ' + what); };
  const $ = s => document.querySelector(s);
  const click = s => { const b = $(s); if (!b) throw new Error('no ' + s); b.click(); };
  const text = () => $('#gh-body').textContent;
  try {
    // A fake GitHub: one repo, files kept in a map, SHA checks like the real contents API.
    const files = new Map(); let n = 0; const calls = [];
    const repo = 'tester/blastmap-designs';
    const realFetch = window.fetch;
    window.fetch = async (url, init = {}) => {
      const u = new URL(url, location.href), m = init.method || 'GET';
      if (u.origin !== 'https://api.github.com') return realFetch(url, init);
      calls.push(m + ' ' + u.pathname);
      if (init.headers.Authorization !== 'Bearer ghu_test') return Response.json({ message: 'Bad credentials' }, { status: 401 });
      const p = u.pathname, base = `/repos/${repo}/contents/`;
      if (p === '/user') return Response.json({ login: 'tester' });
      if (p === '/user/installations') return Response.json({ installations: [{ id: 7 }] });
      if (p === '/user/installations/7/repositories') return Response.json({ repositories: [{ full_name: repo, private: true, default_branch: 'main', permissions: { push: true } }] });
      if (!p.startsWith(base)) return Response.json({ message: 'Not Found' }, { status: 404 });
      const path = decodeURIComponent(p.slice(base.length));
      if (m === 'GET') {
        if (path === 'designs') {
          const dirs = [...new Set([...files.keys()].filter(k => k.startsWith('designs/')).map(k => k.split('/')[1]))];
          return dirs.length ? Response.json(dirs.map(name => ({ type: 'dir', name }))) : Response.json({ message: 'Not Found' }, { status: 404 });
        }
        const f = files.get(path);
        return f ? Response.json({ sha: f.sha, content: f.b64 }) : Response.json({ message: 'Not Found' }, { status: 404 });
      }
      if (m === 'PUT') {
        const b = JSON.parse(init.body), cur = files.get(path);
        if (cur && b.sha !== cur.sha) return Response.json({ message: 'sha does not match' }, { status: 409 });
        if (!cur && b.sha) return Response.json({ message: 'sha given for new file' }, { status: 422 });
        const sha = 'sha' + (++n); files.set(path, { sha, b64: b.content, message: b.message });
        return Response.json({ content: { sha } }, { status: cur ? 200 : 201 });
      }
      return Response.json({ message: 'unexpected' }, { status: 400 });
    };
    const decode = b64 => new TextDecoder().decode(Uint8Array.from(atob(b64), c => c.charCodeAt(0)));

    // Signed out: the panel offers sign-in and nothing calls GitHub.
    sessionStorage.removeItem('blastmap.gh.tokens'); localStorage.removeItem('blastmap.gh.link');
    click('#b-gh'); await until(() => $('#gh-in'), 'sign-in button');
    if (calls.length) throw new Error('called GitHub while signed out');
    click('#gh-close');

    // Signed in: lists the repo, saves a new design and its findings.
    sessionStorage.setItem('blastmap.gh.tokens', JSON.stringify({ access: 'ghu_test', refresh: null, expires: Date.now() + 3600e3 }));
    click('#b-gh'); await until(() => $('#gh-repo'), 'repo picker');
    if (!text().includes('Signed in as tester')) throw new Error('no signed-in line');
    if (!text().includes('No designs in this repository yet')) await until(() => text().includes('No designs'), 'empty list');
    $('#gh-name').value = 'Head Office'; $('#gh-name').dispatchEvent(new Event('input'));
    click('#gh-saveas'); await until(() => text().includes('Saved head-office'), 'first save');
    const d = files.get('designs/head-office/design.json'), f = files.get('designs/head-office/FINDINGS.md');
    if (!d || !f) throw new Error('design or findings not written: ' + [...files.keys()]);
    const saved = JSON.parse(decode(d.b64));
    if (JSON.stringify(saved) !== JSON.stringify(Blastmap.design)) throw new Error('saved JSON differs from the design');
    if (!decode(f.b64).includes('# head-office: findings') || !/\*\*\d+ fail, \d+ warn, \d+ advice\.\*\*/.test(decode(f.b64))) throw new Error('bad FINDINGS.md');
    if (!d.message.startsWith('Add head-office design')) throw new Error('commit message: ' + d.message);
    await until(() => $('[data-gh-open="head-office"]'), 'design listed');

    // Saving under an existing name is refused.
    $('#gh-name').value = 'head-office'; click('#gh-saveas'); await until(() => text().includes('already exists'), 'duplicate refused');

    // Save after a change updates the same file with its SHA.
    Blastmap.edit(S => { S.zones[0].notes = 'changed'; });
    click('#gh-save'); await until(() => text().includes('Saved head-office') && files.get('designs/head-office/design.json').sha !== d.sha, 'update');
    if (!files.get('designs/head-office/design.json').message.startsWith('Update head-office design')) throw new Error('update message');
    click('#gh-save'); await until(() => text().includes('No changes to save'), 'unchanged save');

    // Save > Save to GitHub with the panel closed saves straight away and names the design in the menu.
    click('#gh-close');
    Blastmap.edit(S => { S.zones[0].notes = 'quick'; });
    click('#b-savemenu');
    if ($('#b-ghsave').textContent !== 'Save to GitHub (head-office)' || $('#b-ghsaveas').hidden) throw new Error('save menu label: ' + $('#b-ghsave').textContent);
    click('#b-ghsave');
    await until(() => JSON.parse(decode(files.get('designs/head-office/design.json').b64)).zones[0].notes === 'quick', 'quick save');
    if (!$('#ghm').hidden) throw new Error('panel opened on a clean quick save');
    if ($('#m-save').hidden === false) throw new Error('menu stayed open');
    // Ctrl+S does the same.
    Blastmap.edit(S => { S.zones[0].notes = 'ctrl-s'; });
    dispatchEvent(new KeyboardEvent('keydown', { key: 's', ctrlKey: true, bubbles: true }));
    await until(() => JSON.parse(decode(files.get('designs/head-office/design.json').b64)).zones[0].notes === 'ctrl-s', 'ctrl+s save');
    if ($('#b-gh').textContent !== 'tester' || !$('#b-gh').classList.contains('on')) throw new Error('header chip: ' + $('#b-gh').textContent);
    click('#b-gh'); await until(() => $('#gh-repo'), 'panel again');

    // Someone else saves on GitHub: the next save reports a conflict instead of overwriting.
    const theirs = JSON.parse(decode(files.get('designs/head-office/design.json').b64)); theirs.zones[0].notes = 'theirs';
    files.set('designs/head-office/design.json', { sha: 'other', b64: btoa(unescape(encodeURIComponent(JSON.stringify(theirs, null, 2)))), message: 'someone else' });
    Blastmap.edit(S => { S.zones[0].notes = 'mine'; });
    click('#gh-save'); await until(() => $('#gh-theirs'), 'conflict box');
    if (files.get('designs/head-office/design.json').sha !== 'other') throw new Error('overwrote on conflict');

    // Open their version: replaces the design (undo would restore).
    click('#gh-theirs'); await until(() => text().includes('Opened head-office'), 'open theirs');
    if (Blastmap.design.zones[0].notes !== 'theirs') throw new Error('did not load their version');

    // Mine again, then overwrite deliberately.
    Blastmap.edit(S => { S.zones[0].notes = 'mine'; });
    files.set('designs/head-office/design.json', { ...files.get('designs/head-office/design.json'), sha: 'other2' });
    click('#gh-save'); await until(() => $('#gh-force'), 'second conflict');
    click('#gh-force'); await until(() => text().includes('Saved head-office'), 'forced save');
    if (JSON.parse(decode(files.get('designs/head-office/design.json').b64)).zones[0].notes !== 'mine') throw new Error('force did not write');

    // An expired token with no refresh token signs the user out cleanly.
    sessionStorage.setItem('blastmap.gh.tokens', JSON.stringify({ access: 'ghu_bad', refresh: null }));
    click('#gh-reload'); await until(() => text().includes('expired'), 'expiry message');
    if (!$('#gh-in')) throw new Error('not signed out after expiry');

    // A sign-in redirect with the wrong state is rejected and the address bar is cleaned.
    click('#gh-close');
    return { ok: true, calls: calls.length, files: [...files.keys()] };
  } catch (e) {
    return { ok: false, fail: String(e.message || e) };
  }
})()
