/* PassGate Kit Studio - live preview, Pro gating, and code export. */
// Made by Farbod Yekta.
(function () {
  'use strict';
  var $ = function (s) { return document.querySelector(s); };
  var state = { style: 'glass', level: 1, tab: 'rn', showHint: true, title: '', subtitle: '', presets: null, gate: null };
  var pro = null;

  function isPro() { return Boolean(pro && pro.isUnlocked()); }
  function styleInfo(id) { return state.presets.styles.find(function (s) { return s.id === id; }); }
  function levelInfo(id) { return state.presets.levels.find(function (l) { return l.id === id; }); }
  function selectionIsPro() { return styleInfo(state.style).tier === 'pro' || levelInfo(state.level).tier === 'pro'; }

  function policyFor(style, level) {
    var P = state.presets;
    var base = P.policies.find(function (p) { return p.style === style && p.level === level; }) || {};
    var titles = { 1: ['Private area', 'Enter the passcode to continue.'], 2: ['Members area', 'Checked against a salted PBKDF2 hash.'], 3: ['Team workspace', 'Enter your role license key.'], 4: ['Encrypted vault', 'Your password decrypts the content in this browser.'] };
    if (style === 'pinpad' && level === 1) titles[1] = ['Enter PIN', 'Use the keypad or your keyboard.'];
    var pol = {
      id: style + '-level-' + level,
      style: style, level: level,
      title: state.title || base.title || titles[level][0],
      subtitle: state.subtitle || base.subtitle || titles[level][1]
    };
    var d = P.demoSecrets;
    if (level === 1) {
      if (style === 'pinpad') { pol.pinLength = 4; pol.passcode = d.level1Pin; } else pol.passcode = d.level1;
    } else if (level === 2) {
      pol.credential = P.policies.find(function (p) { return p.id === 'members-hash'; }).credential;
      pol.maxAttempts = 5; pol.cooldownSeconds = 10;
    } else if (level === 3) {
      var t = P.policies.find(function (p) { return p.id === 'team-roles'; });
      pol.roles = t.roles; pol.sessionMinutes = 30; pol.persist = 'session';
      if (style === 'corporate') pol.brand = 'Northwind Workspace';
    } else if (level === 4) {
      pol.vault = P.policies.find(function (p) { return p.id === 'secret-vault'; }).vault;
      pol.maxAttempts = 5; pol.cooldownSeconds = 10;
    }
    pol.hint = level === 1 ? (style === 'pinpad' ? d.level1Pin : d.level1) : level === 2 ? d.level2 : level === 3 ? [d.level3.viewer, d.level3.editor, d.level3.admin].join(' / ') : d.level4;
    return pol;
  }

  /* ---------------- choices ---------------- */
  function renderChoices() {
    var sc = $('#style-choices'), lc = $('#level-choices');
    sc.innerHTML = state.presets.styles.map(function (s) {
      return '<button type="button" class="choice" role="radio" data-style="' + s.id + '" aria-checked="' + (s.id === state.style) + '"><span>' + s.name + '</span><span class="tag ' + s.tier + '">' + (s.tier === 'pro' ? 'Pro · $4.99' : 'Free preview') + '</span></button>';
    }).join('');
    lc.innerHTML = state.presets.levels.map(function (l) {
      return '<button type="button" class="choice" role="radio" data-level="' + l.id + '" aria-checked="' + (l.id === state.level) + '"><span>Level ' + l.id + ': ' + l.name + '</span><span class="tag ' + l.tier + '">' + (l.tier === 'pro' ? 'Pro · $4.99' : 'Free preview') + '</span></button>';
    }).join('');
    $('#style-list').innerHTML = state.presets.styles.map(function (s) { return '<li><strong>' + s.name + '</strong> (' + (s.tier === 'pro' ? 'Pro' : 'free preview') + '): ' + s.description + '</li>'; }).join('');
    $('#level-list').innerHTML = state.presets.levels.map(function (l) { return '<li><strong>Level ' + l.id + ': ' + l.name + '</strong> (' + (l.tier === 'pro' ? 'Pro' : 'free preview') + '): ' + l.description + '</li>'; }).join('');
  }

  /* ---------------- preview ---------------- */
  function mountPreview() {
    var host = $('#gate-host');
    if (state.gate) { try { state.gate.destroy(); } catch (e) {} state.gate = null; }
    host.innerHTML = '';
    try { localStorage.removeItem('passgate_studio_attempts'); sessionStorage.removeItem('passgate_studio_token'); } catch (e) {}
    var pol = policyFor(state.style, state.level);
    var content = document.createElement('div');
    content.className = 'unlocked-card';
    content.innerHTML = '<h3>Unlocked</h3><p>The protected content is now visible.</p><dl id="unlock-details"></dl>';
    host.appendChild(content);
    var opts = Object.assign({}, pol, {
      rememberKey: 'studio',
      hint: state.showHint ? pol.hint : null,
      sessionSecret: 'studio-demo-session-secret',
      onUnlock: function (r) { showResult(r, pol); }
    });
    state.gate = PassGate.mount(host, opts);
    $('#preview-status').textContent = styleInfo(state.style).name + ' · Level ' + state.level + ': ' + levelInfo(state.level).name + '. Try the gate; demo secrets are shown as hints.';
  }

  function showResult(r, pol) {
    var dl = document.getElementById('unlock-details');
    if (!dl) return;
    var rows = [['Style', styleInfo(pol.style).name], ['Level', String(r.level)]];
    if (r.role) rows.push(['Role', r.role]);
    if (r.biometric) rows.push(['Method', 'Biometric / passkey']);
    if (r.restored) rows.push(['Session', 'Restored from saved token']);
    if (r.token) {
      var v = PassGate.verifyToken(r.token, 'studio-demo-session-secret');
      rows.push(['Session token', r.token.slice(0, 28) + '…']);
      rows.push(['Token valid', v.ok ? 'yes (HMAC-SHA-256 signature checked)' : 'no']);
      rows.push(['Expires', new Date(r.expiresAt).toLocaleTimeString()]);
    }
    if (typeof r.plaintext === 'string') rows.push(['Decrypted', 'AES-256-GCM authentication tag verified']);
    dl.innerHTML = rows.map(function (x) { return '<dt>' + x[0] + '</dt><dd>' + String(x[1]).replace(/</g, '&lt;') + '</dd>'; }).join('');
    $('#preview-status').textContent = 'Unlocked. Press "Reset preview" to lock it again.';
  }

  /* ---------------- export ---------------- */
  function jsStr(s) { return JSON.stringify(s); }
  function rnCode(pol, locked) {
    var props = ['  style="' + pol.style + '"', '  level={' + pol.level + '}', '  title=' + jsStr(pol.title), '  subtitle=' + jsStr(pol.subtitle)];
    if (pol.level === 1) { props.push('  passcode=' + jsStr(pol.passcode)); if (pol.pinLength) props.push('  pinLength={' + pol.pinLength + '}'); }
    if (pol.level === 2) { props.push('  credential={' + JSON.stringify(pol.credential) + '}'); props.push('  maxAttempts={' + pol.maxAttempts + '}'); props.push('  cooldownSeconds={' + pol.cooldownSeconds + '}'); }
    if (pol.level === 3) { props.push('  roles={' + JSON.stringify(pol.roles) + '}'); props.push('  sessionSecret={SESSION_SECRET}'); props.push('  sessionMinutes={' + pol.sessionMinutes + '}'); props.push('  enableBiometrics'); }
    if (pol.level === 4) { props.push('  vault={' + JSON.stringify(pol.vault) + '}'); }
    var head = locked ? '// Pro export preview: unlock PassGate Kit Pro ($4.99) to export this style and level.\n' : '';
    return head + "import React, { useState } from 'react';\nimport { View, Text, StyleSheet } from 'react-native';\nimport { PassGate } from 'passgate-kit';\n\nexport default function ProtectedScreen() {\n  const [session, setSession] = useState(null);\n  return (\n    <PassGate\n" + props.join('\n') + "\n      onUnlock={(result) => setSession(result)}\n    >\n      <View style={styles.content}>\n        <Text>Protected content{session?.role ? ' · role: ' + session.role : ''}</Text>\n      </View>\n    </PassGate>\n  );\n}\n\nconst styles = StyleSheet.create({\n  content: { flex: 1, padding: 24 },\n});\n";
  }
  function webCode(pol, locked) {
    var o = { style: pol.style, level: pol.level, title: pol.title, subtitle: pol.subtitle };
    if (pol.level === 1) { o.passcode = pol.passcode; if (pol.pinLength) o.pinLength = pol.pinLength; }
    if (pol.level === 2) { o.credential = pol.credential; o.maxAttempts = pol.maxAttempts; o.cooldownSeconds = pol.cooldownSeconds; }
    if (pol.level === 3) { o.roles = pol.roles; o.sessionMinutes = pol.sessionMinutes; o.sessionSecret = 'REPLACE_WITH_SERVER_SECRET'; }
    if (pol.level === 4) { o.vault = pol.vault; }
    var json = JSON.stringify(o, null, 2).replace(/\n/g, '\n  ').replace('"REPLACE_WITH_SERVER_SECRET"', 'SESSION_SECRET /* issue tokens on your server in production */');
    return (locked ? '<!-- Pro export preview: unlock PassGate Kit Pro ($4.99) to export this style and level. -->\n' : '') +
      '<link rel="stylesheet" href="passgate.css">\n<script src="passgate-web.js"><\/script>\n\n<div id="protected">\n  <h1>Protected content</h1>\n</div>\n\n<script>\n  PassGate.mount(\'#protected\', Object.assign(' + json + ', {\n    onUnlock: function (result) { console.log(\'Unlocked\', result); }\n  }));\n<\/script>\n';
  }
  function jsonPolicy(pol, locked) {
    var out = { policy: pol.id, style: pol.style, level: pol.level, title: pol.title, subtitle: pol.subtitle };
    ['passcode', 'pinLength', 'credential', 'roles', 'vault', 'maxAttempts', 'cooldownSeconds', 'sessionMinutes', 'persist', 'brand'].forEach(function (k) { if (pol[k] != null) out[k] = pol[k]; });
    if (locked) out.note = 'Pro export preview: unlock PassGate Kit Pro ($4.99) for the full policy.';
    return JSON.stringify(out, null, 2) + '\n';
  }

  function renderExport() {
    var locked = selectionIsPro() && !isPro();
    var pol = policyFor(state.style, state.level);
    if (locked) {
      // Free tier export falls back to the free combination so the snippet stays usable.
      pol = policyFor(styleInfo(state.style).tier === 'pro' ? 'glass' : state.style, levelInfo(state.level).tier === 'pro' ? 2 : state.level);
    }
    var text = state.tab === 'rn' ? rnCode(pol, locked) : state.tab === 'web' ? webCode(pol, locked) : jsonPolicy(pol, locked);
    $('#code code').textContent = text;
    var wrap = $('#code-wrap');
    if (locked) window.ClayFolksGate.overlay(wrap, 'Pro export', 'Terminal, Corporate, and Curtain styles plus Levels 3 and 4 export with PassGate Kit Pro ($4.99).');
    else window.ClayFolksGate.removeOverlay(wrap);
    $('#copy-btn').dataset.locked = locked ? '1' : '0';
    $('#download-btn').dataset.locked = locked ? '1' : '0';
  }

  function download(name, text) {
    var blob = new Blob([text], { type: 'text/plain' });
    var a = document.createElement('a');
    a.href = URL.createObjectURL(blob); a.download = name;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000);
  }

  function refresh() { renderChoices(); mountPreview(); renderExport(); }

  function bind() {
    $('#style-choices').addEventListener('click', function (e) {
      var b = e.target.closest('[data-style]'); if (!b) return;
      state.style = b.getAttribute('data-style'); state.title = ''; state.subtitle = ''; $('#f-title').value = ''; $('#f-subtitle').value = '';
      refresh();
    });
    $('#level-choices').addEventListener('click', function (e) {
      var b = e.target.closest('[data-level]'); if (!b) return;
      state.level = parseInt(b.getAttribute('data-level'), 10); state.title = ''; state.subtitle = ''; $('#f-title').value = ''; $('#f-subtitle').value = '';
      refresh();
    });
    document.querySelectorAll('.tabs button').forEach(function (b) {
      b.addEventListener('click', function () {
        state.tab = b.getAttribute('data-tab');
        document.querySelectorAll('.tabs button').forEach(function (x) { var on = x === b; x.classList.toggle('on', on); x.setAttribute('aria-selected', on ? 'true' : 'false'); });
        renderExport();
      });
    });
    document.querySelectorAll('.seg button').forEach(function (b) {
      b.addEventListener('click', function () {
        $('#device').setAttribute('data-size', b.getAttribute('data-size'));
        document.querySelectorAll('.seg button').forEach(function (x) { x.classList.toggle('on', x === b); });
      });
    });
    $('#f-title').addEventListener('input', function () { state.title = this.value.trim(); mountPreview(); renderExport(); });
    $('#f-subtitle').addEventListener('input', function () { state.subtitle = this.value.trim(); mountPreview(); renderExport(); });
    $('#f-hint').addEventListener('change', function () { state.showHint = this.checked; mountPreview(); });
    $('#reset-btn').addEventListener('click', function () { mountPreview(); });
    $('#policy-select').addEventListener('change', function () {
      var p = state.presets.policies.find(function (x) { return x.id === this.value; }, this);
      if (!p) return;
      state.style = p.style; state.level = p.level; state.title = ''; state.subtitle = '';
      refresh();
    });
    $('#copy-btn').addEventListener('click', async function () {
      if (this.dataset.locked === '1') { pro.requirePro('Exporting Pro styles and levels'); return; }
      var text = $('#code code').textContent;
      try { await navigator.clipboard.writeText(text); this.textContent = 'Copied!'; }
      catch (e) { var r = document.createRange(); r.selectNodeContents($('#code')); var s = getSelection(); s.removeAllRanges(); s.addRange(r); this.textContent = 'Press Ctrl+C'; }
      var btn = this; setTimeout(function () { btn.textContent = 'Copy code'; }, 1500);
    });
    $('#download-btn').addEventListener('click', function () {
      if (this.dataset.locked === '1') { pro.requirePro('Downloading Pro exports'); return; }
      var ext = state.tab === 'rn' ? 'tsx' : state.tab === 'web' ? 'html' : 'json';
      download('passgate-' + state.style + '-level' + state.level + '.' + ext, $('#code code').textContent);
    });
  }

  async function boot() {
    var cfg = window.ClayFolksProConfig;
    pro = window.ClayFolksPro.init({
      app: cfg.slug,
      buySingleUrl: cfg.buySingleUrl,
      buyAllUrl: cfg.buyAllUrl,
      mount: '#pro-slot',
      freeLabel: 'Free Preview · 2 styles, Levels 1–2',
      onChange: function () { if (state.presets) renderExport(); }
    });
    var res = await fetch('data/presets.json');
    state.presets = await res.json();
    $('#policy-select').innerHTML = '<option value="">Choose a sample policy…</option>' + state.presets.policies.map(function (p) { return '<option value="' + p.id + '">' + p.name + '</option>'; }).join('');
    bind();
    refresh();
  }
  boot().catch(function (e) { $('#preview-status').textContent = 'Could not load presets: ' + e.message; console.error(e); });
})();
