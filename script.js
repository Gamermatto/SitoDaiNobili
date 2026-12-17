(() => {
  const Q = window.QUIZ;
  const $ = (id) => document.getElementById(id);
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const subtle = crypto.subtle;

  const b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  const shuffle = (a) => {
    a = [...a];
    for (let i = a.length - 1; i > 0; i--) {
      const j = Math.floor(Math.random() * (i + 1));
      [a[i], a[j]] = [a[j], a[i]];
    }
    return a;
  };

  // ---- GF(256) per ricostruire il segreto (Shamir) ----
  const EXP = new Uint8Array(512), LOG = new Uint8Array(256);
  for (let i = 0, x = 1; i < 255; i++) {
    EXP[i] = x; LOG[x] = i;
    x = (x << 1) ^ x;
    if (x & 0x100) x ^= 0x11b;
  }
  for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
  const mul = (a, b) => (a && b ? EXP[LOG[a] + LOG[b]] : 0);
  const div = (a, b) => (a ? EXP[LOG[a] + 255 - LOG[b]] : 0);

  function combine(shares) {
    const len = shares[0].length - 1;
    const out = new Uint8Array(len);
    for (let b = 0; b < len; b++) {
      let acc = 0;
      for (let i = 0; i < shares.length; i++) {
        let term = shares[i][b + 1];
        for (let j = 0; j < shares.length; j++) {
          if (i === j) continue;
          term = mul(term, div(shares[j][0], shares[i][0] ^ shares[j][0]));
        }
        acc ^= term;
      }
      out[b] = acc;
    }
    return out;
  }

  // ---- cifratura ----
  async function keyFromAnswer(answer, id) {
    const base = await subtle.importKey('raw', enc.encode(answer), 'PBKDF2', false, ['deriveKey']);
    return subtle.deriveKey(
      { name: 'PBKDF2', salt: enc.encode(Q.salt + ':' + id), iterations: Q.iter, hash: 'SHA-256' },
      base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']
    );
  }

  async function open(key, data) {
    const raw = b64(data);
    return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: raw.slice(0, 12) }, key, raw.slice(12)));
  }

  // ---- stato ----
  let picks = [], answers = [], idx = 0;

  function show(id) {
    for (const s of ['intro', 'quiz', 'result']) $(s).hidden = s !== id;
    window.scrollTo(0, 0);
  }

  function start() {
    picks = shuffle(Q.q).slice(0, Q.pick).map((q) => ({ ...q, o: shuffle(q.o) }));
    answers = [];
    idx = 0;
    strikes = 0;
    away = false;
    show('quiz');
    render();
  }

  function render() {
    const q = picks[idx];
    $('count').textContent = `Domanda ${idx + 1} di ${picks.length}`;
    $('fill').style.width = (idx / picks.length) * 100 + '%';
    $('question').textContent = q.t;
    const form = $('options');
    form.innerHTML = '';
    q.o.forEach((text) => {
      const label = document.createElement('label');
      label.className = 'opt';
      const input = document.createElement('input');
      input.type = 'radio';
      input.name = 'a';
      input.value = text;
      const span = document.createElement('span');
      span.textContent = text;
      label.append(input, span);
      form.append(label);
    });
    $('next').disabled = true;
    $('next').textContent = idx === picks.length - 1 ? 'Consegna' : 'Avanti';
  }

  $('options').addEventListener('change', () => { $('next').disabled = false; });

  $('next').addEventListener('click', () => {
    const chosen = document.querySelector('#options input:checked');
    if (!chosen) return;
    answers[idx] = chosen.value;
    idx++;
    if (idx < picks.length) render();
    else finish();
  });

  async function finish() {
    $('fill').style.width = '100%';
    show('result');
    $('checking').hidden = false;
    $('score').hidden = true;
    $('unlocked').hidden = true;

    // per ogni risposta provo ad aprire la parte di segreto: riesce solo se è giusta
    const got = [];
    for (let i = 0; i < picks.length; i++) {
      try {
        const key = await keyFromAnswer(answers[i], picks[i].id);
        got.push(await open(key, picks[i].s));
      } catch (e) { /* risposta sbagliata */ }
    }

    const score = got.length;
    $('checking').hidden = true;
    $('score').hidden = false;
    $('scoreText').textContent = `${score}/${picks.length}`;

    if (score >= Q.k) {
      try {
        const master = combine(got.slice(0, Q.k));
        const key = await subtle.importKey('raw', master, 'AES-GCM', false, ['decrypt']);
        const text = dec.decode(await open(key, Q.blob));
        $('scoreMsg').textContent = 'Sbloccato. Ecco il testo.';
        $('scoreMsg').className = 'good';
        $('retry').hidden = true;
        $('secret').textContent = text;
        $('unlocked').hidden = false;
        return;
      } catch (e) {
        $('scoreMsg').textContent = 'Errore nello sblocco. Riprova.';
        $('scoreMsg').className = 'bad';
        $('retry').hidden = false;
        return;
      }
    }

    const missing = Q.k - score;
    $('scoreMsg').className = 'bad';
    $('scoreMsg').textContent =
      score <= 3
        ? `Ne servivano ${Q.k}. Qui c'è parecchio da ripassare.`
        : `Ne servivano ${Q.k}, te ne mancano ${missing}. Riprova, le domande cambiano.`;
    $('retry').hidden = false;
  }

  // ---- scoraggia gli strumenti per sviluppatori ----
  document.addEventListener('contextmenu', (e) => e.preventDefault());
  document.addEventListener('keydown', (e) => {
    const k = e.code;
    const mod = e.ctrlKey || e.metaKey;
    const devtools =
      k === 'F12' ||
      (mod && e.shiftKey && ['KeyI', 'KeyJ', 'KeyC', 'KeyK'].includes(k)) || // Ctrl/Cmd+Shift+I/J/C/K
      (e.metaKey && e.altKey && ['KeyI', 'KeyJ', 'KeyC', 'KeyU'].includes(k)) || // Cmd+Opt su Mac
      (mod && ['KeyU', 'KeyS'].includes(k)) || // vedi sorgente / salva pagina
      (mod && !e.shiftKey && ['KeyC', 'KeyV', 'KeyX', 'KeyA'].includes(k) && !copyAllowed()); // copia/incolla
    if (devtools) { e.preventDefault(); e.stopPropagation(); }
  }, true);

  // ---- niente copia/incolla (tranne sul testo sbloccato) ----
  function copyAllowed() { return !$('unlocked').hidden; }
  ['copy', 'cut', 'paste'].forEach((t) =>
    document.addEventListener(t, (e) => { if (!copyAllowed()) e.preventDefault(); })
  );

  // ---- uscire dalla finestra durante il quiz ----
  let strikes = 0, away = false;
  const inQuiz = () => !$('quiz').hidden;

  function leave() { if (inQuiz()) away = true; }
  function back() {
    if (!away) return;
    away = false;
    if (!inQuiz()) return;
    strikes++;
    if (strikes === 1) {
      $('warnTitle').textContent = 'La domanda è stata copiata.';
      $('warnText').textContent =
        'Hai abbandonato la finestra: ne desumo che tu abbia inteso trafugare il quesito per sottoporlo ad altri. ' +
        'Non uscire dal browser. Alla prossima infrazione il tentativo sarà annullato e non riceverai alcun responso.';
      $('warnBtn').textContent = 'Ho inteso';
    } else {
      $('warnTitle').textContent = 'Tentativo annullato.';
      $('warnText').textContent =
        'Hai abbandonato la finestra per la seconda volta. Il verdetto non ti sarà concesso: ' +
        'ricomincia da capo, con quesiti nuovi, e questa volta resta dove sei.';
      $('warnBtn').textContent = 'Ricomincia';
    }
    $('warn').hidden = false;
  }
  document.addEventListener('visibilitychange', () => (document.hidden ? leave() : back()));
  window.addEventListener('blur', leave);
  window.addEventListener('focus', back);

  $('warnBtn').addEventListener('click', () => {
    $('warn').hidden = true;
    if (strikes >= 2) start();
  });

  // se gli strumenti sono aperti lo stesso, il debugger si ferma e il ritardo li tradisce
  function lock() {
    document.body.innerHTML =
      '<main><p class="big">Ah, no.</p><p>Gli strumenti degli sviluppatori sono interdetti ai servi della gleba. Chiudili e ricarica la pagina.</p></main>';
  }
  setInterval(() => {
    const t = performance.now();
    (function () {}).constructor('debugger')();
    if (performance.now() - t > 120) lock();
  }, 1000);

  $('start').addEventListener('click', start);
  $('retry').addEventListener('click', start);

  $('copy').addEventListener('click', async () => {
    const text = $('secret').textContent;
    try {
      await navigator.clipboard.writeText(text);
    } catch (e) {
      const r = document.createRange();
      r.selectNodeContents($('secret'));
      const s = getSelection();
      s.removeAllRanges();
      s.addRange(r);
      document.execCommand('copy');
    }
    $('copied').hidden = false;
    setTimeout(() => { $('copied').hidden = true; }, 2000);
  });
})();
