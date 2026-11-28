/* SaarthiSeva front end. No inline scripts anywhere, so the strict CSP stays intact.
   Everything here is a convenience; the server re-checks every rule. */
(function () {
  'use strict';
  var root = document.documentElement;
  root.classList.remove('no-js');
  root.classList.add('js');

  var $ = function (sel, ctx) { return (ctx || document).querySelector(sel); };
  var $$ = function (sel, ctx) { return Array.prototype.slice.call((ctx || document).querySelectorAll(sel)); };

  /* Mobile menu */
  var toggle = $('.nav-toggle');
  if (toggle) {
    toggle.addEventListener('click', function () {
      var open = $('#nav').classList.toggle('open');
      toggle.setAttribute('aria-expanded', String(open));
    });
  }

  /* Confirm prompts: data-confirm on a form or a button */
  document.addEventListener('submit', function (e) {
    var msg = e.target.getAttribute && e.target.getAttribute('data-confirm');
    if (msg && !window.confirm(msg)) e.preventDefault();
  });
  document.addEventListener('click', function (e) {
    var b = e.target.closest && e.target.closest('button[data-confirm]');
    if (b && !window.confirm(b.getAttribute('data-confirm'))) e.preventDefault();
    if (e.target.closest && e.target.closest('[data-print]')) window.print();
  });

  /* Select-all checkboxes in tables */
  $$('[data-all]').forEach(function (master) {
    master.addEventListener('change', function () {
      $$('input[type=checkbox]', master.closest('table')).forEach(function (c) {
        if (c !== master) c.checked = master.checked;
      });
    });
  });

  /* Stop oversized files before upload (server checks again) */
  $$('input[type=file][data-maxmb]').forEach(function (inp) {
    inp.addEventListener('change', function () {
      var max = parseFloat(inp.getAttribute('data-maxmb')) * 1024 * 1024;
      if (inp.files[0] && inp.files[0].size > max) {
        window.alert('That file is larger than ' + inp.getAttribute('data-maxmb') + ' MB. Please choose a smaller one.');
        inp.value = '';
      }
    });
  });

  /* Admin review: PDFs cannot render in <img>, so fall back to the link below them */
  $$('img[data-doc]').forEach(function (img) {
    img.addEventListener('error', function () {
      var note = document.createElement('p');
      note.className = 'hint';
      note.textContent = 'This file is a PDF. Use the link below to open it.';
      img.replaceWith(note);
    });
  });

  /* ---------------- Registration wizard ---------------- */
  var form = $('#reg-form');
  if (form) {
    var steps = $$('[data-step]', form);
    var dots = $$('[data-dot]', form);
    var prev = $('[data-prev]', form), next = $('[data-next]', form);
    var cur = 0;

    var show = function (i) {
      cur = Math.max(0, Math.min(i, steps.length - 1));
      steps.forEach(function (s, n) { s.classList.toggle('active', n === cur); });
      dots.forEach(function (d, n) {
        d.classList.toggle('done', n < cur);
        d.classList.toggle('now', n === cur);
      });
      prev.hidden = cur === 0;
      form.classList.toggle('last', cur === steps.length - 1);
      var first = $('input, select', steps[cur]);
      if (first && window.scrollY > 200) first.focus();
      window.scrollTo({ top: Math.max(0, form.offsetTop - 90), behavior: 'smooth' });
    };

    var stepProblem = function (i) {
      var s = steps[i], bad = null;
      $$('input, select', s).forEach(function (el) {
        if (!bad && el.type !== 'hidden' && el.type !== 'file' && !el.checkValidity()) bad = el;
      });
      if (bad) { bad.reportValidity(); return true; }
      if (i === 0) {
        var p1 = $('#password', form), p2 = $('#password2', form);
        if (p1.value !== p2.value) { p2.setCustomValidity('The two passwords do not match.'); p2.reportValidity(); p2.setCustomValidity(''); return true; }
        if (strength(p1.value) < 4) { window.alert('Please use a stronger password: 10 or more characters with upper and lower case, a number and a symbol.'); p1.focus(); return true; }
      }
      if (i === 1 && !$('input[name=tracks]:checked', form)) { window.alert('Choose at least one kind of work.'); return true; }
      if (i === 2) {
        if (!$('#id_doc').files.length || !$('#degree_doc').files.length) { window.alert('Upload both your ID and your degree certificate.'); return true; }
      }
      return false;
    };

    next.addEventListener('click', function () { if (!stepProblem(cur)) show(cur + 1); });
    prev.addEventListener('click', function () { show(cur - 1); });

    form.addEventListener('submit', function (e) {
      if (cur < steps.length - 1) { e.preventDefault(); if (!stepProblem(cur)) show(cur + 1); return; }
      for (var i = 0; i < steps.length; i++) {
        if (stepProblem(i)) { e.preventDefault(); show(i); return; }
      }
      if (!$('#selfie_data').value && !$('#selfie_file').files.length) {
        e.preventDefault();
        window.alert('Take a selfie holding your ID, or upload one.');
        return;
      }
      if (!$('#declare_true').checked || !$('#consent_data').checked) {
        e.preventDefault();
        window.alert('Please tick both boxes to continue.');
      }
    });

    var firstError = $('.has-error', form);
    var startAt = 0;
    if (firstError) startAt = steps.indexOf(firstError.closest('[data-step]'));
    show(startAt < 0 ? 0 : startAt);
    window.scrollTo(0, 0);

    /* Password strength */
    function strength(v) {
      var n = 0;
      if (v.length >= 10) n++;
      if (/[a-z]/.test(v) && /[A-Z]/.test(v)) n++;
      if (/\d/.test(v)) n++;
      if (/[^\w\s]/.test(v)) n++;
      return n;
    }
    var meter = $('[data-meter]', form), pw = $('#password', form);
    pw.addEventListener('input', function () {
      var n = strength(pw.value);
      meter.setAttribute('data-lvl', String(n));
      meter.querySelector('span').style.setProperty('--lvl', n);
    });

    /* Selfie camera */
    var cam = $('[data-camera]', form);
    var video = $('video', cam), shot = $('img', cam), canvas = $('canvas', cam), hidden = $('#selfie_data');
    var btnOpen = $('[data-open]', cam), btnSnap = $('[data-snap]', cam), btnRe = $('[data-retake]', cam);
    var stream = null;

    var stop = function () {
      if (stream) { stream.getTracks().forEach(function (t) { t.stop(); }); stream = null; }
    };
    var useUpload = function () { var d = $('.alt-upload', form); if (d) d.open = true; };

    btnOpen.addEventListener('click', function () {
      if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) { useUpload(); return; }
      navigator.mediaDevices.getUserMedia({ video: { facingMode: 'user', width: { ideal: 960 }, height: { ideal: 720 } }, audio: false })
        .then(function (s) {
          stream = s; video.srcObject = s; video.hidden = false; shot.hidden = true;
          btnOpen.hidden = true; btnSnap.hidden = false; btnRe.hidden = true;
        })
        .catch(function () { window.alert('We could not open the camera. Allow camera access, or upload a photo instead.'); useUpload(); });
    });
    btnSnap.addEventListener('click', function () {
      var w = video.videoWidth || 640, h = video.videoHeight || 480;
      var scale = Math.min(1, 960 / w);
      canvas.width = Math.round(w * scale); canvas.height = Math.round(h * scale);
      canvas.getContext('2d').drawImage(video, 0, 0, canvas.width, canvas.height);
      hidden.value = canvas.toDataURL('image/jpeg', 0.85);
      shot.src = hidden.value; shot.hidden = false; video.hidden = true;
      stop(); btnSnap.hidden = true; btnRe.hidden = false;
    });
    btnRe.addEventListener('click', function () { hidden.value = ''; shot.hidden = true; btnRe.hidden = true; btnOpen.click(); });
    window.addEventListener('pagehide', stop);
  }

  /* ---------------- Timed test ---------------- */
  var bar = $('.timerbar');
  if (bar) {
    var tform = $('#test-form'), clock = $('[data-clock]', bar), fill = $('[data-timebar]', bar);
    var total = parseInt(bar.getAttribute('data-remaining'), 10);
    var endsAt = performance.now() + total * 1000;   // a local timer for display only: the server decides the deadline
    var submitted = false, switches = 0;
    var pad = function (n) { return (n < 10 ? '0' : '') + n; };

    var finish = function () {
      if (submitted) return;
      submitted = true;
      window.removeEventListener('beforeunload', warn);
      tform.submit();
    };
    var tick = function () {
      var left = Math.max(0, Math.round((endsAt - performance.now()) / 1000));
      clock.textContent = pad(Math.floor(left / 60)) + ':' + pad(left % 60);
      fill.style.width = (100 * left / total) + '%';
      bar.classList.toggle('low', left <= 60);
      if (left <= 0) finish();
    };
    var warn = function (e) { e.preventDefault(); e.returnValue = ''; };
    window.addEventListener('beforeunload', warn);
    document.addEventListener('visibilitychange', function () {
      if (document.hidden && !submitted) { switches++; $('#tab_switches').value = switches; }
    });
    tform.addEventListener('submit', function (e) {
      var answered = $$('.question', tform).filter(function (q) { return $('input:checked', q); }).length;
      var all = $$('.question', tform).length;
      if (!submitted && answered < all && !window.confirm('You have ' + (all - answered) + ' unanswered question(s). Submit anyway?')) {
        e.preventDefault(); return;
      }
      submitted = true;
      window.removeEventListener('beforeunload', warn);
    });
    tick();
    setInterval(tick, 500);
  }
})();
