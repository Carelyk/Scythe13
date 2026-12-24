(function () {
  'use strict';

  var ENTERED_KEY = 'pentest-scythe-entered';
  var BOOTED_KEY = 'pentest-scythe-booted';
  var state = 'landing';
  var bootFinished = true;
  var bootTimers = [];
  var bootFrame = null;

  function readFlag(key) {
    try {
      return window.sessionStorage.getItem(key) === '1';
    } catch (error) {
      return false;
    }
  }

  function writeFlag(key) {
    try {
      window.sessionStorage.setItem(key, '1');
    } catch (error) {
      // Session storage can be unavailable; the gate still works for this page view.
    }
  }

  // Apply the gate before the stylesheet paints so the app shell never flashes.
  if (readFlag(BOOTED_KEY)) {
    state = 'app';
  } else if (readFlag(ENTERED_KEY)) {
    state = 'boot';
    document.documentElement.classList.add('gate-boot');
  } else {
    state = 'landing';
    document.documentElement.classList.add('gate-landing');
  }

  function byId(id) {
    return document.getElementById(id);
  }

  function prefersReducedMotion() {
    return Boolean(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
  }

  function setCheck(name, status, tone) {
    var item = document.querySelector('[data-boot-check="' + name + '"]');
    if (!item) return;
    item.setAttribute('data-state', tone);
    var output = item.querySelector('[data-boot-status]');
    if (output) output.textContent = status;
  }

  function resetChecks() {
    var items = document.querySelectorAll('[data-boot-check]');
    for (var index = 0; index < items.length; index += 1) {
      items[index].setAttribute('data-state', 'wait');
      var output = items[index].querySelector('[data-boot-status]');
      if (output) output.textContent = 'WAIT';
    }
  }

  function setProgress(percent) {
    var clamped = Math.max(0, Math.min(100, Math.round(percent)));
    var fill = byId('boot-progress-fill');
    var label = byId('boot-percent');
    var track = byId('boot-progress');
    if (fill) fill.style.width = clamped + '%';
    if (label) label.textContent = clamped + '%';
    if (track) track.setAttribute('aria-valuenow', String(clamped));
  }

  function clearBootAsync() {
    for (var index = 0; index < bootTimers.length; index += 1) {
      clearTimeout(bootTimers[index]);
    }
    bootTimers = [];
    if (bootFrame !== null) {
      cancelAnimationFrame(bootFrame);
      bootFrame = null;
    }
  }

  function reveal() {
    if (bootFinished) return;
    bootFinished = true;
    clearBootAsync();
    writeFlag(BOOTED_KEY);
    state = 'app';
    document.documentElement.classList.remove('gate-landing', 'gate-boot');
    document.dispatchEvent(new CustomEvent('scythe:boot-complete'));
  }

  function startBoot() {
    if (!bootFinished) return;
    bootFinished = false;
    clearBootAsync();
    resetChecks();
    setProgress(0);

    var tokenMeta = document.querySelector('meta[name="app-token"]');
    var appToken = tokenMeta ? tokenMeta.getAttribute('content') || '' : '';
    var reduced = prefersReducedMotion();
    var duration = reduced ? 650 : 1500;
    var started = performance.now();
    var healthSettled = false;
    var timeoutId = null;

    bootTimers.push(
      setTimeout(function () {
        if (!appToken) setCheck('token', 'GAGAL', 'fail');
        else setCheck('token', 'OK', 'ok');
      }, 140),
    );

    bootTimers.push(
      setTimeout(function () {
        if (!healthSettled) setCheck('api', 'RUNNING', 'running');
      }, 220),
    );

    var controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
    var healthPromise;
    if (!appToken || typeof fetch !== 'function') {
      healthPromise = Promise.resolve(null);
    } else {
      timeoutId = setTimeout(function () {
        if (controller) controller.abort();
      }, 2500);
      bootTimers.push(timeoutId);
      healthPromise = fetch('/api/health', {
        headers: { 'X-App-Token': appToken },
        cache: 'no-store',
        signal: controller ? controller.signal : undefined,
      })
        .then(function (response) {
          return response.ok ? response.json() : null;
        })
        .catch(function () {
          return null;
        });
    }

    healthPromise.then(function (health) {
      if (bootFinished) return;
      if (timeoutId !== null) clearTimeout(timeoutId);
      healthSettled = true;
      if (health && health.ok) {
        if (!appToken) setCheck('token', 'GAGAL', 'fail');
        setCheck('api', 'OK', 'ok');
        setCheck('catalog', health.totalChecks > 0 ? 'OK' : 'GAGAL', health.totalChecks > 0 ? 'ok' : 'fail');
        setCheck('signing', health.signingReady ? 'READY' : 'IDLE', health.signingReady ? 'ok' : 'idle');
        setCheck('daemon', 'RUNNING', 'running');
      } else {
        if (!appToken) setCheck('token', 'GAGAL', 'fail');
        setCheck('api', 'GAGAL', 'fail');
        setCheck('catalog', 'IDLE', 'idle');
        setCheck('signing', 'IDLE', 'idle');
        setCheck('daemon', 'GAGAL', 'fail');
      }
    });

    function tick(now) {
      if (bootFinished) return;
      var progress = Math.min(1, (now - started) / duration);
      var ceiling = healthSettled ? 100 : 92;
      setProgress(progress * ceiling);
      if (progress < 1 || !healthSettled) {
        bootFrame = requestAnimationFrame(tick);
        return;
      }
      setProgress(100);
      bootTimers.push(setTimeout(reveal, reduced ? 80 : 240));
    }

    bootFrame = requestAnimationFrame(tick);
  }

  function enter() {
    if (state !== 'landing') return;
    writeFlag(ENTERED_KEY);
    document.documentElement.classList.remove('gate-landing');
    document.documentElement.classList.add('gate-boot');
    state = 'boot';
    startBoot();
  }

  function onReady() {
    var enterButton = byId('landing-enter-btn');
    if (enterButton) {
      enterButton.addEventListener('click', enter);
    }
    document.addEventListener('keydown', function (event) {
      if (event.key !== 'Escape' || state !== 'boot' || bootFinished) return;
      event.preventDefault();
      setProgress(100);
      reveal();
    });
    if (state === 'boot') {
      startBoot();
    }
  }

  window.PentestBoot = {
    state: function () {
      return state;
    },
    enter: enter,
  };

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', onReady);
  else onReady();
})();
