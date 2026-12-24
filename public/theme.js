(function () {
  'use strict';

  var STORAGE_KEY = 'pentest-theme';

  function readStored() {
    try {
      var value = window.localStorage.getItem(STORAGE_KEY);
      return value === 'light' || value === 'dark' ? value : null;
    } catch (error) {
      return null;
    }
  }

  function systemTheme() {
    if (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches) return 'dark';
    return 'light';
  }

  function apply(theme) {
    document.documentElement.classList.toggle('dark', theme === 'dark');
  }

  function current() {
    return document.documentElement.classList.contains('dark') ? 'dark' : 'light';
  }

  function set(theme) {
    var next = theme === 'dark' ? 'dark' : 'light';
    try {
      window.localStorage.setItem(STORAGE_KEY, next);
    } catch (error) {
      // Storage can be unavailable; the theme still applies for this page view.
    }
    apply(next);
    return next;
  }

  apply(readStored() || systemTheme());

  window.PentestTheme = {
    current: current,
    set: set,
    toggle: function () {
      return set(current() === 'dark' ? 'light' : 'dark');
    },
  };
})();
