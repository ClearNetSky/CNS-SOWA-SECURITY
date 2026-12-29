// Applies the saved theme before the page is painted. Loaded as a classic
// script from <head>; everything else lives in ES modules.
(function () {
  var root = document.documentElement;
  var media = matchMedia('(prefers-color-scheme: light)');
  function apply() {
    var saved = null;
    try { saved = localStorage.getItem('sowa.theme'); } catch (e) { /* storage disabled */ }
    var theme = saved === 'light' || saved === 'dark' ? saved : (media.matches ? 'light' : 'dark');
    root.dataset.theme = theme;
    // Phones give the frame of the browser the colour of the page (--bg)
    document.querySelector('meta[name="theme-color"]').content = theme === 'light' ? '#f3f5fa' : '#070b14';
  }
  apply();
  media.addEventListener('change', apply);
  window.addEventListener('sowa:theme', apply);
})();
