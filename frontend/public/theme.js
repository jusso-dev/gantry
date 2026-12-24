// Runs before the page is drawn, so that a dark page does not flash white. It is a file of its own
// because the content security policy does not allow scripts inside the page.
try {
  if (localStorage.getItem('gantry.theme') === 'dark') {
    document.documentElement.classList.add('dark');
  }
} catch (_) {}
