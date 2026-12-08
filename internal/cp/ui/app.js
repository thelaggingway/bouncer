(() => {
  const root = document.documentElement;
  const storageKey = 'bouncer-theme';
  const prefersDark = matchMedia('(prefers-color-scheme: dark)');
  let theme;
  try { theme = localStorage.getItem(storageKey); } catch { /* storage disabled */ }
  if (theme !== 'light' && theme !== 'dark') theme = null;
  const activeTheme = () => theme || (prefersDark.matches ? 'dark' : 'light');
  const applyTheme = () => { root.dataset.theme = activeTheme(); };
  applyTheme();
  root.classList.add('js');

  document.addEventListener('DOMContentLoaded', () => {
    const toggle = document.querySelector('[data-theme-toggle]');
    const themeLabel = () => { toggle.textContent = activeTheme() === 'dark' ? '☀  Light mode' : '☾  Dark mode'; };
    themeLabel();
    toggle.hidden = false;
    toggle.addEventListener('click', () => {
      theme = activeTheme() === 'dark' ? 'light' : 'dark';
      try { localStorage.setItem(storageKey, theme); } catch { /* storage disabled */ }
      applyTheme();
      themeLabel();
    });
    prefersDark.addEventListener('change', () => { applyTheme(); themeLabel(); });

    const menu = document.querySelector('[data-menu]');
    const nav = document.getElementById('nav');
    const setMenu = open => {
      menu.setAttribute('aria-expanded', String(open));
      nav.classList.toggle('open', open);
    };
    menu.hidden = false;
    menu.addEventListener('click', () => setMenu(menu.getAttribute('aria-expanded') !== 'true'));
    document.addEventListener('keydown', event => {
      if (event.key === 'Escape' && menu.getAttribute('aria-expanded') === 'true' && menu.offsetParent) {
        setMenu(false);
        menu.focus();
      }
    });

    for (const button of document.querySelectorAll('[data-show]')) {
      const input = document.getElementById(button.dataset.show);
      button.hidden = false;
      button.addEventListener('click', () => {
        const show = input.type === 'password';
        input.type = show ? 'text' : 'password';
        button.textContent = show ? 'Hide value' : 'Show value';
      });
      addEventListener('pagehide', () => {
        input.value = '';
        input.type = 'password';
        button.textContent = 'Show value';
      });
    }

    const status = document.getElementById('ui-status');
    for (const button of document.querySelectorAll('[data-copy]')) {
      const target = document.getElementById(button.dataset.copy);
      const label = button.textContent;
      let timer;
      button.hidden = false;
      button.addEventListener('click', async () => {
        let copied = false;
        try {
          await navigator.clipboard.writeText(target.textContent);
          copied = true;
        } catch {
          const selection = window.getSelection();
          const range = document.createRange();
          range.selectNodeContents(target);
          selection.removeAllRanges();
          selection.addRange(range);
          copied = document.execCommand('copy');
          if (copied) selection.removeAllRanges();
        }
        button.textContent = copied ? 'Copied' : 'Copy selection';
        status.textContent = copied ? 'Copied to clipboard' : 'Text selected. Copy it using your browser.';
        clearTimeout(timer);
        timer = setTimeout(() => { button.textContent = label; }, 1800);
      });
    }

    for (const form of document.querySelectorAll('[data-confirm]')) {
      form.addEventListener('submit', event => {
        if (!window.confirm(form.dataset.confirm)) event.preventDefault();
      });
      form.querySelector('button').disabled = false;
    }

    // Do not leave credentials in a restored back/forward-cache entry.
    addEventListener('pagehide', () => {
      for (const value of document.querySelectorAll('[data-one-time]')) {
        value.textContent = 'This one-time value is no longer available.';
        document.querySelector(`[data-copy="${value.id}"]`).hidden = true;
      }
    });
  });
})();
