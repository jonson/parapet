(() => {
  const nav = document.querySelector('.topics');
  if (!nav) return;

  const menu = nav.querySelector('button');
  const input = nav.querySelector('input');
  const groups = nav.querySelectorAll('section');
  const empty = nav.querySelector('[role="status"]');
  menu.hidden = input.hidden = false;

  menu.onclick = () => {
    const open = menu.getAttribute('aria-expanded') === 'true';
    menu.setAttribute('aria-expanded', String(!open));
  };

  input.oninput = () => {
    const query = input.value.trim().toLowerCase().replaceAll('-', '');
    let matches = 0;
    for (const group of groups) {
      let visible = false;
      for (const link of group.querySelectorAll('a')) {
        const text = link.textContent + ' ' + link.dataset.terms;
        link.hidden = !text.toLowerCase().replaceAll('-', '').includes(query);
        if (!link.hidden) visible = true;
      }
      group.hidden = !visible;
      if (visible) matches++;
    }
    empty.hidden = matches !== 0;
  };

  nav.onkeydown = event => {
    if (event.key === 'Escape' && !input.value && menu.offsetWidth) {
      menu.setAttribute('aria-expanded', 'false');
      menu.focus();
    }
    if (event.key === 'Enter' && event.target === input) {
      nav.querySelector('a:not([hidden])')?.click();
    }
  };
})();
