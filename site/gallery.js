(() => {
  const gallery = document.querySelector('.preview');
  const track = gallery.querySelector('.gallery-track');
  const controls = gallery.querySelector('.gallery-controls');
  const buttons = [...controls.querySelectorAll('.gallery-tabs button')];
  const images = [...track.querySelectorAll('img')];
  const full = gallery.querySelector('a');
  const status = gallery.querySelector('.gallery-status');
  let index = 0;

  function updateLink() {
    const image = images[index];
    full.href = image.currentSrc || image.src;
    full.setAttribute('aria-label', 'Full size ' + buttons[index].textContent + ' screenshot');
  }

  function select(i) {
    index = i;
    buttons.forEach((button, n) => {
      button.setAttribute('aria-pressed', n === i);
      images[n].setAttribute('aria-hidden', n !== i);
    });
    status.textContent = buttons[i].textContent + ', ' + (i + 1) + ' of ' + buttons.length;
    updateLink();
  }

  function show(i) {
    const next = (i + buttons.length) % buttons.length;
    // Jump directly across multiple slides instead of announcing each one.
    track.scrollTo({left: next * track.clientWidth, behavior: Math.abs(next - index) > 1 ? 'instant' : 'auto'});
  }

  controls.firstElementChild.onclick = () => show(index - 1);
  controls.lastElementChild.onclick = () => show(index + 1);
  buttons.forEach((button, i) => button.onclick = () => show(i));
  gallery.addEventListener('keydown', event => {
    if (event.altKey || event.ctrlKey || event.metaKey) return;
    const target = {ArrowLeft: index - 1, ArrowRight: index + 1, Home: 0, End: buttons.length - 1}[event.key];
    if (target === undefined) return;
    event.preventDefault();
    show(target);
  });

  // Touch and trackpad scrolling use the same selection as the buttons.
  track.addEventListener('scroll', () => {
    const i = Math.round(track.scrollLeft / track.clientWidth);
    if (i !== index && images[i]) select(i);
  });
  images.forEach(image => image.addEventListener('load', updateLink));
  controls.hidden = false;
  select(0);
  full.hidden = false;
})();
