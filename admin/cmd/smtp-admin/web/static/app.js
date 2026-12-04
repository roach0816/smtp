const dialog = document.getElementById('confirm-dialog');

document.querySelectorAll('.needs-confirm').forEach((button) => {
  button.addEventListener('click', (event) => {
    if (button.dataset.confirmed === 'true') return;
    event.preventDefault();
    const message = button.dataset.confirm || 'Continue?';
    if (!dialog || !dialog.showModal) {
      if (!window.confirm(message)) return;
      button.dataset.confirmed = 'true';
      button.form.requestSubmit(button);
      return;
    }
    const accept = dialog.querySelector('[value="confirm"]');
    dialog.querySelector('#confirm-message').textContent = message;
    accept.textContent = button.textContent.trim();
    accept.className = button.classList.contains('danger') ? 'danger' : 'primary';
    dialog.returnValue = '';
    dialog.addEventListener('close', () => {
      if (dialog.returnValue !== 'confirm') return;
      button.dataset.confirmed = 'true';
      button.form.requestSubmit(button);
    }, { once: true });
    dialog.showModal();
  });
});

// Prevent double submission. Buttons are disabled on the next tick so the
// clicked button's own value is still part of the submitted form.
document.querySelectorAll('form[method="post"]').forEach((form) => {
  form.addEventListener('submit', () => {
    window.setTimeout(() => {
      form.querySelectorAll('button').forEach((button) => { button.disabled = true; });
    }, 0);
  });
});
window.addEventListener('pageshow', (event) => {
  if (event.persisted) window.location.reload();
});

// One-time messages should not reappear when the page is refreshed.
if (/[?&](notice|error)=/.test(window.location.search)) {
  window.history.replaceState(null, '', window.location.pathname);
}

const refreshDelay = Number(document.body.dataset.autoRefresh || 0);
if (refreshDelay > 0) {
  const refreshWhenIdle = () => {
    window.setTimeout(() => {
      const tagName = document.activeElement && document.activeElement.tagName;
      if (tagName === 'INPUT' || tagName === 'SELECT' || tagName === 'TEXTAREA' || (dialog && dialog.open)) {
        refreshWhenIdle();
        return;
      }
      window.location.reload();
    }, refreshDelay);
  };
  refreshWhenIdle();
}

// After a restart request, wait for the old process to stop answering before
// treating a healthy response as the new one.
const restartWatch = document.querySelector('[data-restart-watch]');
if (restartWatch) {
  const started = Date.now();
  let sawOutage = false;
  const check = async () => {
    try {
      const response = await fetch('/healthz', { cache: 'no-store' });
      if (!response.ok) throw new Error('not ready');
      if (sawOutage || Date.now() - started > 45000) {
        window.location.assign('/login');
        return;
      }
    } catch (error) {
      sawOutage = true;
    }
    window.setTimeout(check, 2000);
  };
  window.setTimeout(check, 2500);
}

// On phones the navigation is a horizontally scrolling row; keep the current
// page's tab in view instead of leaving it clipped at the edge.
const currentNav = document.querySelector('.sidebar nav [aria-current]');
if (currentNav) {
  const nav = currentNav.parentElement;
  if (nav.scrollWidth > nav.clientWidth) {
    const offset = currentNav.getBoundingClientRect().left - nav.getBoundingClientRect().left;
    nav.scrollLeft += offset - (nav.clientWidth - currentNav.offsetWidth) / 2;
  }
}
