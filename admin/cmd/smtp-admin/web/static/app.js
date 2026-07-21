document.querySelectorAll('.needs-confirm').forEach((button) => {
  button.addEventListener('click', (event) => {
    if (!window.confirm(button.dataset.confirm || 'Continue?')) event.preventDefault();
  });
});

const refreshDelay = Number(document.body.dataset.autoRefresh || 0);
if (refreshDelay > 0) {
  const refreshWhenIdle = () => {
    window.setTimeout(() => {
      const tagName = document.activeElement && document.activeElement.tagName;
      if (tagName === 'INPUT' || tagName === 'SELECT' || tagName === 'TEXTAREA') {
        refreshWhenIdle();
        return;
      }
      window.location.reload();
    }, refreshDelay);
  };
  refreshWhenIdle();
}
