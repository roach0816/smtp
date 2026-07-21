document.querySelectorAll('.needs-confirm').forEach((button) => {
  button.addEventListener('click', (event) => {
    if (!window.confirm(button.dataset.confirm || 'Continue?')) event.preventDefault();
  });
});
