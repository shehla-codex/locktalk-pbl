/* LockTalk — Security Architecture module
   Purely presentational: clicking a flow step shows its explanation.
   No cryptography, no network calls, no dependency on the main app. */
(function () {
  const steps = document.querySelectorAll('#flow .flow-step');
  const detail = document.getElementById('flowDetail');

  steps.forEach((step) => {
    step.addEventListener('click', () => {
      steps.forEach((s) => s.classList.remove('open'));
      step.classList.add('open');
      detail.textContent = step.dataset.detail;
    });
  });
})();
