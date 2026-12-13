// Asks before a form with a data-confirm attribute is submitted, for actions that cannot
// be undone. It is a file rather than an inline handler because the pages' CSP allows
// scripts from 'self' only.
"use strict";
document.addEventListener("submit", (e) => {
  const message = e.target instanceof HTMLFormElement ? e.target.dataset.confirm : undefined;
  if (message && !window.confirm(message)) e.preventDefault();
});
