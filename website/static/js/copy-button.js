// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

// The copy button of the front page: each `.copy-btn` copies the `<pre>` in its
// `.code-block-wrap`, and says so in its aria-live span. It never fails
// silently: `navigator.clipboard` is undefined in an insecure context, so a
// missing or refused clipboard selects the command for a manual copy.
(function () {
  function copyCode(btn) {
    var pre = btn.closest('.code-block-wrap').querySelector('pre');
    var text = pre.textContent;
    var span = btn.querySelector('span');

    function reset() {
      setTimeout(function() {
        span.textContent = 'Copy';
        btn.setAttribute('aria-label', 'Copy to clipboard');
      }, 2000);
    }

    function succeeded() {
      span.textContent = 'Copied!';
      btn.setAttribute('aria-label', 'Copied to clipboard');
      reset();
    }

    function fallback() {
      // Clipboard unavailable/blocked — select the code so the user can copy it
      // manually rather than leaving the click doing nothing.
      try {
        var range = document.createRange();
        range.selectNodeContents(pre);
        var sel = window.getSelection();
        sel.removeAllRanges();
        sel.addRange(range);
        span.textContent = 'Press ⌘/Ctrl+C';
        btn.setAttribute('aria-label', 'Copy unavailable — code selected, press Ctrl+C');
      } catch (err) {
        span.textContent = 'Copy failed';
        btn.setAttribute('aria-label', 'Copy failed');
      }
      reset();
    }

    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(succeeded).catch(fallback);
    } else {
      fallback();
    }
  }

  document.querySelectorAll('.copy-btn').forEach(function(btn) {
    btn.addEventListener('click', function() { copyCode(btn); });
  });
})();
