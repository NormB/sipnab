// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

// The keyboard's way into a block that is larger than its box.
//
// A command, its output, the tables of the download page and the panes of the
// analyzer scroll inside their own box. A pointer scrolls such a box as it is. A keyboard needs
// the focus in it first (WCAG 2.2, success criterion 2.1.1). So a box is a Tab
// stop while it has something to scroll to, and the arrow keys then scroll it.
// A box that holds a button or a link, such as the copy button of a docs page,
// is in reach already and gets no second stop.
//
// The box is a `group` with a name, so a screen reader says what took the
// focus. A template gives a name of its own with `data-name`, and any element
// with that attribute is watched. Not `aria-label` there: a `pre` without a role
// may not have one.
//
// The API reference in #scalar-app draws its blocks itself and is left alone.
// Markdown tables have table-scroll.js, which names each after its heading.
// base.html loads this file on every page, after the page's own scripts:
// code-copy.js says which blocks are output, and adds the buttons.
(function () {
  var shells = ["sh", "bash", "shell", "console"];

  function nameOf(box) {
    if (box.dataset.name) return box.dataset.name;
    if (box.matches(".dl-table-wrap")) return "Table";
    if (box.matches(".is-output, .demo-json")) return "Output";
    if (box.matches(".demo-cmd, .code-block-wrap pre, .dl-term-body code") || shells.includes(box.dataset.lang)) {
      return "Command";
    }
    return "Code";
  }

  function update(box) {
    // One pixel of height can come from rounding a line height.
    var scrolls = box.scrollWidth > box.clientWidth || box.scrollHeight > box.clientHeight + 1;
    var stop = scrolls &&
      !box.querySelector("a[href], button, input, select, textarea, [tabindex]");
    if (stop) {
      box.tabIndex = 0;
      box.setAttribute("role", "group");
      box.setAttribute("aria-label", nameOf(box));
    } else {
      ["tabindex", "role", "aria-label"].forEach(function (name) { box.removeAttribute(name); });
    }
  }

  var boxes = document.querySelectorAll(
    "pre:not(.mermaid, #scalar-app *), .dl-term-body code, .dl-table-wrap, [data-name]"
  );
  if (!boxes.length) return;
  var observer = new ResizeObserver(function (entries) {
    entries.forEach(function (entry) { update(entry.target); });
  });
  boxes.forEach(function (box) {
    observer.observe(box);
    // The analyzer writes new text into a pane that keeps its size.
    new MutationObserver(function () { update(box); }).observe(box, { childList: true, subtree: true });
  });
  // A font that arrives late changes the width of the text, not of the box.
  document.fonts.ready.then(function () { boxes.forEach(update); });
})();
