// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

// The keyboard's way into a table that is wider than its column.
//
// macros.html puts every Markdown table in a .table-wrapper, and the style
// sheet lets that box, not the page, scroll sideways. A pointer scrolls it as
// it is. A keyboard needs the focus inside it first, and a table of plain
// text holds nothing that takes the focus (WCAG 2.2, success criterion
// 2.1.1). So a box that has something to scroll to is a Tab stop, and the
// arrow keys then scroll it.
//
// Only while it has something to scroll to: a stop on every table would put
// dozens between a reader and the next link. The observer asks again when the
// window, the fonts or the table change its width.
//
// The box is a `group` named after the heading above it, so a screen reader
// says what took the focus. Not a `region`: a page would then list every wide
// table among its landmarks.
(function () {
  var headings = "h1, h2, h3, h4, h5, h6";

  function nameOf(box) {
    var found = "";
    document.querySelectorAll(".doc-content :is(" + headings + ")").forEach(function (h) {
      if (h.compareDocumentPosition(box) & Node.DOCUMENT_POSITION_FOLLOWING) found = h.textContent.trim();
    });
    return found ? "Table: " + found : "Table";
  }

  function update(box) {
    if (box.scrollWidth > box.clientWidth) {
      if (box.tabIndex === 0) return;
      box.tabIndex = 0;
      box.setAttribute("role", "group");
      box.setAttribute("aria-label", nameOf(box));
    } else {
      ["tabindex", "role", "aria-label"].forEach(function (name) { box.removeAttribute(name); });
    }
  }

  var boxes = document.querySelectorAll(".table-wrapper");
  if (!boxes.length) return;
  var observer = new ResizeObserver(function (entries) {
    entries.forEach(function (entry) { update(entry.target.closest(".table-wrapper")); });
  });
  boxes.forEach(function (box) {
    observer.observe(box);
    observer.observe(box.firstElementChild);
  });
})();
