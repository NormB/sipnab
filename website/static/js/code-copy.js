// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

// Tells commands from their output on a docs page and a notes page, and puts a
// copy button on every code block that a reader copies.
//
// Output is a `text` block with a shell block before it in the same section,
// or a JSON block directly after a shell block. JSON further away can be a
// file that the reader writes, so it keeps its button. Output gets the label
// "Output" (style.scss) and no button. When it is wider than its box, the box
// is a Tab stop, as a wide table is in table-scroll.js.
//
// The button does two jobs. It copies the block, and the docs are mostly shell
// commands. It is also the focusable element inside a block that scrolls
// sideways: a reader on a keyboard reaches the button with Tab, and the
// browser then scrolls the block with the arrow keys. Without it a long line
// in a code block cannot be read without a pointer (WCAG 2.2, success
// criterion 2.1.1). The notes pages had no button until 2026-11-10, when
// axe-core reported 125 such blocks on 22 of them.
//
// One file for both templates, loaded with `defer`: the page is parsed before
// it runs, and a script the site serves needs no hash in the content security
// policy. `:not(.mermaid)` is load-bearing: the diagram viewer reads a diagram
// block's textContent as its source. A button appended to one put the word
// "copy" inside the diagram, and mermaid failed to parse it.
(function () {
  var shells = ["sh", "bash", "shell", "console"];
  // A long line of a sentence or of JSON wraps. A table keeps its columns and
  // scrolls: three spaces inside a line, or a drawn line, mean a table.
  var longLine = 100;
  var table = /\S {3,}\S|[\u2500-\u257f]/;

  function follows(pre) {
    var lang = pre.dataset.lang;
    if (lang !== "text" && lang !== "json") return false;
    var before = pre.previousElementSibling;
    while (lang === "text" && before && !before.matches("pre, h1, h2, h3, h4, h5, h6")) {
      before = before.previousElementSibling;
    }
    return !!before && before.matches("pre") &&
      (shells.includes(before.dataset.lang) || before.classList.contains("is-output"));
  }

  var observer = new ResizeObserver(function (entries) {
    entries.forEach(function (entry) {
      var pre = entry.target;
      if (pre.scrollWidth > pre.clientWidth) {
        pre.tabIndex = 0;
        pre.setAttribute("role", "group");
        pre.setAttribute("aria-label", "Output");
      } else {
        ["tabindex", "role", "aria-label"].forEach(function (name) { pre.removeAttribute(name); });
      }
    });
  });

  document.querySelectorAll(".doc-content pre:not(.mermaid)").forEach(function (pre) {
    if (follows(pre)) {
      pre.classList.add("is-output");
      var output = pre.textContent;
      if (!table.test(output) && output.split("\n").some(function (line) { return line.length > longLine; })) {
        pre.classList.add("wraps");
      }
      observer.observe(pre);
      return;
    }
    var btn = document.createElement("button");
    btn.className = "doc-copy-btn";
    btn.type = "button";
    btn.setAttribute("aria-label", "Copy code");
    btn.textContent = "copy";
    btn.addEventListener("click", function () {
      var code = pre.querySelector("code");
      var text = (code ? code.innerText : pre.innerText).replace(/\n$/, "");
      navigator.clipboard.writeText(text).then(function () {
        btn.textContent = "copied";
        btn.classList.add("copied");
        setTimeout(function () { btn.textContent = "copy"; btn.classList.remove("copied"); }, 1600);
      });
    });
    pre.appendChild(btn);
  });
})();
