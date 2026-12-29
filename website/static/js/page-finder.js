// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

// The field at the top of two long pages: the list of error messages, and the
// reference of the command-line options.
//
// The page is its own index. Each heading of the message page is a message as
// the source writes it, with a name in braces where sipnab puts a value. Each
// row of an option table has an id made from its option. So nothing is
// fetched, nothing leaves the browser, and there is no second list to keep.
//
// Without this script the field stays hidden and the page is what it was.
// e2e/tests/page-finder.spec.js runs the functions that rank over every message
// of docs/errors.md.
(function () {
  "use strict";

  var MAX_RESULTS = 5;
  // A message such as `{from}: {e}` is nearly all placeholders and would match
  // anything. It needs this many letters and digits of its own.
  var MIN_LITERAL = 8;
  // What part of the weight of the asked words an entry has to hold.
  var MIN_SHARE = 0.34;

  function plain(text) {
    return text
      .replace(/\u001b\[[0-9;]*m/g, "")
      .replace(/\\n/g, " ")
      .replace(/\\(["'])/g, "$1")
      .replace(/[\u2018\u2019]/g, "'")
      .replace(/[\u201c\u201d]/g, '"')
      .replace(/[\u2013\u2014]/g, "-")
      .replace(/\s+/g, " ")
      .trim()
      .toLowerCase();
  }

  /** The fixed parts of a message, in order: what stands between placeholders. */
  function fixedParts(message) {
    return plain(message)
      .replace(/\{\{/g, "\u0001")
      .replace(/\}\}/g, "\u0002")
      .split(/\{[^{}]*\}/)
      .map(function (part) {
        return part.replace(/\u0001/g, "{").replace(/\u0002/g, "}").trim();
      })
      .filter(Boolean);
  }

  function letters(text) {
    return (text.match(/[a-z0-9]/g) || []).length;
  }

  function words(text) {
    return (plain(text).match(/[a-z0-9]+/g) || []).filter(function (w) {
      return w.length > 1;
    });
  }

  /** `entries` is a list of `{ text, extra }`. Counts once what each query needs. */
  function buildIndex(entries, isMessage) {
    var seen = new Map();
    var rows = entries.map(function (entry) {
      var strong = new Set(words(isMessage ? fixedParts(entry.text).join(" ") : entry.text));
      var weak = new Set(words(entry.extra || ""));
      new Set([].concat(Array.from(strong), Array.from(weak))).forEach(function (w) {
        seen.set(w, (seen.get(w) || 0) + 1);
      });
      var parts = isMessage ? fixedParts(entry.text) : [];
      return { entry: entry, strong: strong, weak: weak, parts: parts, size: letters(parts.join("")) };
    });
    return { rows: rows, seen: seen, total: entries.length };
  }

  /** Whether every fixed part of the message is in `asked`, in order. */
  function holdsMessage(asked, row) {
    if (row.size < MIN_LITERAL) return false;
    var from = 0;
    return row.parts.every(function (part) {
      var at = asked.indexOf(part, from);
      if (at < 0) return false;
      from = at + part.length;
      return true;
    });
  }

  function wordIn(set, word, isLast) {
    if (set.has(word)) return true;
    // The word still being typed, and "calls" for "call".
    if (word.length > 3 && word.slice(-1) === "s" && set.has(word.slice(0, -1))) return true;
    if (set.has(word + "s")) return true;
    if (!isLast || word.length < 3) return false;
    return Array.from(set).some(function (w) {
      return w.indexOf(word) === 0;
    });
  }

  /** The best entries for what the reader typed or pasted, best first. */
  function search(index, query) {
    var asked = plain(query);
    var list = Array.from(new Set(words(query)));
    // An option as typed: `-O` and `-o` are two.
    var option = /^--?[a-z0-9][a-z0-9-]*/i.exec(query.trim());
    if (!list.length && !option) return [];
    var weight = new Map();
    var sum = 0;
    list.forEach(function (w) {
      var n = index.seen.get(w) || 0;
      // A word of the reader's own, such as a file name, counts little.
      var v = n ? Math.log(1 + index.total / n) : 0.5;
      weight.set(w, v);
      sum += v;
    });
    return index.rows
      .map(function (row, position) {
        if (holdsMessage(asked, row)) return { entry: row.entry, score: 1000 + row.size, position: position };
        // "json" is `--json` before it is `--json-pretty`.
        if (row.entry.options && row.entry.options.indexOf("--" + asked.replace(/ /g, "-")) >= 0) {
          return { entry: row.entry, score: 900, position: position };
        }
        if (option && row.entry.options) {
          var hit = row.entry.options.some(function (o) {
            return o === option[0];
          });
          if (hit) return { entry: row.entry, score: 900, position: position };
          var start = row.entry.options.some(function (o) {
            return option[0].length > 2 && o.indexOf(option[0]) === 0;
          });
          if (start) return { entry: row.entry, score: 800 - row.entry.text.length, position: position };
        }
        var got = 0;
        list.forEach(function (w, i) {
          var isLast = i === list.length - 1;
          if (wordIn(row.strong, w, isLast)) got += weight.get(w);
          else if (wordIn(row.weak, w, isLast)) got += weight.get(w) * 0.6;
        });
        var share = sum ? got / sum : 0;
        // Of two entries with the same words, the shorter one says less else.
        return { entry: row.entry, score: share - row.strong.size / 10000, share: share, position: position };
      })
      .filter(function (r) {
        return r.score >= 100 || r.share >= MIN_SHARE;
      })
      .sort(function (a, b) {
        return b.score - a.score || a.position - b.position;
      })
      .slice(0, MAX_RESULTS)
      .map(function (r) {
        return r.entry;
      });
  }

  if (typeof module !== "undefined" && module.exports) {
    module.exports = { buildIndex: buildIndex, search: search, fixedParts: fixedParts };
    return;
  }

  // ------------------------------------------------------------- the page

  function messageEntries() {
    var found = [];
    var section = "";
    document.querySelectorAll(".doc-body :is(h2, h3)[id], .doc-body td:first-child > code").forEach(function (el) {
      if (el.id) {
        section = el.id;
        var code = el.querySelector("code:only-child");
        if (el.tagName === "H3" && code && code.textContent === el.textContent.trim()) {
          found.push({ text: code.textContent, href: "#" + section, label: code.textContent });
        }
        return;
      }
      // A table of messages. It writes a value as <path>, or as N for a number.
      if (words(el.textContent).length < 3) return;
      found.push({
        text: el.textContent.replace(/<[a-z -]+>/g, "{}").replace(/\bN\b/g, "{}"),
        href: "#" + section,
        label: el.textContent,
      });
    });
    return found;
  }

  function optionEntries() {
    var rows = Array.from(document.querySelectorAll('.doc-body tr[id^="opt-"]'));
    var wishes = new Map();
    // The table "I want to": its wish is the best text to find the option by.
    document.querySelectorAll(".doc-body a[href*='#'] > code").forEach(function (code) {
      if (code.parentNode.pathname !== location.pathname) return;
      var name = /--([a-z0-9][a-z0-9-]*)/.exec(code.textContent);
      var row = name && document.getElementById("opt-" + name[1]);
      if (!row) return;
      // Its link names a section, which is right without this script. The row
      // of the option is closer.
      code.parentNode.setAttribute("href", "#" + row.id);
      var cell = code.closest("td");
      var wish = cell && cell.previousElementSibling;
      if (wish) wishes.set(row.id, (wishes.get(row.id) || "") + " " + wish.textContent);
    });
    return rows.map(function (row) {
      var name = row.cells[0].textContent.trim();
      var about = row.cells[row.cells.length - 1].textContent.trim();
      var first = about.split(/\. |: /)[0];
      return {
        text: name.replace(/-/g, " ") + " " + (wishes.get(row.id) || ""),
        extra: about,
        options: name.match(/--?[a-z0-9][a-z0-9-]*/gi),
        href: "#" + row.id,
        label: name,
        about: first.length > 140 ? first.slice(0, 140).replace(/\s\S*$/, "") : first,
      };
    });
  }

  var form = document.querySelector(".page-finder");
  if (!form) return;
  var isMessage = form.dataset.finder === "messages";
  var input = form.querySelector("input");
  var list = form.querySelector("ol");
  var status = form.querySelector("[role=status]");
  var index = null;

  function load() {
    if (!index) index = buildIndex(isMessage ? messageEntries() : optionEntries(), isMessage);
  }

  function show() {
    load();
    var found = search(index, input.value);
    list.textContent = "";
    found.forEach(function (entry) {
      var item = document.createElement("li");
      var link = document.createElement("a");
      var code = document.createElement("code");
      link.href = entry.href;
      code.textContent = entry.label;
      link.appendChild(code);
      item.appendChild(link);
      if (entry.about) item.appendChild(document.createTextNode(" " + entry.about));
      list.appendChild(item);
    });
    if (!input.value.trim()) status.textContent = "";
    else if (found.length) status.textContent = found.length === 1 ? "1 match" : found.length + " best matches";
    else status.textContent = "No match. Try fewer words, and leave out names, numbers and addresses.";
  }

  // A link to an option leads to its whole text: the row is open on arrival.
  function openTarget() {
    var row = document.getElementById(location.hash.slice(1));
    var more = row && row.matches("tr") && row.querySelector("details");
    if (more) more.open = true;
  }
  window.addEventListener("hashchange", openTarget);
  openTarget();

  // The links of the option page get their rows at once, also when nobody
  // types. The message page waits until the field has the focus.
  if (isMessage) input.addEventListener("focus", load);
  else load();
  input.addEventListener("input", show);
  form.addEventListener("submit", function (event) {
    event.preventDefault();
    show();
    var first = list.querySelector("a");
    if (first) first.click();
  });
  form.hidden = false;
})();
