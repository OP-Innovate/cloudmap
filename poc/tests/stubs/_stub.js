// Throwaway stub view template for shell_test.js; the test writes stubs/<name>/view.js from it.
'use strict';
var NAME = '__NAME__';
window.__spy = window.__spy || {};
var spy = window.__spy[NAME] = [];
CM.views.register(NAME, {
  title: '__TITLE__',
  mount: function (el, model, bus) {
    var items = [];
    model.nodes.forEach(function (n) { items.push(['node', n.id, n.name, n.icon]); });
    model.globe.regions.forEach(function (r) { items.push(['region', r.id, r.label, r.icon]); });
    model.matrix.cells.forEach(function (c) { items.push(['cell', CM.cellId(c.row, c.col), c.row + ' → ' + c.col, null]); });
    el.innerHTML = '<div class="stub" style="padding:8px"><h3 style="margin:0 0 6px">' + NAME + ' stub</h3>' +
      items.map(function (it) {
        return '<button type="button" class="stub-it" data-kind="' + it[0] + '" data-id="' + CM.esc(it[1]) + '" style="margin:2px">' +
          (it[3] ? CM.icon(it[3], 14) : '') + ' ' + CM.esc(it[2]) + '</button>';
      }).join('') + '</div>';
    el.addEventListener('click', function (ev) {
      var b = ev.target.closest('.stub-it');
      if (b) bus.emit('select', { kind: b.dataset.kind, id: b.dataset.id });
    });
    ['select', 'focus', 'layers', 'preset', 'decision', 'view'].forEach(function (t) {
      bus.on(t, function (d) {
        spy.push({ type: t, detail: d });
        if (t === 'select') {
          Array.prototype.forEach.call(el.querySelectorAll('.stub-it'), function (b) {
            if (b.dataset.kind === d.kind && b.dataset.id === d.id) b.setAttribute('aria-current', 'true'); else b.removeAttribute('aria-current');
          });
          bus.emit('select', d); // must be swallowed by the re-entrancy guard
        }
      });
    });
  },
  resize: function () { spy.push({ type: 'resize' }); }
});
