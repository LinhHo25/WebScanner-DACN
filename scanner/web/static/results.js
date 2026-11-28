// Lọc bảng phát hiện theo mức độ, loại và từ khóa (chạy hoàn toàn ở trình duyệt).
(function () {
  var table = document.getElementById("findings");
  if (!table) return;
  var rows = Array.prototype.slice.call(table.tBodies[0].rows);
  var sev = document.getElementById("f-sev");
  var type = document.getElementById("f-type");
  var text = document.getElementById("f-text");
  var count = document.getElementById("f-count");

  function apply() {
    var q = text.value.trim().toLowerCase();
    var shown = 0;
    rows.forEach(function (tr) {
      var ok = (!sev.value || tr.getAttribute("data-sev") === sev.value) &&
               (!type.value || tr.getAttribute("data-type") === type.value) &&
               (!q || tr.textContent.toLowerCase().indexOf(q) !== -1);
      tr.style.display = ok ? "" : "none";
      if (ok) shown++;
    });
    count.textContent = "Hiển thị " + shown + "/" + rows.length;
  }
  [sev, type].forEach(function (e) { e.addEventListener("change", apply); });
  text.addEventListener("input", apply);
  apply();
})();
