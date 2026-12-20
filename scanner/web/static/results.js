// Lọc bảng vấn đề (mỗi dòng là một nhóm cảnh báo) theo mức độ, loại và từ khóa (chạy hoàn toàn ở trình duyệt).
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
    count.textContent = "Hiển thị " + shown + "/" + rows.length + " vấn đề";
  }
  // bấm dòng của bảng "Tổng hợp theo loại" hoặc thẻ mức độ để đặt bộ lọc tương ứng (bấm lại để bỏ)
  function toggle(select, value) {
    select.value = select.value === value ? "" : value;
    apply();
    table.scrollIntoView({ behavior: "smooth", block: "start" });
  }
  Array.prototype.forEach.call(document.querySelectorAll("tr.type-row"), function (tr) {
    tr.addEventListener("click", function () { toggle(type, tr.getAttribute("data-type")); });
  });
  Array.prototype.forEach.call(document.querySelectorAll(".sevcard[data-sev]"), function (c) {
    c.addEventListener("click", function () {
      if (c.querySelector(".n").textContent !== "0") toggle(sev, c.getAttribute("data-sev"));
    });
  });
  [sev, type].forEach(function (e) { e.addEventListener("change", apply); });
  text.addEventListener("input", apply);
  apply();
})();
