// Nút "Áp dụng mẫu DVWA": điền sẵn các ô của form quét mới. Không có JS thì form vẫn dùng bình thường.
(function () {
  var btn = document.getElementById("preset-dvwa");
  if (!btn) return;

  function set(id, value) {
    var el = document.getElementById(id);
    if (el) el.value = value;
  }

  btn.addEventListener("click", function () {
    set("target", btn.getAttribute("data-target"));
    set("exclude", btn.getAttribute("data-exclude"));
    set("max_depth", btn.getAttribute("data-depth"));
    set("max_pages", btn.getAttribute("data-pages"));
    set("delay", btn.getAttribute("data-delay"));
    var cookie = document.getElementById("cookie");
    if (cookie) cookie.focus(); // cookie không điền được: người dùng dán PHPSESSID của DVWA
  });
})();
