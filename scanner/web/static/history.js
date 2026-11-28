// Hỏi xác nhận trước khi xóa một lần quét (CSP không cho phép onsubmit nội tuyến).
document.querySelectorAll("form[data-confirm]").forEach(function (f) {
  f.addEventListener("submit", function (e) {
    if (!window.confirm(f.getAttribute("data-confirm"))) e.preventDefault();
  });
});
