// Hỏi /jobs/<id>/status mỗi 1 giây để cập nhật thanh tiến trình và nhật ký.
(function () {
  var box = document.getElementById("job");
  var url = box.getAttribute("data-status-url");
  var offset = 0;
  var el = function (id) { return document.getElementById(id); };
  var STAGES = { crawl: "Đang crawl", check: "Đang chạy plugin", done: "Hoàn tất" };

  function tick() {
    fetch(url + "?since=" + offset, { cache: "no-store" })
      .then(function (r) { return r.json(); })
      .then(function (d) {
        el("bar").style.width = d.percent + "%";
        el("percent").textContent = d.percent + "%";
        el("message").textContent = d.message;
        el("elapsed").textContent = d.elapsed + " s";
        el("stage-badge").textContent = d.status === "failed" ? "Lỗi" : (STAGES[d.stage] || d.stage);
        if (d.logs.length) {
          var log = el("log");
          log.textContent += d.logs.join("\n") + "\n";
          log.scrollTop = log.scrollHeight;
          offset = d.log_total;
        }
        if (d.status === "running") { setTimeout(tick, 1000); return; }
        if (d.status === "failed") {
          el("error-box").textContent = d.error || "Lần quét thất bại.";
          el("error-box").classList.remove("hidden");
        }
        if (d.results_url) {
          el("results-link").href = d.results_url;
          el("results-link").classList.remove("hidden");
        }
      })
      .catch(function () { setTimeout(tick, 2000); });
  }
  tick();
})();
