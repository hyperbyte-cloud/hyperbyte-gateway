(function () {
  document.querySelectorAll(".codebox [role='tab']").forEach(function (tab) {
    tab.addEventListener("click", function () {
      var box = tab.closest(".codebox");
      box.querySelectorAll("[role='tab']").forEach(function (other) {
        other.setAttribute("aria-selected", "false");
        var panel = document.getElementById(other.getAttribute("aria-controls"));
        if (!panel) return;
        panel.hidden = true;
        panel.classList.remove("on");
      });
      tab.setAttribute("aria-selected", "true");
      var current = document.getElementById(tab.getAttribute("aria-controls"));
      if (!current) return;
      current.hidden = false;
      current.classList.add("on");
    });
  });

  function flash(button) {
    var previous = button.textContent;
    button.textContent = "Copied";
    window.setTimeout(function () { button.textContent = previous; }, 1200);
  }

  document.querySelectorAll("[data-copy]").forEach(function (button) {
    button.addEventListener("click", function () {
      var node = document.getElementById(button.getAttribute("data-copy"));
      navigator.clipboard.writeText(node.textContent.trim()).then(function () { flash(button); });
    });
  });

  document.querySelectorAll("[data-copy-text]").forEach(function (button) {
    button.addEventListener("click", function () {
      navigator.clipboard.writeText(button.getAttribute("data-copy-text")).then(function () { flash(button); });
    });
  });

  var menu = document.querySelector(".menu");
  var nav = document.getElementById("primary-nav");
  menu.addEventListener("click", function () {
    var open = nav.classList.toggle("open");
    menu.setAttribute("aria-expanded", open ? "true" : "false");
    menu.textContent = open ? "Close" : "Menu";
  });
  nav.querySelectorAll("a").forEach(function (link) {
    link.addEventListener("click", function () {
      nav.classList.remove("open");
      menu.setAttribute("aria-expanded", "false");
      menu.textContent = "Menu";
    });
  });

  // CPUs 0-11 for every server, one connection per client, mean of two runs.
  // h1s is HTTP/1.1 over TLS.
  var benchRows = [
    { proto: "h1", c: 1, name: "hyperbyte-gateway", key: "hb", rps: 15351, p50: 60, perCpu: 27076, cpu: 57 },
    { proto: "h1", c: 1, name: "nginx", key: "nginx", rps: 13866, p50: 69, perCpu: 23484, cpu: 59 },
    { proto: "h1", c: 1, name: "Traefik", key: "traefik", rps: 6306, p50: 158, perCpu: 5261, cpu: 120 },
    { proto: "h1", c: 1, name: "Envoy", key: "envoy", rps: 5927, p50: 163, perCpu: 7241, cpu: 82 },
    { proto: "h1", c: 1, name: "istio-gateway", key: "istio", rps: 6168, p50: 157, perCpu: 7400, cpu: 83 },
    { proto: "h1", c: 32, name: "hyperbyte-gateway", key: "hb", rps: 172641, p50: 152, perCpu: 30353, cpu: 569 },
    { proto: "h1", c: 32, name: "nginx", key: "nginx", rps: 153017, p50: 156, perCpu: 25266, cpu: 606 },
    { proto: "h1", c: 32, name: "Traefik", key: "traefik", rps: 79579, p50: 246, perCpu: 9340, cpu: 852 },
    { proto: "h1", c: 32, name: "Envoy", key: "envoy", rps: 68629, p50: 412, perCpu: 7719, cpu: 890 },
    { proto: "h1", c: 32, name: "istio-gateway", key: "istio", rps: 71561, p50: 412, perCpu: 8111, cpu: 882 },
    { proto: "h1", c: 128, name: "hyperbyte-gateway", key: "hb", rps: 182568, p50: 507, perCpu: 32093, cpu: 569 },
    { proto: "h1", c: 128, name: "nginx", key: "nginx", rps: 183129, p50: 592, perCpu: 27488, cpu: 666 },
    { proto: "h1", c: 128, name: "Traefik", key: "traefik", rps: 87105, p50: 1111, perCpu: 9942, cpu: 876 },
    { proto: "h1", c: 128, name: "Envoy", key: "envoy", rps: 87033, p50: 1421, perCpu: 9124, cpu: 954 },
    { proto: "h1", c: 128, name: "istio-gateway", key: "istio", rps: 95316, p50: 1294, perCpu: 10130, cpu: 941 },
    { proto: "h1s", c: 1, name: "hyperbyte-gateway", key: "hb", rps: 11661, p50: 76, perCpu: 20211, cpu: 58 },
    { proto: "h1s", c: 1, name: "nginx", key: "nginx", rps: 11497, p50: 81, perCpu: 18355, cpu: 63 },
    { proto: "h1s", c: 1, name: "Traefik", key: "traefik", rps: 5815, p50: 151, perCpu: 4958, cpu: 117 },
    { proto: "h1s", c: 1, name: "Envoy", key: "envoy", rps: 5640, p50: 172, perCpu: 6924, cpu: 81 },
    { proto: "h1s", c: 1, name: "istio-gateway", key: "istio", rps: 5575, p50: 171, perCpu: 6851, cpu: 81 },
    { proto: "h1s", c: 32, name: "hyperbyte-gateway", key: "hb", rps: 134732, p50: 191, perCpu: 23582, cpu: 571 },
    { proto: "h1s", c: 32, name: "nginx", key: "nginx", rps: 119203, p50: 187, perCpu: 19183, cpu: 622 },
    { proto: "h1s", c: 32, name: "Traefik", key: "traefik", rps: 72783, p50: 280, perCpu: 8757, cpu: 831 },
    { proto: "h1s", c: 32, name: "Envoy", key: "envoy", rps: 62747, p50: 485, perCpu: 7076, cpu: 887 },
    { proto: "h1s", c: 32, name: "istio-gateway", key: "istio", rps: 66581, p50: 411, perCpu: 7519, cpu: 885 },
    { proto: "h1s", c: 128, name: "hyperbyte-gateway", key: "hb", rps: 149688, p50: 595, perCpu: 25394, cpu: 590 },
    { proto: "h1s", c: 128, name: "nginx", key: "nginx", rps: 143454, p50: 720, perCpu: 20645, cpu: 695 },
    { proto: "h1s", c: 128, name: "Traefik", key: "traefik", rps: 80164, p50: 1242, perCpu: 9384, cpu: 854 },
    { proto: "h1s", c: 128, name: "Envoy", key: "envoy", rps: 80926, p50: 1567, perCpu: 8795, cpu: 920 },
    { proto: "h1s", c: 128, name: "istio-gateway", key: "istio", rps: 85210, p50: 1416, perCpu: 9382, cpu: 908 },
    { proto: "h2", c: 1, name: "hyperbyte-gateway", key: "hb", rps: 5806, p50: 162, perCpu: 9123, cpu: 64 },
    { proto: "h2", c: 1, name: "nginx", key: "nginx", rps: 7893, p50: 116, perCpu: 16907, cpu: 47 },
    { proto: "h2", c: 1, name: "Traefik", key: "traefik", rps: 3164, p50: 341, perCpu: 2954, cpu: 107 },
    { proto: "h2", c: 1, name: "Envoy", key: "envoy", rps: 4415, p50: 220, perCpu: 6226, cpu: 71 },
    { proto: "h2", c: 1, name: "istio-gateway", key: "istio", rps: 4330, p50: 222, perCpu: 6153, cpu: 70 },
    { proto: "h2", c: 32, name: "hyperbyte-gateway", key: "hb", rps: 61581, p50: 462, perCpu: 9962, cpu: 618 },
    { proto: "h2", c: 32, name: "nginx", key: "nginx", rps: 73058, p50: 422, perCpu: 20383, cpu: 359 },
    { proto: "h2", c: 32, name: "Traefik", key: "traefik", rps: 44811, p50: 666, perCpu: 6512, cpu: 688 },
    { proto: "h2", c: 32, name: "Envoy", key: "envoy", rps: 46783, p50: 646, perCpu: 6762, cpu: 692 },
    { proto: "h2", c: 32, name: "istio-gateway", key: "istio", rps: 47057, p50: 644, perCpu: 6889, cpu: 683 },
    { proto: "h2", c: 128, name: "hyperbyte-gateway", key: "hb", rps: 80938, p50: 1416, perCpu: 12942, cpu: 625 },
    { proto: "h2", c: 128, name: "nginx", key: "nginx", rps: 96524, p50: 1040, perCpu: 20000, cpu: 483 },
    { proto: "h2", c: 128, name: "Traefik", key: "traefik", rps: 53436, p50: 2186, perCpu: 7286, cpu: 733 },
    { proto: "h2", c: 128, name: "Envoy", key: "envoy", rps: 61982, p50: 1960, perCpu: 8110, cpu: 764 },
    { proto: "h2", c: 128, name: "istio-gateway", key: "istio", rps: 64293, p50: 1890, perCpu: 8417, cpu: 764 }
  ];
  var benchOrder = ["hyperbyte-gateway", "nginx", "Traefik", "Envoy", "istio-gateway"];
  var benchState = { proto: "h1", metric: "rps" };

  function fmtRps(n) {
    return Math.round(n).toLocaleString("en-US");
  }
  function fmtLat(us) {
    if (us >= 1000) {
      return (us / 1000).toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 }) + " ms";
    }
    return us.toLocaleString("en-US", { minimumFractionDigits: 1, maximumFractionDigits: 1 }) + " µs";
  }
  // Per metric: the row's value, whether more is better, how to print it, and the copy.
  var metrics = {
    rps: { value: function (r) { return r.rps; }, more: true, fmt: function (r) { return fmtRps(r.rps); },
      title: "Highest throughput", unit: "Requests per second. Longer is more." },
    p50: { value: function (r) { return r.p50; }, more: false, fmt: function (r) { return fmtLat(r.p50); },
      title: "Fastest median", unit: "Median latency. Longer is slower." },
    perCpu: { value: function (r) { return r.perCpu; }, more: true, fmt: function (r) { return fmtRps(r.perCpu); },
      title: "Most requests per CPU-second",
      unit: "Requests per CPU-second: requests served for each second of CPU the proxy used. Longer is more efficient." }
  };
  function fmtValue(row, metric) {
    return metrics[metric].fmt(row);
  }

  function drawBench() {
    var panels = document.getElementById("bench-panels");
    if (!panels) return;
    var metric = benchState.metric;
    var rows = benchRows.filter(function (row) { return row.proto === benchState.proto; });
    var concs = [1, 32, 128];
    panels.innerHTML = concs.map(function (c) {
      var group = benchOrder.map(function (name) {
        return rows.filter(function (row) { return row.c === c && row.name === name; })[0];
      });
      var max = Math.max.apply(null, group.map(metrics[metric].value));
      var bars = group.map(function (row) {
        var value = metrics[metric].value(row);
        var width = Math.max(2, (value / max) * 100);
        return '<div class="brow' + (row.key === "hb" ? " us" : "") + '">' +
          '<span class="bname">' + row.name + '</span>' +
          '<div class="track"><div class="fill ' + row.key + '" style="width:' + width.toFixed(2) + '%"></div></div>' +
          '<span class="bval">' + fmtValue(row, metric) + '</span></div>';
      }).join("");
      var label = c === 1 ? "1 client" : c + " clients";
      return '<div class="panel-col"><h3>' + label + '</h3>' + bars + '</div>';
    }).join("");

    var winners = concs.map(function (c) {
      var group = rows.filter(function (row) { return row.c === c; }).slice().sort(function (a, b) {
        var m = metrics[metric];
        return m.more ? m.value(b) - m.value(a) : m.value(a) - m.value(b);
      });
      var top = group[0];
      var clients = c === 1 ? "1 client" : c + " clients";
      return top.name + " at " + clients + " (" + fmtValue(top, metric) + ")";
    });
    var title = metrics[metric].title;
    document.getElementById("bench-lead").textContent = title + ": " + winners.slice(0, -1).join(", ") + ", and " + winners[winners.length - 1] + ".";
    document.getElementById("bench-unit").textContent = metrics[metric].unit;
  }

  document.querySelectorAll("[data-proto]").forEach(function (button) {
    button.addEventListener("click", function () {
      benchState.proto = button.getAttribute("data-proto");
      document.querySelectorAll("[data-proto]").forEach(function (other) {
        other.setAttribute("aria-selected", other === button ? "true" : "false");
      });
      drawBench();
    });
  });
  document.querySelectorAll("[data-metric]").forEach(function (button) {
    button.addEventListener("click", function () {
      benchState.metric = button.getAttribute("data-metric");
      document.querySelectorAll("[data-metric]").forEach(function (other) {
        other.setAttribute("aria-selected", other === button ? "true" : "false");
      });
      drawBench();
    });
  });
  drawBench();
})();
