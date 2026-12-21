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
    { proto: "h1", c: 1, name: "hyperbyte-gateway", key: "hb", rps: 14712, p50: 62, perCpu: 26264, cpu: 56 },
    { proto: "h1", c: 1, name: "nginx", key: "nginx", rps: 14522, p50: 66, perCpu: 23894, cpu: 60 },
    { proto: "h1", c: 1, name: "Traefik", key: "traefik", rps: 6254, p50: 141, perCpu: 5286, cpu: 118 },
    { proto: "h1", c: 1, name: "Envoy", key: "envoy", rps: 6009, p50: 160, perCpu: 7202, cpu: 84 },
    { proto: "h1", c: 1, name: "istio-gateway", key: "istio", rps: 6278, p50: 155, perCpu: 7528, cpu: 84 },
    { proto: "h1", c: 32, name: "hyperbyte-gateway", key: "hb", rps: 170981, p50: 155, perCpu: 30771, cpu: 556 },
    { proto: "h1", c: 32, name: "nginx", key: "nginx", rps: 151750, p50: 158, perCpu: 24690, cpu: 614 },
    { proto: "h1", c: 32, name: "Traefik", key: "traefik", rps: 79304, p50: 252, perCpu: 9305, cpu: 852 },
    { proto: "h1", c: 32, name: "Envoy", key: "envoy", rps: 69992, p50: 417, perCpu: 7780, cpu: 900 },
    { proto: "h1", c: 32, name: "istio-gateway", key: "istio", rps: 71782, p50: 422, perCpu: 7934, cpu: 905 },
    { proto: "h1", c: 128, name: "hyperbyte-gateway", key: "hb", rps: 184408, p50: 488, perCpu: 32934, cpu: 560 },
    { proto: "h1", c: 128, name: "nginx", key: "nginx", rps: 180068, p50: 596, perCpu: 27217, cpu: 662 },
    { proto: "h1", c: 128, name: "Traefik", key: "traefik", rps: 86216, p50: 1127, perCpu: 9912, cpu: 870 },
    { proto: "h1", c: 128, name: "Envoy", key: "envoy", rps: 90896, p50: 1340, perCpu: 9608, cpu: 946 },
    { proto: "h1", c: 128, name: "istio-gateway", key: "istio", rps: 96502, p50: 1280, perCpu: 10342, cpu: 933 },
    { proto: "h1s", c: 1, name: "hyperbyte-gateway", key: "hb", rps: 12548, p50: 70, perCpu: 21736, cpu: 58 },
    { proto: "h1s", c: 1, name: "nginx", key: "nginx", rps: 10894, p50: 88, perCpu: 17358, cpu: 62 },
    { proto: "h1s", c: 1, name: "Traefik", key: "traefik", rps: 5892, p50: 152, perCpu: 5058, cpu: 116 },
    { proto: "h1s", c: 1, name: "Envoy", key: "envoy", rps: 5488, p50: 176, perCpu: 6720, cpu: 82 },
    { proto: "h1s", c: 1, name: "istio-gateway", key: "istio", rps: 5540, p50: 172, perCpu: 6892, cpu: 80 },
    { proto: "h1s", c: 32, name: "hyperbyte-gateway", key: "hb", rps: 137176, p50: 188, perCpu: 24161, cpu: 568 },
    { proto: "h1s", c: 32, name: "nginx", key: "nginx", rps: 108385, p50: 176, perCpu: 17573, cpu: 617 },
    { proto: "h1s", c: 32, name: "Traefik", key: "traefik", rps: 73013, p50: 285, perCpu: 8824, cpu: 828 },
    { proto: "h1s", c: 32, name: "Envoy", key: "envoy", rps: 64333, p50: 462, perCpu: 7320, cpu: 879 },
    { proto: "h1s", c: 32, name: "istio-gateway", key: "istio", rps: 67980, p50: 462, perCpu: 7530, cpu: 902 },
    { proto: "h1s", c: 128, name: "hyperbyte-gateway", key: "hb", rps: 150273, p50: 596, perCpu: 25818, cpu: 582 },
    { proto: "h1s", c: 128, name: "nginx", key: "nginx", rps: 143896, p50: 714, perCpu: 20686, cpu: 696 },
    { proto: "h1s", c: 128, name: "Traefik", key: "traefik", rps: 80478, p50: 1245, perCpu: 9366, cpu: 860 },
    { proto: "h1s", c: 128, name: "Envoy", key: "envoy", rps: 82268, p50: 1502, perCpu: 8976, cpu: 916 },
    { proto: "h1s", c: 128, name: "istio-gateway", key: "istio", rps: 88812, p50: 1377, perCpu: 9827, cpu: 904 },
    { proto: "h2", c: 1, name: "hyperbyte-gateway", key: "hb", rps: 7334, p50: 128, perCpu: 13659, cpu: 54 },
    { proto: "h2", c: 1, name: "nginx", key: "nginx", rps: 7776, p50: 116, perCpu: 16316, cpu: 48 },
    { proto: "h2", c: 1, name: "Traefik", key: "traefik", rps: 3174, p50: 343, perCpu: 2944, cpu: 108 },
    { proto: "h2", c: 1, name: "Envoy", key: "envoy", rps: 4264, p50: 224, perCpu: 6052, cpu: 70 },
    { proto: "h2", c: 1, name: "istio-gateway", key: "istio", rps: 4384, p50: 218, perCpu: 6158, cpu: 71 },
    { proto: "h2", c: 32, name: "hyperbyte-gateway", key: "hb", rps: 72006, p50: 398, perCpu: 13760, cpu: 524 },
    { proto: "h2", c: 32, name: "nginx", key: "nginx", rps: 72263, p50: 402, perCpu: 19722, cpu: 368 },
    { proto: "h2", c: 32, name: "Traefik", key: "traefik", rps: 45216, p50: 658, perCpu: 6540, cpu: 691 },
    { proto: "h2", c: 32, name: "Envoy", key: "envoy", rps: 48046, p50: 614, perCpu: 6822, cpu: 704 },
    { proto: "h2", c: 32, name: "istio-gateway", key: "istio", rps: 47964, p50: 628, perCpu: 6899, cpu: 695 },
    { proto: "h2", c: 128, name: "hyperbyte-gateway", key: "hb", rps: 93314, p50: 1264, perCpu: 16842, cpu: 554 },
    { proto: "h2", c: 128, name: "nginx", key: "nginx", rps: 101472, p50: 1087, perCpu: 20218, cpu: 502 },
    { proto: "h2", c: 128, name: "Traefik", key: "traefik", rps: 54216, p50: 2165, perCpu: 7261, cpu: 746 },
    { proto: "h2", c: 128, name: "Envoy", key: "envoy", rps: 65765, p50: 1855, perCpu: 8531, cpu: 771 },
    { proto: "h2", c: 128, name: "istio-gateway", key: "istio", rps: 64034, p50: 1898, perCpu: 8358, cpu: 766 },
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
