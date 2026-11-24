const jobStatus = document.getElementById("job-status");
const connection = document.getElementById("diagnostic-connection");
const regionNames = new Intl.DisplayNames(["zh-CN"], { type: "region" });

function localizeRegions(doc) {
  for (const region of doc.querySelectorAll("[data-region]")) {
    region.textContent = regionNames.of(region.dataset.region);
    region.title = region.dataset.region;
  }
}

function scheduleRefresh() {
  const interval = jobStatus.dataset.busy ? 750 : jobStatus.hasAttribute("data-watch") ? 3000 : 5000;
  setTimeout(refreshStatus, interval);
}

async function refreshStatus() {
  try {
    const response = await fetch("/diagnostics", { cache: "no-store", signal: AbortSignal.timeout(5000) });
    if (!response.ok) throw new Error("请求失败");
    const nextPage = new DOMParser().parseFromString(await response.text(), "text/html");
    const nextStatus = nextPage.getElementById("job-status");
    if (!nextStatus) throw new Error("检测状态缺失");
    localizeRegions(nextPage);

    for (const result of document.querySelectorAll("[data-live]")) {
      const next = nextPage.getElementById(result.id);
      if (next && next.innerHTML !== result.innerHTML && !result.contains(document.activeElement)) {
        result.replaceWith(next);
      }
    }

    jobStatus.dataset.busy = nextStatus.dataset.busy;
    if (jobStatus.textContent !== nextStatus.textContent) {
      jobStatus.textContent = nextStatus.textContent;
    }
    for (const button of document.querySelectorAll("[data-job]")) {
      button.disabled = Boolean(jobStatus.dataset.busy);
    }
    connection.dataset.state = "live";
    connection.textContent = "本机服务";
  } catch {
    connection.dataset.state = "offline";
    connection.textContent = "暂未连接";
    jobStatus.textContent = "暂时无法获取检测状态，正在重试。";
  }
  scheduleRefresh();
}

for (const picker of document.querySelectorAll(".diag-picker")) {
  picker.addEventListener("change", (event) => {
    if (event.target.name === "server") {
      picker.querySelector('input[name="source"][value="custom"]').checked = true;
    }
  });
}
localizeRegions(document);
if (jobStatus) scheduleRefresh();
