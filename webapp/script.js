const API_BASE = "http://127.0.0.1:8000";

const urlInput = document.getElementById("urlInput");
const analyzeBtn = document.getElementById("analyzeBtn");
const csvBtn = document.getElementById("csvBtn");
const dashboardBtn = document.getElementById("dashboardBtn");
const loader = document.getElementById("loader");
const message = document.getElementById("message");

const resultCard = document.getElementById("resultCard");
const riskScore = document.getElementById("riskScore");
const statusText = document.getElementById("statusText");
const detailsText = document.getElementById("detailsText");
const iotText = document.getElementById("iotText");
const severityText = document.getElementById("severityText");

function setLoading(isLoading) {
  loader.classList.toggle("hidden", !isLoading);
  message.textContent = "";
}

function updateResult(status, score, severity, iot) {
  const s = String(status || "safe").toLowerCase();
  const safeScore = Number(score || 0);

  resultCard.className = "result-card " + s;
  riskScore.textContent = safeScore;
  severityText.textContent = severity || "--";
  iotText.textContent = iot || s;

  const ring = document.querySelector(".risk-ring");
  if (!ring) return;

  let color = "#22c55e";

  if (s === "safe") {
    statusText.textContent = "SAFE";
    detailsText.textContent = "No serious threat detected.";
    color = "#22c55e";
  } else if (s === "warning") {
    statusText.textContent = "WARNING";
    detailsText.textContent = "Suspicious activity detected.";
    color = "#facc15";
  } else {
    statusText.textContent = "DANGER";
    detailsText.textContent = "High-risk threat detected.";
    color = "#ef4444";
  }

  ring.style.background =
    "conic-gradient(" + color + " " + (safeScore * 3.6) + "deg, rgba(255,255,255,0.1) 0deg)";
}

analyzeBtn.addEventListener("click", async function () {
  const url = urlInput.value.trim();

  if (!url) {
    message.textContent = "Enter a URL";
    return;
  }

  setLoading(true);

  try {
    const res = await fetch(API_BASE + "/analyze", {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ url: url })
    });

    const data = await res.json();
    console.log(data);

    if (!res.ok) {
      throw new Error(data.detail || "Error");
    }

    updateResult(
      data.current_status,
      data.summary && data.summary.overall_score,
      data.summary && data.summary.overall_severity,
      data.iot_alert
    );

  } catch (err) {
    message.textContent = err.message;
  } finally {
    setLoading(false);
  }
});

csvBtn.addEventListener("click", async function () {
  const url = urlInput.value.trim();

  if (!url) {
    message.textContent = "Enter a URL";
    return;
  }

  setLoading(true);

  try {
    const res = await fetch(API_BASE + "/analyze_csv", {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ url: url })
    });

    const blob = await res.blob();
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = "report.csv";
    link.click();

  } catch (err) {
    message.textContent = err.message;
  } finally {
    setLoading(false);
  }
});

dashboardBtn.addEventListener("click", function () {
  window.open(API_BASE + "/dashboard", "_blank");
});