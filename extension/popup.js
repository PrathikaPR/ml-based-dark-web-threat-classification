document.addEventListener("DOMContentLoaded", () => {
  const API_BASE = "http://127.0.0.1:8000";

  const dashboardBtn = document.getElementById("dashboardBtn");
  const urlInput = document.getElementById("urlInput");
  const currentBtn = document.getElementById("currentBtn");
  const jsonBtn = document.getElementById("jsonBtn");
  const csvBtn = document.getElementById("csvBtn");
  const loader = document.getElementById("loader");
  const result = document.getElementById("result");
  const statusText = document.getElementById("statusText");
  const detailsText = document.getElementById("detailsText");
  const message = document.getElementById("message");

  // ✅ Get current tab URL
  currentBtn.addEventListener("click", async () => {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    urlInput.value = tabs[0].url;
  });

  // ✅ Show loading
  function showLoading() {
    message.textContent = "";
    result.classList.add("hidden");
    loader.classList.remove("hidden");
  }

  // ✅ Show result
  function showResult(status, score) {
    loader.classList.add("hidden");
    result.className = "result";

    const s = String(status || "safe").toLowerCase();

    if (s === "safe") {
      result.classList.add("safe");
      statusText.textContent = "🟢 SAFE";
      detailsText.textContent = "No serious threat detected.";
    } 
    else if (s === "warning") {
      result.classList.add("warning");
      statusText.textContent = "🟡 WARNING";
      detailsText.textContent = "Suspicious content detected.";
    } 
    else {
      result.classList.add("danger");
      statusText.textContent = "🔴 DANGER";
      detailsText.textContent = "High-risk threat detected!";
    }

    if (score !== undefined && score !== null) {
      detailsText.textContent += " Score: " + score;
    }

    result.classList.remove("hidden");

    // 🔥 AUTO OPEN DASHBOARD IF DANGER (optional)
    if (s === "danger") {
      chrome.tabs.create({
        url: "http://127.0.0.1:8000/dashboard"
      });
    }
  }

  // ✅ Analyze JSON
  jsonBtn.addEventListener("click", async () => {
    const url = urlInput.value.trim();

    if (!url) {
      message.textContent = "Please enter URL first.";
      return;
    }

    showLoading();

    try {
      const response = await fetch(`${API_BASE}/analyze`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json"
        },
        body: JSON.stringify({ url })
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.detail || "Analyze failed");
      }

      showResult(data.current_status, data.summary.overall_score);

    } catch (err) {
      loader.classList.add("hidden");
      message.textContent = "Failed: " + err.message;
    }
  });

  // ✅ Download CSV
  csvBtn.addEventListener("click", async () => {
    const url = urlInput.value.trim();

    if (!url) {
      message.textContent = "Please enter URL first.";
      return;
    }

    showLoading();

    try {
      const response = await fetch(`${API_BASE}/analyze_csv`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json"
        },
        body: JSON.stringify({ url })
      });

      if (!response.ok) {
        throw new Error("CSV download failed");
      }

      const blob = await response.blob();
      const downloadUrl = URL.createObjectURL(blob);

      chrome.downloads.download({
        url: downloadUrl,
        filename: "threat_report.csv",
        saveAs: true
      });

      loader.classList.add("hidden");
      message.textContent = "CSV downloaded successfully.";

    } catch (err) {
      loader.classList.add("hidden");
      message.textContent = "Failed: " + err.message;
    }
  });

  // ✅ Open Dashboard button
  dashboardBtn.addEventListener("click", () => {
    chrome.tabs.create({
      url: "http://127.0.0.1:8000/dashboard"
    });
  });

});